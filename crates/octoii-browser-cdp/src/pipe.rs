use std::{
    collections::HashMap,
    io,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use octoii_browser_core::BrowserError;
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader},
    sync::{mpsc, oneshot},
    task::JoinHandle,
    time::timeout,
};

const FRAME_LIMIT: usize = 16 * 1024 * 1024;
const CALL_TIMEOUT: Duration = Duration::from_secs(20);
type Reply = Result<Value, BrowserError>;
type Pending = Mutex<HashMap<u64, oneshot::Sender<Reply>>>;

#[derive(Debug)]
pub(crate) struct Pipe {
    serial: AtomicU64,
    pending: Arc<Pending>,
    commands: mpsc::Sender<Vec<u8>>,
    reader: JoinHandle<()>,
    writer: JoinHandle<()>,
}

impl Pipe {
    pub(crate) fn new(
        reader: impl AsyncRead + Unpin + Send + 'static,
        writer: impl AsyncWrite + Unpin + Send + 'static,
    ) -> (Self, mpsc::Receiver<Value>) {
        let pending = Arc::new(Pending::default());
        let (commands, incoming) = mpsc::channel(64);
        let (events, emitted) = mpsc::channel(512);
        let reader = tokio::spawn(read_messages(BufReader::new(reader), Arc::clone(&pending), events));
        let writer = tokio::spawn(write_messages(writer, incoming, Arc::clone(&pending)));
        (
            Self {
                serial: AtomicU64::new(1),
                pending,
                commands,
                reader,
                writer,
            },
            emitted,
        )
    }

    pub(crate) async fn call(&self, session: Option<&str>, method: &'static str, params: Value) -> Reply {
        let id = self.serial.fetch_add(1, Ordering::Relaxed);
        let mut command = json!({ "id": id, "method": method, "params": params });
        if let Some(session) = session {
            command["sessionId"] = json!(session);
        }
        let mut body = serde_json::to_vec(&command).map_err(|_| BrowserError::Protocol("invalid CDP command".into()))?;
        if body.len() > FRAME_LIMIT {
            return Err(BrowserError::PayloadTooLarge);
        }
        body.push(0);
        let (reply, response) = oneshot::channel();
        self.pending.lock().expect("pending CDP replies").insert(id, reply);
        let _request = RequestGuard {
            id,
            pending: &self.pending,
        };
        timeout(CALL_TIMEOUT, async {
            self.commands.send(body).await.map_err(|_| disconnected())?;
            response.await.map_err(|_| disconnected())?
        })
        .await
        .map_err(|_| BrowserError::Timeout)?
    }
}

impl Drop for Pipe {
    fn drop(&mut self) {
        self.reader.abort();
        self.writer.abort();
    }
}

struct RequestGuard<'a> {
    id: u64,
    pending: &'a Pending,
}

impl Drop for RequestGuard<'_> {
    fn drop(&mut self) {
        self.pending.lock().expect("pending CDP replies").remove(&self.id);
    }
}

async fn read_messages(mut reader: impl AsyncBufRead + Unpin, pending: Arc<Pending>, events: mpsc::Sender<Value>) {
    while let Ok(Some(frame)) = read_frame(&mut reader).await {
        let Ok(mut message) = serde_json::from_slice::<Value>(&frame) else {
            break;
        };
        if let Some(id) = message["id"].as_u64() {
            let sender = pending.lock().expect("pending CDP replies").remove(&id);
            if let Some(sender) = sender {
                let reply = if message.get("error").is_some() {
                    Err(BrowserError::Protocol(format!(
                        "Chromium rejected a CDP command (code {})",
                        message["error"]["code"]
                    )))
                } else {
                    Ok(message["result"].take())
                };
                let _ = sender.send(reply);
            }
        } else if events.try_send(message).is_err() {
            break;
        }
    }
    pending.lock().expect("pending CDP replies").clear();
}

async fn write_messages(mut writer: impl AsyncWrite + Unpin, mut incoming: mpsc::Receiver<Vec<u8>>, pending: Arc<Pending>) {
    while let Some(message) = incoming.recv().await {
        if writer.write_all(&message).await.is_err() || writer.flush().await.is_err() {
            break;
        }
    }
    pending.lock().expect("pending CDP replies").clear();
}

async fn read_frame(reader: &mut (impl AsyncBufRead + Unpin)) -> io::Result<Option<Vec<u8>>> {
    let mut frame = Vec::new();
    loop {
        let bytes = reader.fill_buf().await?;
        if bytes.is_empty() {
            return if frame.is_empty() {
                Ok(None)
            } else {
                Err(io::ErrorKind::UnexpectedEof.into())
            };
        }
        let boundary = bytes.iter().position(|byte| *byte == 0);
        let len = boundary.unwrap_or(bytes.len());
        if frame.len() + len > FRAME_LIMIT {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "CDP frame too large"));
        }
        frame.extend_from_slice(&bytes[..len]);
        reader.consume(len + usize::from(boundary.is_some()));
        if boundary.is_some() {
            return Ok(Some(frame));
        }
    }
}

fn disconnected() -> BrowserError {
    BrowserError::BackendUnavailable("Chromium CDP pipe disconnected".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{duplex, split};

    #[tokio::test]
    async fn reads_fragmented_coalesced_and_over_limit_frames() {
        let mut reader = BufReader::with_capacity(2, b"abc\x00def\x00partial".as_slice());
        assert_eq!(read_frame(&mut reader).await.unwrap().unwrap(), b"abc");
        assert_eq!(read_frame(&mut reader).await.unwrap().unwrap(), b"def");
        assert_eq!(read_frame(&mut reader).await.unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
        let oversized = vec![b'a'; FRAME_LIMIT + 1];
        assert_eq!(
            read_frame(&mut BufReader::new(oversized.as_slice())).await.unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[tokio::test]
    async fn routes_events_and_responses_on_one_pipe() {
        let (host, browser) = duplex(512);
        let (reader, writer) = split(host);
        let (pipe, mut events) = Pipe::new(reader, writer);
        let (reader, mut writer) = split(browser);
        let fake = async {
            let request = read_frame(&mut BufReader::new(reader)).await.unwrap().unwrap();
            let request: Value = serde_json::from_slice(&request).unwrap();
            assert_eq!(request["sessionId"], "test");
            assert_eq!(request["method"], "Browser.getVersion");
            writer.write_all(b"{\"method\":\"Page.loadEventFired\"}\0").await.unwrap();
            writer
                .write_all(b"{\"id\":1,\"result\":{\"protocolVersion\":\"1.3\"}}\0")
                .await
                .unwrap();
            assert_eq!(events.recv().await.unwrap()["method"], "Page.loadEventFired");
        };
        let (result, ()) = tokio::join!(pipe.call(Some("test"), "Browser.getVersion", json!({})), fake);
        assert_eq!(result.unwrap()["protocolVersion"], "1.3");
    }
}
