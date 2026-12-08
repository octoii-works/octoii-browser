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
use serde::Serialize;
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader},
    sync::{mpsc, oneshot},
    task::JoinHandle,
    time::timeout,
};
use zeroize::{Zeroize, Zeroizing};

use crate::process::LaunchDiagnostics;

const FRAME_LIMIT: usize = 16 * 1024 * 1024;
const CALL_TIMEOUT: Duration = Duration::from_secs(20);
type Reply = Result<Value, BrowserError>;
type PendingReply = Result<ReplyValue, BrowserError>;
type Pending = Mutex<Option<HashMap<u64, oneshot::Sender<PendingReply>>>>;

struct ReplyValue(Value);

impl Drop for ReplyValue {
    fn drop(&mut self) {
        wipe_private_key(&mut self.0);
    }
}

fn wipe_private_key(value: &mut Value) {
    if let Some(value) = value.get_mut("credential").and_then(|credential| credential.get_mut("privateKey"))
        && let Value::String(mut key) = value.take()
    {
        key.zeroize();
    }
}

pub(crate) struct Pipe {
    serial: AtomicU64,
    pending: Arc<Pending>,
    commands: mpsc::Sender<Zeroizing<Vec<u8>>>,
    worker: JoinHandle<()>,
    diagnostics: Arc<LaunchDiagnostics>,
}

impl std::fmt::Debug for Pipe {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pipe").finish_non_exhaustive()
    }
}

impl Pipe {
    pub(crate) fn new(
        reader: impl AsyncRead + Unpin + Send + 'static,
        writer: impl AsyncWrite + Unpin + Send + 'static,
        diagnostics: Arc<LaunchDiagnostics>,
    ) -> (Self, mpsc::Receiver<Value>) {
        let pending = Arc::new(Mutex::new(Some(HashMap::new())));
        let (commands, incoming) = mpsc::channel(64);
        let (events, emitted) = mpsc::channel(512);
        let pipe_pending = Arc::clone(&pending);
        let worker = tokio::spawn(async move {
            tokio::select! {
                () = read_messages(BufReader::new(reader), &pipe_pending, events) => {}
                () = write_messages(writer, incoming) => {}
            }
            pipe_pending.lock().expect("pending CDP replies").take();
        });
        (
            Self {
                serial: AtomicU64::new(1),
                pending,
                commands,
                worker,
                diagnostics,
            },
            emitted,
        )
    }

    pub(crate) async fn handshake(&self) -> Result<(), BrowserError> {
        let context = match self.call(None, "Browser.getVersion", json!({})).await {
            Ok(_) => return Ok(()),
            Err(BrowserError::Timeout) => "isolated Chromium CDP handshake timed out",
            Err(_) => "isolated Chromium CDP handshake failed",
        };
        Err(self.diagnostics.failure(context).await)
    }

    pub(crate) async fn check_connected(&self) -> Result<(), BrowserError> {
        if self.commands.is_closed() {
            return Err(self.disconnection().await);
        }
        Ok(())
    }

    pub(crate) async fn disconnection(&self) -> BrowserError {
        self.commands.closed().await;
        self.diagnostics.failure("Chromium CDP pipe disconnected").await
    }

    pub(crate) async fn call(&self, session: Option<&str>, method: &'static str, params: impl Serialize) -> Reply {
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct Command<'a, T> {
            id: u64,
            method: &'static str,
            params: T,
            #[serde(skip_serializing_if = "Option::is_none")]
            session_id: Option<&'a str>,
        }
        let id = self.serial.fetch_add(1, Ordering::Relaxed);
        let command = Command {
            id,
            method,
            params,
            session_id: session,
        };
        let capacity = if method == "WebAuthn.addCredential" { 8192 } else { 0 };
        let mut body = Zeroizing::new(Vec::with_capacity(capacity));
        serde_json::to_writer(&mut *body, &command).map_err(|_| BrowserError::Protocol("invalid CDP command".into()))?;
        drop(command);
        if body.len() > FRAME_LIMIT {
            return Err(BrowserError::PayloadTooLarge);
        }
        body.push(0);
        let (reply, response) = oneshot::channel();
        let Some(_request) = self.register(id, reply) else {
            return Err(self.disconnection().await);
        };
        match timeout(CALL_TIMEOUT, async {
            self.commands.send(body).await.ok()?;
            response.await.ok()
        })
        .await
        {
            Ok(Some(reply)) => reply.map(|mut reply| reply.0.take()),
            Ok(None) => Err(self.disconnection().await),
            Err(_) => Err(BrowserError::Timeout),
        }
    }

    fn register(&self, id: u64, reply: oneshot::Sender<PendingReply>) -> Option<RequestGuard<'_>> {
        self.pending.lock().expect("pending CDP replies").as_mut()?.insert(id, reply);
        Some(RequestGuard {
            id,
            pending: &self.pending,
        })
    }
}

impl Drop for Pipe {
    fn drop(&mut self) {
        self.worker.abort();
    }
}

struct RequestGuard<'a> {
    id: u64,
    pending: &'a Pending,
}

impl Drop for RequestGuard<'_> {
    fn drop(&mut self) {
        if let Some(pending) = self.pending.lock().expect("pending CDP replies").as_mut() {
            pending.remove(&self.id);
        }
    }
}

async fn read_messages(mut reader: impl AsyncBufRead + Unpin, pending: &Pending, events: mpsc::Sender<Value>) {
    while let Ok(Some(frame)) = read_frame(&mut reader).await {
        let Ok(mut message) = serde_json::from_slice::<Value>(&frame) else {
            break;
        };
        if let Some(id) = message["id"].as_u64() {
            let sender = pending
                .lock()
                .expect("pending CDP replies")
                .as_mut()
                .and_then(|pending| pending.remove(&id));
            let result = ReplyValue(message["result"].take());
            if let Some(sender) = sender {
                let reply = if message.get("error").is_some() {
                    Err(BrowserError::Protocol(format!(
                        "Chromium rejected a CDP command (code {})",
                        message["error"]["code"]
                    )))
                } else {
                    Ok(result)
                };
                let _ = sender.send(reply);
            }
        } else {
            if let Some(params) = message.get_mut("params") {
                wipe_private_key(params);
            }
            if events.try_send(message).is_err() {
                break;
            }
        }
    }
}

async fn write_messages(mut writer: impl AsyncWrite + Unpin, mut incoming: mpsc::Receiver<Zeroizing<Vec<u8>>>) {
    while let Some(message) = incoming.recv().await {
        if writer.write_all(&message).await.is_err() || writer.flush().await.is_err() {
            break;
        }
    }
}

async fn read_frame(reader: &mut (impl AsyncBufRead + Unpin)) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
    let mut frame = Zeroizing::new(Vec::new());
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{HostOptions, egress::EgressProxy, process::ChromiumProcess};
    use std::path::Path;
    use tokio::io::{duplex, split};

    #[tokio::test]
    async fn reads_fragmented_coalesced_and_over_limit_frames() {
        let mut reader = BufReader::with_capacity(2, b"abc\x00def\x00partial".as_slice());
        assert_eq!(read_frame(&mut reader).await.unwrap().unwrap().as_slice(), b"abc");
        assert_eq!(read_frame(&mut reader).await.unwrap().unwrap().as_slice(), b"def");
        assert_eq!(read_frame(&mut reader).await.unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
        let oversized = vec![b'a'; FRAME_LIMIT + 1];
        assert_eq!(
            read_frame(&mut BufReader::new(oversized.as_slice())).await.unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[tokio::test]
    async fn routes_events_and_responses_on_one_pipe() {
        let proxy = EgressProxy::start(Arc::default()).await.unwrap();
        let (process, _, _) = ChromiumProcess::launch(Path::new("/bin/sh"), &HostOptions::default(), &proxy).unwrap();
        let (host, browser) = duplex(512);
        let (reader, writer) = split(host);
        let (pipe, mut events) = Pipe::new(reader, writer, process.diagnostics());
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
