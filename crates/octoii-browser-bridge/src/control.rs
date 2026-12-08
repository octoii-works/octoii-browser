use std::{
    io,
    path::{Path, PathBuf},
    sync::Arc,
};

use octoii_browser_core::{AuditOutcome, BrowserError};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::UnixStream,
    sync::oneshot,
    task::JoinSet,
};
use zeroize::Zeroizing;

use crate::{
    control_contract::{ControlHandler, ControlOutput, ControlRequest},
    protocol::BridgeMethod,
    socket::{self, BoundSocket, authenticate},
};

pub const CONTROL_MAX_FRAME: usize = 4 * 1024 * 1024;

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum SocketRequest {
    Request { id: u64, method: BridgeMethod, params: Value },
    Control { id: u64, request: ControlRequest },
}

#[derive(Debug)]
pub struct ControlServer {
    socket: BoundSocket,
}

impl ControlServer {
    /// # Errors
    /// Returns an error if the authenticated socket cannot be bound.
    pub fn bind(path: &Path) -> Result<Self, BrowserError> {
        Ok(Self {
            socket: BoundSocket::bind(path)?,
        })
    }

    /// # Errors
    /// Returns an I/O error if the socket listener fails.
    pub async fn serve(self, backend: Arc<dyn ControlHandler>, mut stop: oneshot::Receiver<()>) -> Result<(), BrowserError> {
        let mut connections = JoinSet::new();
        let result = loop {
            tokio::select! {
                _=&mut stop=>break Ok(()),
                accepted=self.socket.listener.accept()=>{
                    let stream=match accepted {Ok((stream,_))=>stream,Err(error)=>break Err(io_error(&error))};
                    if connections.len()<128 && authenticate(&stream).is_ok() {
                        let backend=backend.clone();
                        connections.spawn(async move {
                            let mut stream=stream;
                            let request=read::<SocketRequest>(&mut stream).await;
                            if let Ok(Some(SocketRequest::Control {id,request}))=request {
                                operate(stream,id,request,backend.as_ref()).await;
                            }
                        });
                    }
                }
                _=connections.join_next(),if !connections.is_empty()=>{}
            }
        };
        backend.shutdown().await;
        connections.abort_all();
        while connections.join_next().await.is_some() {}
        result
    }
}

pub(crate) async fn operate(mut stream: UnixStream, id: u64, request: ControlRequest, backend: &dyn ControlHandler) {
    let result = backend.execute(request).await;
    match result {
        Ok(ControlOutput::Reply(value)) => {
            let reply = json!({"type":"control_reply","id":id,"ok":true,"result":value});
            let _ = write(&mut stream, &reply).await;
        }
        Err(error) => {
            let reply = error_reply(id, &error);
            let _ = write(&mut stream, &reply).await;
        }
        Ok(ControlOutput::Subscribe(mut subscription)) => {
            let reply = json!({"type":"control_reply","id":id,"ok":true,"result":{"subscribed":true}});
            if write(&mut stream, &reply).await.is_err() {
                return;
            }
            let (mut reader, mut writer) = stream.into_split();
            loop {
                tokio::select! {
                    _=reader.read_u8()=>break,
                    item=subscription.next()=>{
                        let Some(event)=item else {break};
                        if write(&mut writer,&event).await.is_err() {break;}
                    }
                }
            }
        }
    }
}

fn error_reply(id: u64, error: &BrowserError) -> Value {
    let code = match AuditOutcome::from(error) {
        AuditOutcome::Denied(code) | AuditOutcome::Error(code) => json!(code),
        AuditOutcome::Ok => Value::Null,
    };
    json!({"type":"control_reply","id":id,"ok":false,"error":{"code":code}})
}

pub(crate) async fn read<T: DeserializeOwned>(reader: &mut (impl AsyncRead + Unpin)) -> Result<Option<T>, BrowserError> {
    let mut header = [0; 4];
    if reader.read(&mut header[..1]).await.map_err(|error| io_error(&error))? == 0 {
        return Ok(None);
    }
    reader.read_exact(&mut header[1..]).await.map_err(|error| io_error(&error))?;
    let bytes = u32::from_le_bytes(header) as usize;
    if bytes > CONTROL_MAX_FRAME {
        return Err(BrowserError::PayloadTooLarge);
    }
    let mut frame = Zeroizing::new(vec![0; bytes]);
    reader.read_exact(&mut frame).await.map_err(|error| io_error(&error))?;
    serde_json::from_slice(&frame)
        .map(Some)
        .map_err(|_| BrowserError::Protocol("invalid control message".into()))
}

pub(crate) async fn write<T: Serialize>(writer: &mut (impl AsyncWrite + Unpin), value: &T) -> Result<(), BrowserError> {
    let data = serde_json::to_vec(value).map_err(|_| BrowserError::Protocol("could not encode control reply".into()))?;
    write_bytes(writer, &data).await
}

async fn write_bytes(writer: &mut (impl AsyncWrite + Unpin), data: &[u8]) -> Result<(), BrowserError> {
    if data.len() > CONTROL_MAX_FRAME {
        return Err(BrowserError::PayloadTooLarge);
    }
    let length = u32::try_from(data.len()).map_err(|_| BrowserError::PayloadTooLarge)?;
    writer.write_all(&length.to_le_bytes()).await.map_err(|error| io_error(&error))?;
    writer.write_all(data).await.map_err(|error| io_error(&error))?;
    writer.flush().await.map_err(|error| io_error(&error))
}

#[derive(Debug, Clone)]
pub struct ControlClient {
    path: PathBuf,
}

impl ControlClient {
    #[must_use]
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }

    /// Submit a serialized request from a trusted caller. Request values and
    /// validation errors are never printed.
    ///
    /// # Errors
    /// Returns an error for denied, disconnected or malformed requests.
    pub async fn request(&self, request: &[u8]) -> Result<Value, BrowserError> {
        let _: ControlRequest = serde_json::from_slice(request).map_err(|_| BrowserError::Protocol("invalid control request".into()))?;
        let mut frame = Zeroizing::new(b"{\"type\":\"control\",\"id\":1,\"request\":".to_vec());
        frame.extend_from_slice(request);
        frame.push(b'}');
        let mut stream = socket::connect(&self.path).await?;
        write_bytes(&mut stream, &frame).await?;
        read(&mut stream)
            .await?
            .ok_or_else(|| BrowserError::BackendUnavailable("trusted browser control peer closed".into()))
    }
}

fn io_error(error: &io::Error) -> BrowserError {
    BrowserError::Io(error.kind().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ControlEvent, ControlReply, ControlSubscription};
    use octoii_browser_core::{BoxFuture, BrowserHandle, BrowserLocation, HandoffState};
    use tokio::sync::broadcast;

    struct Fixture(broadcast::Sender<ControlEvent>);

    struct Changes(broadcast::Receiver<ControlEvent>);

    impl ControlSubscription for Changes {
        fn next(&mut self) -> BoxFuture<'_, Option<ControlEvent>> {
            Box::pin(async move { self.0.recv().await.ok() })
        }
    }

    impl ControlHandler for Fixture {
        fn execute(&self, request: ControlRequest) -> BoxFuture<'_, ControlReply> {
            Box::pin(async move {
                match request {
                    ControlRequest::SubscribeHandoffs => Ok(ControlOutput::Subscribe(Box::new(Changes(self.0.subscribe())))),
                    ControlRequest::CloseSessionTabs { owner_session } => {
                        Ok(ControlOutput::Reply(json!({"closed":usize::from(owner_session=="job")})))
                    }
                    _ => Err(BrowserError::HandoffNotActive),
                }
            })
        }

        fn shutdown(&self) -> BoxFuture<'_, ()> {
            Box::pin(async {})
        }
    }

    #[tokio::test]
    async fn control_socket_rejects_live_replacement_streams_changes_and_unlinks() {
        let root = tempfile::Builder::new().prefix("ob-").tempdir_in("/tmp").unwrap();
        let path = root.path().join("control.sock");
        let first = ControlServer::bind(&path).unwrap();
        assert!(ControlServer::bind(&path).is_err());
        let (tx, _) = broadcast::channel(4);
        let (stop, stopped) = oneshot::channel();
        let serving = tokio::spawn(first.serve(Arc::new(Fixture(tx.clone())), stopped));
        let client = ControlClient::new(path.clone());
        let closed = client
            .request(br#"{"method":"close_session_tabs","params":{"owner_session":"job"}}"#)
            .await
            .unwrap();
        assert_eq!(closed["result"]["closed"], 1);
        let mut stream = socket::connect(&path).await.unwrap();
        write(
            &mut stream,
            &json!({"type":"control","id":8,"request":{"method":"subscribe_handoffs"}}),
        )
        .await
        .unwrap();
        let subscribed = read::<Value>(&mut stream).await.unwrap().unwrap();
        assert_eq!(subscribed["result"]["subscribed"], true);
        tx.send(ControlEvent::HandoffStateChanged {
            handle: BrowserHandle {
                id: "fixture".into(),
                location: BrowserLocation::Host,
                target_id: "test".into(),
                created_at_ms: 1,
                owner_session: None,
            },
            state: HandoffState::Active,
        })
        .unwrap();
        let event = read::<Value>(&mut stream).await.unwrap().unwrap();
        assert_eq!(event["event"], "handoff_state_changed");
        stop.send(()).unwrap();
        serving.await.unwrap().unwrap();
        assert!(!path.exists());
    }
}
