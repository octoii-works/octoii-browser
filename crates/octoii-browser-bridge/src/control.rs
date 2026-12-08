use std::{
    io,
    os::fd::OwnedFd,
    path::{Path, PathBuf},
    sync::Arc,
};

use octoii_browser_core::{AuditOutcome, BrowserError, ExternalPasskeyMaterial, PasskeyRecordMeta};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::UnixStream,
    sync::{OwnedSemaphorePermit, Semaphore, mpsc},
    task::JoinSet,
};
use zeroize::Zeroizing;

use crate::{
    control_contract::{ControlEvent, ControlHandler, ControlOutput, ControlReply, ControlRequest, ControlSubscription},
    protocol::BridgeMethod,
    socket::{self, BoundSocket, authenticate},
};

pub const CONTROL_MAX_FRAME: usize = 4 * 1024 * 1024;

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum SocketRequest {
    Request { id: u64, method: BridgeMethod, params: Value },
    Control { id: u64, request: Box<ControlRequest> },
}

const CONNECTION_LIMIT: usize = 128;
const REQUEST_LIMIT: usize = 32;

#[derive(Debug)]
pub struct ControlServer {
    transport: Transport,
}

#[derive(Debug)]
enum Transport {
    Listener(BoundSocket),
    Inherited(UnixStream),
}

impl ControlServer {
    /// # Errors
    /// Returns an error if the authenticated socket cannot be bound.
    pub fn bind(path: &Path) -> Result<Self, BrowserError> {
        Ok(Self {
            transport: Transport::Listener(BoundSocket::bind(path)?),
        })
    }

    /// Take ownership of a connected, same-UID Unix stream in the current Tokio runtime.
    ///
    /// # Errors
    /// Returns an error if the descriptor is unsuitable or cannot be configured safely.
    pub fn from_fd(fd: OwnedFd) -> Result<Self, BrowserError> {
        Ok(Self {
            transport: Transport::Inherited(socket::inherited_stream(fd)?),
        })
    }

    /// Serve until the transport ends or the supplied shutdown future completes.
    /// Returns the shutdown future's result when it completes first.
    ///
    /// # Errors
    /// Returns an I/O or protocol error if the control transport fails.
    pub async fn serve<T>(mut self, backend: Arc<dyn ControlHandler>, stop: impl Future<Output = T>) -> Result<Option<T>, BrowserError> {
        let result = tokio::select! {
            result = self.run(backend.clone()) => result.map(|()| None),
            value = stop => Ok(Some(value)),
        };
        backend.shutdown().await;
        result
    }

    async fn run(&mut self, backend: Arc<dyn ControlHandler>) -> Result<(), BrowserError> {
        match &mut self.transport {
            Transport::Inherited(stream) => Self::serve_fd(stream, backend).await,
            Transport::Listener(socket) => listen(socket, backend).await,
        }
    }

    async fn serve_fd(stream: &mut UnixStream, backend: Arc<dyn ControlHandler>) -> Result<(), BrowserError> {
        serve_connection(stream, None, backend).await
    }
}

async fn listen(socket: &BoundSocket, backend: Arc<dyn ControlHandler>) -> Result<(), BrowserError> {
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            accepted = socket.listener.accept() => {
                let (mut stream, _) = accepted.map_err(|error| io_error(&error))?;
                if connections.len() < CONNECTION_LIMIT && authenticate(&stream).is_ok() {
                    let backend = backend.clone();
                    connections.spawn(async move { serve_connection(&mut stream, None, backend).await });
                }
            }
            _ = connections.join_next(), if !connections.is_empty() => {}
        }
    }
}

pub(crate) async fn serve_connection(
    stream: &mut UnixStream,
    first: Option<(u64, ControlRequest)>,
    backend: Arc<dyn ControlHandler>,
) -> Result<(), BrowserError> {
    let (mut reader, mut writer) = stream.split();
    let (reliable, replies) = mpsc::channel(REQUEST_LIMIT);
    let (frames, screencast) = mpsc::channel(1);
    // Only the subscription waits for this queue. The audit producer keeps publishing into its broadcast ring.
    let (audit, audit_events) = mpsc::channel(1);
    let outgoing = Outgoing { reliable, frames, audit };
    let mut tasks = JoinSet::new();
    let result = tokio::select! {
        result = receive_requests(&mut reader, first, backend, outgoing, &mut tasks) => result,
        result = send_frames(&mut writer, replies, screencast, audit_events) => result,
    };
    tasks.shutdown().await;
    result
}

#[derive(Clone)]
struct Outgoing {
    reliable: mpsc::Sender<ReplyFrame>,
    frames: mpsc::Sender<ControlEvent>,
    audit: mpsc::Sender<ControlEvent>,
}

enum ReplyFrame {
    Reply { id: u64, value: Value },
    RegisteredPasskey { id: u64, material: ExternalPasskeyMaterial },
    Event(ControlEvent),
}

async fn receive_requests(
    reader: &mut (impl AsyncRead + Unpin),
    mut first: Option<(u64, ControlRequest)>,
    backend: Arc<dyn ControlHandler>,
    outgoing: Outgoing,
    tasks: &mut JoinSet<()>,
) -> Result<(), BrowserError> {
    let requests = Arc::new(Semaphore::new(REQUEST_LIMIT));
    let subscriptions = Arc::new(Semaphore::new(REQUEST_LIMIT));
    loop {
        let (id, request) = match first.take() {
            Some(first) => first,
            None => match read(reader).await? {
                Some(SocketRequest::Control { id, request }) => (id, *request),
                Some(SocketRequest::Request { .. }) => return Err(BrowserError::Protocol("expected a control request".into())),
                None => return Ok(()),
            },
        };
        while tasks.try_join_next().is_some() {}
        match requests.clone().try_acquire_owned() {
            Ok(permit) => {
                let backend = backend.clone();
                let outgoing = outgoing.clone();
                let subscriptions = subscriptions.clone();
                tasks.spawn(async move {
                    let result = backend.execute(request).await;
                    let subscription = outgoing.reply(id, result, subscriptions).await;
                    drop(permit);
                    if let Some((mut subscription, _slot)) = subscription {
                        while let Some(event) = subscription.next().await {
                            if outgoing.event(event).await.is_err() {
                                break;
                            }
                        }
                    }
                });
            }
            Err(_) => outgoing
                .reliable
                .try_send(ReplyFrame::Reply {
                    id,
                    value: error_reply(id, &BrowserError::Timeout),
                })
                .map_err(|_| BrowserError::Protocol("control reply queue is full".into()))?,
        }
    }
}

impl Outgoing {
    async fn reply(
        &self,
        id: u64,
        result: ControlReply,
        subscriptions: Arc<Semaphore>,
    ) -> Option<(Box<dyn ControlSubscription>, OwnedSemaphorePermit)> {
        let (value, subscription) = match result {
            Ok(ControlOutput::Reply(value)) => (ok_reply(id, value), None),
            Ok(ControlOutput::RegisteredPasskey(material)) => {
                let _ = self.reliable.send(ReplyFrame::RegisteredPasskey { id, material }).await;
                return None;
            }
            Err(error) => (error_reply(id, &error), None),
            Ok(ControlOutput::Subscribe(subscription)) => match subscriptions.try_acquire_owned() {
                Ok(slot) => (ok_reply(id, json!({"subscribed":true})), Some((subscription, slot))),
                Err(_) => (error_reply(id, &BrowserError::Timeout), None),
            },
        };
        self.reliable.send(ReplyFrame::Reply { id, value }).await.ok()?;
        subscription
    }

    async fn event(&self, event: ControlEvent) -> Result<(), ()> {
        match event {
            ControlEvent::ScreencastFrame { .. } => match self.frames.try_send(event) {
                Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => Ok(()),
                Err(mpsc::error::TrySendError::Closed(_)) => Err(()),
            },
            ControlEvent::Audit { .. } => self.audit.send(event).await.map_err(|_| ()),
            ControlEvent::HandoffStateChanged { .. } => self.reliable.send(ReplyFrame::Event(event)).await.map_err(|_| ()),
        }
    }
}

async fn send_frames(
    writer: &mut (impl AsyncWrite + Unpin),
    mut replies: mpsc::Receiver<ReplyFrame>,
    mut frames: mpsc::Receiver<ControlEvent>,
    mut audit: mpsc::Receiver<ControlEvent>,
) -> Result<(), BrowserError> {
    loop {
        let encoded = tokio::select! {
            biased;
            Some(reply) = replies.recv() => match reply {
                ReplyFrame::Reply { id, value } => match encode(&value) {
                    Err(BrowserError::PayloadTooLarge) => Zeroizing::new(encode(&error_reply(id, &BrowserError::PayloadTooLarge))?),
                    result => Zeroizing::new(result?),
                },
                ReplyFrame::RegisteredPasskey { id, material } => encode_registered_passkey(id, &material)?,
                ReplyFrame::Event(event) => Zeroizing::new(encode(&event)?),
            },
            Some(frame) = frames.recv() => match encode(&frame) {
                Err(BrowserError::PayloadTooLarge) => continue,
                result => Zeroizing::new(result?),
            },
            Some(event) = audit.recv() => match encode(&event) {
                Err(BrowserError::PayloadTooLarge) => continue,
                result => Zeroizing::new(result?),
            },
            else => return Ok(()),
        };
        match write_bytes(writer, &encoded).await {
            Ok(()) => {}
            Err(error) if matches!(error.kind(), io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset) => return Ok(()),
            Err(error) => return Err(io_error(&error)),
        }
    }
}

fn encode_registered_passkey(id: u64, material: &ExternalPasskeyMaterial) -> Result<Zeroizing<Vec<u8>>, BrowserError> {
    #[derive(Serialize)]
    struct Registration<'a> {
        meta: &'a PasskeyRecordMeta,
        private_key_pkcs8_b64: &'a str,
    }
    #[derive(Serialize)]
    struct Reply<'a> {
        #[serde(rename = "type")]
        kind: &'static str,
        id: u64,
        ok: bool,
        result: Registration<'a>,
    }
    let reply = Reply {
        kind: "control_reply",
        id,
        ok: true,
        result: Registration {
            meta: &material.meta,
            private_key_pkcs8_b64: material.private_key_pkcs8_b64.expose_secret(),
        },
    };
    let mut bytes = Zeroizing::new(Vec::with_capacity(16 * 1024));
    serde_json::to_writer(&mut *bytes, &reply).map_err(|_| BrowserError::Protocol("could not encode passkey reply".into()))?;
    if bytes.len() > CONTROL_MAX_FRAME {
        return Err(BrowserError::PayloadTooLarge);
    }
    Ok(bytes)
}

fn ok_reply(id: u64, value: Value) -> Value {
    let mut reply = json!({"type":"control_reply","id":id,"ok":true});
    reply["result"] = value;
    reply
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
    match reader.read(&mut header[..1]).await {
        Ok(0) => return Ok(None),
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::ConnectionReset => return Ok(None),
        Err(error) => return Err(io_error(&error)),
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

fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>, BrowserError> {
    let data = serde_json::to_vec(value).map_err(|_| BrowserError::Protocol("could not encode control reply".into()))?;
    if data.len() > CONTROL_MAX_FRAME {
        return Err(BrowserError::PayloadTooLarge);
    }
    Ok(data)
}

async fn write_bytes(writer: &mut (impl AsyncWrite + Unpin), data: &[u8]) -> io::Result<()> {
    let length = u32::try_from(data.len()).expect("validated frame size");
    writer.write_all(&length.to_le_bytes()).await?;
    writer.write_all(data).await?;
    writer.flush().await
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
        const PREFIX: &[u8] = b"{\"type\":\"control\",\"id\":1,\"request\":";
        let size = request.len().saturating_add(PREFIX.len() + 1);
        if size > CONTROL_MAX_FRAME {
            return Err(BrowserError::PayloadTooLarge);
        }
        let _: ControlRequest = serde_json::from_slice(request).map_err(|_| BrowserError::Protocol("invalid control request".into()))?;
        let mut frame = Zeroizing::new(Vec::with_capacity(size));
        frame.extend_from_slice(PREFIX);
        frame.extend_from_slice(request);
        frame.push(b'}');
        let mut stream = socket::connect(&self.path).await?;
        write_bytes(&mut stream, &frame).await.map_err(|error| io_error(&error))?;
        drop(frame);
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
    use std::{
        collections::BTreeSet,
        os::{
            fd::{AsRawFd, FromRawFd},
            unix::{
                fs::PermissionsExt,
                net::{UnixDatagram, UnixListener as StdListener, UnixStream as StdStream},
            },
        },
        sync::atomic::{AtomicBool, Ordering},
        time::Duration,
    };

    use super::*;
    use crate::AuditFanout;
    use octoii_browser_core::{
        AuditActionKind, AuditEvent, AuditOrigin, AuditSink, BoxFuture, BrowserHandle, BrowserLocation, HandoffState, ScreenshotArtifact,
        ScreenshotFormat,
    };
    use tokio::sync::{broadcast, oneshot};
    use tokio::time::timeout;

    struct Fixture {
        handoffs: broadcast::Sender<ControlEvent>,
        frames: broadcast::Sender<ControlEvent>,
        audit: AuditFanout,
        operations: mpsc::UnboundedSender<&'static str>,
        shutdown: AtomicBool,
    }

    impl Fixture {
        fn new() -> (Arc<Self>, mpsc::UnboundedReceiver<&'static str>) {
            let (operations, received) = mpsc::unbounded_channel();
            (
                Arc::new(Self {
                    handoffs: broadcast::channel(4).0,
                    frames: broadcast::channel(4).0,
                    audit: AuditFanout::default(),
                    operations,
                    shutdown: AtomicBool::new(false),
                }),
                received,
            )
        }
    }

    impl ControlHandler for Fixture {
        fn execute(&self, request: ControlRequest) -> BoxFuture<'_, ControlReply> {
            Box::pin(async move {
                match request {
                    ControlRequest::SubscribeHandoffs => Ok(ControlOutput::Subscribe(Box::new(self.handoffs.subscribe()))),
                    ControlRequest::SubscribeAudit => Ok(ControlOutput::Subscribe(self.audit.subscribe())),
                    ControlRequest::CloseSessionTabs { owner_session } => {
                        let _ = self.operations.send("close");
                        Ok(ControlOutput::Reply(json!({"closed":usize::from(owner_session=="job")})))
                    }
                    ControlRequest::ResolveHandoff { handle, .. } => {
                        self.handoffs
                            .send(ControlEvent::HandoffStateChanged {
                                handle,
                                state: HandoffState::Active,
                            })
                            .unwrap();
                        Ok(ControlOutput::Reply(json!({"resolved":true})))
                    }
                    ControlRequest::ScreencastStart { .. } => Ok(ControlOutput::Subscribe(Box::new(self.frames.subscribe()))),
                    ControlRequest::ScreencastInput { .. } => {
                        let _ = self.operations.send("input");
                        Ok(ControlOutput::Reply(Value::Null))
                    }
                    ControlRequest::ScreencastStop { .. } => {
                        let _ = self.operations.send("stop");
                        Ok(ControlOutput::Reply(Value::Null))
                    }
                    _ => Err(BrowserError::HandoffNotActive),
                }
            })
        }

        fn shutdown(&self) -> BoxFuture<'_, ()> {
            Box::pin(async { self.shutdown.store(true, Ordering::Relaxed) })
        }
    }

    fn handle() -> BrowserHandle {
        BrowserHandle {
            id: "fixture".into(),
            location: BrowserLocation::Host,
            target_id: "test".into(),
            created_at_ms: 1,
            owner_session: None,
        }
    }

    async fn send(stream: &mut UnixStream, id: u64, request: Value) {
        timeout(
            Duration::from_secs(5),
            write_bytes(stream, &encode(&json!({"type":"control","id":id,"request":request})).unwrap()),
        )
        .await
        .unwrap()
        .unwrap();
    }

    async fn receive(stream: &mut UnixStream) -> Value {
        timeout(Duration::from_secs(5), read(stream)).await.unwrap().unwrap().unwrap()
    }

    #[tokio::test]
    async fn inherited_stream_delivers_metadata_and_skips_oversized_audit_events() {
        let (client, server) = StdStream::pair().unwrap();
        let server = ControlServer::from_fd(server.into()).unwrap();
        client.set_nonblocking(true).unwrap();
        let mut client = UnixStream::from_std(client).unwrap();
        let (backend, _) = Fixture::new();
        let serving = tokio::spawn(server.serve(backend.clone(), std::future::pending::<()>()));
        send(&mut client, 1, json!({"method":"subscribe_audit"})).await;
        assert_eq!(receive(&mut client).await, ok_reply(1, json!({"subscribed":true})));

        let event = AuditEvent {
            timestamp_ms: 1,
            location: BrowserLocation::Host,
            owner_session: None,
            handle_id: Some("fixture".into()),
            idempotency_key: None,
            handoff_id: None,
            origin: AuditOrigin::from_url("https://alice:canary@example.test/private?token=canary"),
            action_kind: AuditActionKind::Open,
            outcome: AuditOutcome::from(&BrowserError::PolicyDenied("canary".into())),
            approval_source: None,
            artifact_blake3: None,
        };
        backend.audit.record(AuditEvent {
            idempotency_key: Some("x".repeat(CONTROL_MAX_FRAME)),
            ..event.clone()
        });
        backend.audit.record(event.clone());
        let frame = receive(&mut client).await;
        assert_eq!(frame, json!({"event":"audit","audit":event}));
        assert_eq!(frame["audit"]["origin"], "https://example.test");
        assert!(!frame.to_string().contains("canary"));

        drop(client);
        assert_eq!(timeout(Duration::from_secs(5), serving).await.unwrap().unwrap().unwrap(), None);
    }

    #[tokio::test]
    async fn control_socket_rejects_live_replacement_streams_changes_and_unlinks() {
        let root = tempfile::Builder::new()
            .prefix("ob-")
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in("/tmp")
            .unwrap();
        let path = root.path().join("control.sock");
        let first = ControlServer::bind(&path).unwrap();
        assert!(ControlServer::bind(&path).is_err());
        let (backend, _) = Fixture::new();
        let (stop, stopped) = oneshot::channel();
        let serving = tokio::spawn(first.serve(backend.clone(), stopped));
        let client = ControlClient::new(path.clone());
        let closed = client
            .request(br#"{"method":"close_session_tabs","params":{"owner_session":"job"}}"#)
            .await
            .unwrap();
        assert_eq!(closed["result"]["closed"], 1);
        let mut stream = socket::connect(&path).await.unwrap();
        send(&mut stream, 8, json!({"method":"subscribe_handoffs"})).await;
        let subscribed = read::<Value>(&mut stream).await.unwrap().unwrap();
        assert_eq!(subscribed["result"]["subscribed"], true);
        backend
            .handoffs
            .send(ControlEvent::HandoffStateChanged {
                handle: handle(),
                state: HandoffState::Active,
            })
            .unwrap();
        let event = read::<Value>(&mut stream).await.unwrap().unwrap();
        assert_eq!(event["event"], "handoff_state_changed");
        stop.send(()).unwrap();
        serving.await.unwrap().unwrap();
        assert!(!path.exists());
    }

    #[tokio::test]
    async fn inherited_stream_multiplexes_replies_and_subscriptions_while_writer_is_blocked() {
        let (client, server) = StdStream::pair().unwrap();
        let fd = server.as_raw_fd();
        let buffer_size: libc::c_int = 4096;
        // SAFETY: The fd is open and the socket option points to an initialized integer.
        unsafe {
            assert_eq!(libc::fcntl(fd, libc::F_SETFD, 0), 0);
            assert_eq!(
                libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_SNDBUF, (&raw const buffer_size).cast(), 4),
                0
            );
        }
        let server = ControlServer::from_fd(server.into()).unwrap();
        // SAFETY: The server owns this fd throughout these queries.
        unsafe {
            assert_eq!(libc::fcntl(fd, libc::F_GETFD) & libc::FD_CLOEXEC, libc::FD_CLOEXEC);
            assert_eq!(libc::fcntl(fd, libc::F_GETFL) & libc::O_NONBLOCK, libc::O_NONBLOCK);
        }
        client.set_nonblocking(true).unwrap();
        let mut client = UnixStream::from_std(client).unwrap();
        let (backend, mut operations) = Fixture::new();
        let serving = tokio::spawn(server.serve(backend.clone(), std::future::pending::<()>()));
        send(&mut client, 1, json!({"method":"subscribe_handoffs"})).await;
        assert_eq!(receive(&mut client).await, ok_reply(1, json!({"subscribed":true})));
        send(&mut client, 2, json!({"method":"screencast_start","params":{
            "handle":handle(),"handoff_id":"fixture","config":{"format":{"format":"jpeg","quality":75},"max_width":480,"max_height":480,"every_nth_frame":1}
        }})).await;
        assert_eq!(receive(&mut client).await, ok_reply(2, json!({"subscribed":true})));
        exercise_backpressure(&mut client, &backend, &mut operations).await;
        drop(client);
        assert_eq!(timeout(Duration::from_secs(5), serving).await.unwrap().unwrap().unwrap(), None);
        assert!(backend.shutdown.load(Ordering::Relaxed));
        assert_eq!(backend.handoffs.receiver_count(), 0);
        assert_eq!(backend.frames.receiver_count(), 0);
    }

    async fn exercise_backpressure(client: &mut UnixStream, backend: &Fixture, operations: &mut mpsc::UnboundedReceiver<&'static str>) {
        let frame = ControlEvent::ScreencastFrame {
            frame: ScreenshotArtifact {
                format: ScreenshotFormat::Jpeg { quality: 75 },
                mime_type: "image/jpeg".into(),
                width: 480,
                height: 480,
                image_bytes: vec![1; 256 * 1024],
                blake3_hex: String::new(),
            },
        };
        backend.frames.send(frame.clone()).unwrap();
        let bytes = timeout(Duration::from_secs(5), client.read_u32_le()).await.unwrap().unwrap();
        for _ in 0..16 {
            backend.frames.send(frame.clone()).unwrap();
        }
        send(client, 3, json!({"method":"screencast_input","params":{"handle":handle(),"handoff_id":"fixture","event":{"kind":"insert_text","data":"fixture"}}})).await;
        send(
            client,
            4,
            json!({"method":"screencast_stop","params":{"handle":handle(),"handoff_id":"fixture"}}),
        )
        .await;
        for id in 5..=6 {
            send(client, id, json!({"method":"close_session_tabs","params":{"owner_session":"job"}})).await;
        }
        send(
            client,
            7,
            json!({"method":"resolve_handoff","params":{"handle":handle(),"handoff_id":"fixture","resolution":"continue"}}),
        )
        .await;
        let mut executed = Vec::new();
        for _ in 0..4 {
            executed.push(timeout(Duration::from_secs(5), operations.recv()).await.unwrap().unwrap());
        }
        executed.sort_unstable();
        assert_eq!(executed, ["close", "close", "input", "stop"]);
        let mut packet = vec![0; bytes as usize];
        timeout(Duration::from_secs(5), client.read_exact(&mut packet))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(serde_json::from_slice::<Value>(&packet).unwrap()["event"], "screencast_frame");
        let mut replies = BTreeSet::new();
        let mut saw_handoff = false;
        let mut extra_frames = 0;
        while replies.len() < 5 || !saw_handoff {
            let message = receive(client).await;
            match message["event"].as_str() {
                Some("handoff_state_changed") => saw_handoff = true,
                Some("screencast_frame") => extra_frames += 1,
                event => {
                    assert_eq!(event, None);
                    assert_eq!(message["type"], "control_reply");
                    assert_eq!(message["ok"], true);
                    assert!(replies.insert(message["id"].as_u64().unwrap()));
                }
            }
        }
        assert_eq!(replies, (3..=7).collect());
        assert!(extra_frames < 16);
    }

    #[tokio::test]
    async fn inherited_stream_rejects_other_descriptor_types() {
        let root = tempfile::Builder::new()
            .prefix("ob-")
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in("/tmp")
            .unwrap();
        let file = std::fs::File::create(root.path().join("file")).unwrap();
        let (pipe, _write) = std::io::pipe().unwrap();
        let listener = StdListener::bind(root.path().join("listener")).unwrap();
        let (datagram, _peer) = UnixDatagram::pair().unwrap();
        // SAFETY: socket creates an owned fd that is transferred once into the array.
        let unconnected = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
        assert!(unconnected >= 3);
        let unconnected = unsafe { OwnedFd::from_raw_fd(unconnected) };
        let pair = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let tcp = std::net::TcpStream::connect(pair.local_addr().unwrap()).unwrap();
        for invalid in [file.into(), pipe.into(), listener.into(), datagram.into(), unconnected, tcp.into()] {
            assert!(matches!(ControlServer::from_fd(invalid), Err(BrowserError::PolicyDenied(_))));
        }
    }
}
