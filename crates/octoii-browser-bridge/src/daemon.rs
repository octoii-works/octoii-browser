use std::{
    collections::HashMap,
    net::IpAddr,
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use octoii_browser_core::{
    ActionResult, BrowserAction, BrowserError, BrowserHandle, BrowserLocation, ConsoleEntry, DiagnosticsBatch, HandoffRequest,
    HandoffResolution, HandoffState, ObserveRequest, OpenRequest, OriginMode, OriginPattern, OriginPolicy, PageView, Sanitizer,
    ScreenshotArtifact,
};
use serde::Serialize;
use serde_json::Value;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::UnixStream,
    sync::{mpsc, oneshot},
    task::JoinSet,
    time::{Instant, interval, timeout},
};
use url::{Host, Url};

use crate::{
    lease::{MAX_HANDOFF_SECS, TabLeaseKind, TabLeaseTable, state_id},
    protocol::{
        BRIDGE_MAX_FRAME, BeginParams, BridgeEvent, BridgeFrame, BridgeMethod, EXTENSION_MAX_FRAME, HandleParams, HandleRequest,
        ObservedTab, OpenedTab, PROTOCOL_VERSION, Selection, TabParams, TabRequest, ValidateParams, WaitParams, bad_message, decode,
        encode, read_frame, write_frame,
    },
    socket::{BoundSocket, authenticate},
};

const CALL_TIMEOUT: Duration = Duration::from_secs(15);
type Replies = Mutex<HashMap<u64, oneshot::Sender<BridgeFrame>>>;

#[derive(Debug)]
pub struct BridgeDaemon {
    socket: BoundSocket,
    policy: OriginPolicy,
}

#[derive(Debug)]
struct Session {
    baseline: OriginPolicy,
    approved: Mutex<Vec<OriginPattern>>,
    ready: AtomicBool,
    requests: mpsc::Sender<BridgeFrame>,
    replies: Replies,
    serial: AtomicU64,
    leases: Mutex<TabLeaseTable>,
    citations: Mutex<HashMap<i64, (u64, Selection)>>,
    citation_seq: AtomicU64,
}

#[derive(Clone, Copy)]
enum Scope {
    Granted,
    Lending,
    Tab(i64),
}

impl BridgeDaemon {
    /// # Errors
    /// Returns an error if the socket cannot be bound securely.
    pub fn bind(path: &Path, policy: OriginPolicy) -> Result<Self, BrowserError> {
        Ok(Self {
            socket: BoundSocket::bind(path)?,
            policy,
        })
    }

    /// Serve authenticated socket clients until Native Messaging disconnects.
    ///
    /// # Errors
    /// Returns an error for malformed extension messages or failed transport I/O.
    pub async fn serve(self, reader: impl AsyncRead + Unpin, writer: impl AsyncWrite + Unpin) -> Result<(), BrowserError> {
        let (requests, outbound) = mpsc::channel(64);
        let session = Arc::new(Session {
            baseline: self.policy,
            approved: Mutex::new(Vec::new()),
            ready: AtomicBool::new(false),
            requests,
            replies: Replies::default(),
            serial: AtomicU64::new(1),
            leases: Mutex::new(TabLeaseTable::default()),
            citations: Mutex::new(HashMap::new()),
            citation_seq: AtomicU64::new(0),
        });
        tokio::select! {
            result = native_read(reader, session.clone()) => result,
            result = native_write(writer, outbound) => result,
            result = accept_clients(&self.socket, session.clone()) => result,
            () = expire(session) => unreachable!("expiry task runs until the connection closes"),
        }
    }
}

async fn native_read(mut reader: impl AsyncRead + Unpin, session: Arc<Session>) -> Result<(), BrowserError> {
    let mut validators = JoinSet::new();
    loop {
        tokio::select! {
            // Frame reads own all their bytes until they finish. Validation tasks
            // reply independently so an extension can ask while handling an RPC.
            result = read_frame(&mut reader, BRIDGE_MAX_FRAME) => {
                let Some(frame) = result? else { return Ok(()) };
                match frame {
                    BridgeFrame::Response {id, ..} => {
                        let response = session.replies.lock().expect("bridge replies").remove(&id);
                        if let Some(response) = response {
                            let _ = response.send(frame);
                        }
                    }
                    BridgeFrame::Event {event} => session.event(event).await?,
                    BridgeFrame::Request {id, method: BridgeMethod::ValidateUrl, params} => {
                        let session = session.clone();
                        while validators.try_join_next().is_some() {}
                        if validators.len() >= 32 {
                            session.enqueue(BridgeFrame::reply(id, Err(BrowserError::Timeout))).await?;
                        } else {
                            validators.spawn(async move {
                                let result = session.validate(params).await;
                                session.enqueue(BridgeFrame::reply(id, result)).await
                            });
                        }
                    }
                    BridgeFrame::Request { .. } => return Err(bad_message()),
                }
            }
        }
    }
}

async fn native_write(mut writer: impl AsyncWrite + Unpin, mut requests: mpsc::Receiver<BridgeFrame>) -> Result<(), BrowserError> {
    while let Some(request) = requests.recv().await {
        write_frame(&mut writer, &request, EXTENSION_MAX_FRAME).await?;
    }
    Ok(())
}

async fn accept_clients(socket: &BoundSocket, session: Arc<Session>) -> Result<(), BrowserError> {
    let mut clients = JoinSet::new();
    loop {
        tokio::select! {
            accepted = socket.listener.accept() => {
                let (stream, _) = accepted.map_err(|error| crate::protocol::io_error(&error))?;
                if authenticate(&stream).is_err() {
                    eprintln!("octoii-browser: rejected an unauthenticated bridge peer");
                } else if clients.len() < 128 {
                    clients.spawn(client(stream, session.clone()));
                }
            }
            _ = clients.join_next(), if !clients.is_empty() => {}
        }
    }
}

async fn client(mut stream: UnixStream, session: Arc<Session>) {
    let Ok(Ok(Some(BridgeFrame::Request { id, method, params }))) = timeout(CALL_TIMEOUT, read_frame(&mut stream, BRIDGE_MAX_FRAME)).await
    else {
        return;
    };
    let outcome = session.client_request(method, params).await;
    let reply = BridgeFrame::reply(id, outcome);
    if matches!(
        write_frame(&mut stream, &reply, BRIDGE_MAX_FRAME).await,
        Err(BrowserError::PayloadTooLarge)
    ) {
        let _ = write_frame(
            &mut stream,
            &BridgeFrame::reply(id, Err(BrowserError::PayloadTooLarge)),
            BRIDGE_MAX_FRAME,
        )
        .await;
    }
}

impl Session {
    async fn enqueue(&self, frame: BridgeFrame) -> Result<(), BrowserError> {
        self.requests.send(frame).await.map_err(|_| unavailable())
    }

    async fn native(&self, method: BridgeMethod, params: impl Serialize) -> Result<Value, BrowserError> {
        let id = self.serial.fetch_add(1, Ordering::Relaxed);
        let params = encode(params)?;
        if serde_json::to_vec(&params).map_err(|_| bad_message())?.len() > EXTENSION_MAX_FRAME - 128 {
            return Err(BrowserError::PayloadTooLarge);
        }
        let (sender, receiver) = oneshot::channel();
        self.replies.lock().expect("bridge replies").insert(id, sender);
        let _pending = Pending {
            id,
            replies: &self.replies,
        };
        timeout(CALL_TIMEOUT, async {
            self.enqueue(BridgeFrame::Request { id, method, params }).await?;
            receiver.await.map_err(|_| unavailable())?.into_result(id)
        })
        .await
        .map_err(|_| BrowserError::Timeout)?
    }

    fn privileges(&self, raw: &str, scope: Scope) -> Result<Url, BrowserError> {
        if !self.ready.load(Ordering::Acquire) {
            return Err(unavailable());
        }
        let parsed = Url::parse(raw).map_err(|_| BrowserError::InvalidUrl)?;
        let origin = parsed.origin();
        let mut policy = self.baseline.clone();
        let configured = policy.mode == OriginMode::PublicInternet || !policy.allowed_origins.is_empty();
        if configured {
            policy.check_url(raw)?;
        }
        policy.mode = OriginMode::AllowlistOnly;
        policy.allowed_origins.clone_from(&self.approved.lock().expect("origin grants"));
        if let Scope::Tab(tab_id) = scope {
            let leases = self.leases.lock().expect("tab leases");
            let lease = leases.tab(tab_id)?;
            lease.check_origin(&origin)?;
            if matches!(lease.kind, TabLeaseKind::UserLent) {
                policy.allowed_origins.push(lease.origin.ascii_serialization().parse()?);
            }
        } else if matches!(scope, Scope::Lending) {
            policy.allowed_origins.push(origin.ascii_serialization().parse()?);
        }
        policy.check_url(raw)
    }

    async fn checked_url(&self, raw: &str, scope: Scope) -> Result<Url, BrowserError> {
        let url = self.privileges(raw, scope)?;
        if let Some(Host::Domain(host)) = url.host() {
            let port = url.port_or_known_default().ok_or(BrowserError::InvalidUrl)?;
            let name = host.trim_end_matches('.');
            let ips = if name == "localhost" || name.ends_with(".localhost") {
                vec![IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)]
            } else {
                timeout(Duration::from_secs(3), tokio::net::lookup_host((host, port)))
                    .await
                    .map_err(|_| BrowserError::Timeout)?
                    .map_err(|_| BrowserError::PolicyDenied("could not resolve tab origin".into()))?
                    .map(|address| address.ip())
                    .collect()
            };
            self.baseline.check_resolved_ips(&url, &ips)?;
        }
        Ok(url)
    }

    async fn validate(&self, params: Value) -> Result<Value, BrowserError> {
        let (scope, url) = match decode(params)? {
            ValidateParams::Granted { url } => (Scope::Granted, url),
            ValidateParams::Lending { url } => (Scope::Lending, url),
            ValidateParams::Tab { tab_id, url } => (Scope::Tab(tab_id), url),
        };
        let url = self.checked_url(&url, scope).await?;
        encode(url.origin().ascii_serialization())
    }

    async fn event(&self, event: BridgeEvent) -> Result<(), BrowserError> {
        match event {
            BridgeEvent::ExtensionHello { version, allowed_origins } => {
                if version != PROTOCOL_VERSION || self.ready.load(Ordering::Acquire) {
                    return Err(bad_message());
                }
                self.update_origins(&allowed_origins)?;
                self.ready.store(true, Ordering::Release);
            }
            _ if !self.ready.load(Ordering::Acquire) => return Err(bad_message()),
            BridgeEvent::PolicyChanged { allowed_origins } => self.update_origins(&allowed_origins)?,
            BridgeEvent::TabLent { tab_id, url } => {
                if let Ok(url) = self.checked_url(&url, Scope::Lending).await {
                    self.leases.lock().expect("tab leases").insert_lent(tab_id, url.origin())?;
                }
            }
            BridgeEvent::TabClosed { tab_id } | BridgeEvent::TabReclaimed { tab_id } => self.revoke(tab_id),
            BridgeEvent::TabNavigated { tab_id, url } => {
                if self.checked_url(&url, Scope::Tab(tab_id)).await.is_err() {
                    self.revoke(tab_id);
                }
            }
            BridgeEvent::HandoffResolved {
                tab_id,
                handoff_id,
                resolution,
                url,
            } => {
                let resolution = match resolution {
                    HandoffResolution::Continue => {
                        if let Some(url) = url
                            && self.checked_url(&url, Scope::Tab(tab_id)).await.is_ok()
                        {
                            HandoffResolution::Continue
                        } else {
                            HandoffResolution::Reclaim
                        }
                    }
                    HandoffResolution::Reclaim => HandoffResolution::Reclaim,
                };
                self.leases.lock().expect("tab leases").resolve(tab_id, &handoff_id, resolution);
            }
            BridgeEvent::CiteSelected { tab_id, selection } => {
                if self.leases.lock().expect("tab leases").tab(tab_id).is_ok() {
                    let seq = self.citation_seq.fetch_add(1, Ordering::Relaxed) + 1;
                    self.citations.lock().expect("cites").insert(tab_id, (seq, selection));
                }
            }
        }
        Ok(())
    }

    fn update_origins(&self, names: &[String]) -> Result<(), BrowserError> {
        if names.len() > 256 || names.iter().any(|name| name.len() > 2_048 || name.contains('*')) {
            return Err(bad_message());
        }
        let patterns = names.iter().map(|name| name.parse()).collect::<Result<_, _>>()?;
        *self.approved.lock().expect("origin grants") = patterns;
        Ok(())
    }

    fn revoke(&self, tab_id: i64) {
        self.leases.lock().expect("tab leases").revoke(tab_id);
        self.citations.lock().expect("cites").remove(&tab_id);
    }

    async fn client_request(&self, method: BridgeMethod, params: Value) -> Result<Value, BrowserError> {
        if !self.ready.load(Ordering::Acquire) {
            return Err(unavailable());
        }
        match method {
            BridgeMethod::List => {
                let _: Empty = decode(params)?;
                encode(self.leases.lock().expect("tab leases").list())
            }
            BridgeMethod::Open => self.open(decode(params)?).await,
            BridgeMethod::HandoffWait => self.wait(decode(params)?).await,
            BridgeMethod::Observe => {
                let HandleRequest { handle, request } = decode(params)?;
                self.observe(&handle, request).await
            }
            BridgeMethod::Act => {
                let HandleRequest { handle, request } = decode(params)?;
                self.act(&handle, request).await
            }
            BridgeMethod::HandoffBegin => {
                let HandleRequest { handle, request } = decode(params)?;
                self.handoff(&handle, request).await
            }
            BridgeMethod::Close => self.close(decode(params)?).await,
            BridgeMethod::Release | BridgeMethod::ValidateUrl => Err(bad_message()),
        }
    }

    async fn open(&self, mut request: OpenRequest) -> Result<Value, BrowserError> {
        if request.location != BrowserLocation::UserBrowser {
            return Err(BrowserError::PolicyDenied("request targets a different backend".into()));
        }
        if let Some(viewport) = request.viewport {
            viewport.validate()?;
        }
        let expected = self.checked_url(&request.url, Scope::Granted).await?;
        request.url = expected.as_str().into();
        request.label = request.label.map(|label| Sanitizer::sanitize_text(&label, 256).0);
        let ttl = request.idle_ttl_secs;
        let opened: OpenedTab = decode(self.native(BridgeMethod::Open, request).await?)?;
        let final_url = self.checked_url(&opened.url, Scope::Granted).await;
        if opened.group_id < 0 || !final_url.is_ok_and(|url| url.origin() == expected.origin()) {
            let _ = self.native(BridgeMethod::Close, TabParams { tab_id: opened.tab_id }).await;
            return Err(BrowserError::PolicyDenied("new tab failed to acquire a lease".into()));
        }
        encode(
            self.leases
                .lock()
                .expect("tab leases")
                .insert_agent(opened.tab_id, ttl, expected.origin())?,
        )
    }

    async fn operation(&self, handle: &BrowserHandle) -> Result<(i64, tokio::sync::OwnedMutexGuard<()>), BrowserError> {
        let (tab_id, ops) = {
            let leases = self.leases.lock().expect("tab leases");
            let (id, lease) = leases.get(handle)?;
            (id, lease.operations.clone())
        };
        let guard = ops.lock_owned().await;
        let mut leases = self.leases.lock().expect("tab leases");
        leases.get(handle)?;
        leases.touch(tab_id);
        Ok((tab_id, guard))
    }

    fn active(&self, handle: &BrowserHandle) -> Result<(), BrowserError> {
        self.leases.lock().expect("tab leases").get(handle)?.1.check_active()
    }

    async fn observe(&self, handle: &BrowserHandle, request: ObserveRequest) -> Result<Value, BrowserError> {
        let (tab_id, _operation) = self.operation(handle).await?;
        let state = self.leases.lock().expect("tab leases").get(handle)?.1.state();
        if matches!(state, HandoffState::WaitingForHuman { .. }) {
            return encode(blank_view(handle.clone(), state));
        }
        let request = request.bounded();
        let data = self.native(BridgeMethod::Observe, TabRequest { tab_id, request }).await?;
        let page: ObservedTab = decode(data)?;
        if self.checked_url(&page.url, Scope::Tab(tab_id)).await.is_err() {
            self.revoke(tab_id);
            return Err(BrowserError::TabNotLeased);
        }
        self.active(handle)?;
        encode(self.sanitize_page(handle.clone(), state, page, request)?)
    }

    fn sanitize_page(
        &self,
        handle: BrowserHandle,
        state: HandoffState,
        page: ObservedTab,
        request: ObserveRequest,
    ) -> Result<PageView, BrowserError> {
        let mut view = blank_view(handle, state);
        view.url = Sanitizer::sanitize_url(&page.url);
        view.title = clean(&page.title);
        view.epoch = page.epoch;
        if request.include_text
            && let Some(text) = page.text
        {
            let (text, truncated) = Sanitizer::sanitize_text(&text, request.max_text_bytes);
            view.text = Some(text);
            view.text_truncated = page.text_truncated || truncated;
        }
        if request.include_a11y {
            view.a11y_truncated = page.a11y_truncated || page.a11y.len() > request.max_a11y_nodes;
            view.a11y = page
                .a11y
                .into_iter()
                .take(request.max_a11y_nodes)
                .map(|mut node| {
                    node.ref_id = clean(&node.ref_id);
                    node.name = clean(&node.name);
                    node.role = clean(&node.role);
                    node.value = node.value.as_deref().map(clean);
                    node.description = node.description.as_deref().map(clean);
                    node
                })
                .collect();
        }
        if request.include_screenshot
            && let Some(encoded) = page.screenshot
        {
            let png = STANDARD.decode(encoded).map_err(|_| bad_message())?;
            view.screenshot = Some(ScreenshotArtifact::from_png(png, request.max_screenshot_bytes)?);
        }
        let tab_id = view.handle.target_id.parse().map_err(|_| BrowserError::TabNotLeased)?;
        let cites = self.citations.lock().expect("cites");
        if let Some((seq, citation)) = cites.get(&tab_id) {
            view.next_diag_cursor = *seq;
            if *seq > request.diag_cursor.unwrap_or_default() {
                let description = format!("{} {} {}", citation.tag_name, citation.selector, citation.text);
                view.diagnostics.console.push(ConsoleEntry {
                    seq: *seq,
                    level: "cite".into(),
                    text: clean(&description),
                    timestamp_ms: 0,
                });
            }
        }
        Ok(view)
    }

    async fn act(&self, handle: &BrowserHandle, request: BrowserAction) -> Result<Value, BrowserError> {
        let (tab_id, _operation) = self.operation(handle).await?;
        self.active(handle)?;
        request.validate()?;
        if let BrowserAction::Navigate { url } = &request {
            self.checked_url(url, Scope::Tab(tab_id)).await?;
        }
        let result: ActionResult = decode(self.native(BridgeMethod::Act, TabRequest { tab_id, request }).await?)?;
        self.active(handle)?;
        // This backend exposes closed actions and no bridge-provided arbitrary result.
        if result.value.is_some() {
            return Err(bad_message());
        }
        encode(result)
    }

    async fn handoff(&self, handle: &BrowserHandle, request: HandoffRequest) -> Result<Value, BrowserError> {
        let (tab_id, _operation) = self.operation(handle).await?;
        let state = self.leases.lock().expect("tab leases").begin(tab_id, request)?;
        let result = self
            .native(
                BridgeMethod::HandoffBegin,
                BeginParams {
                    tab_id,
                    state: state.clone(),
                },
            )
            .await;
        if let Err(error) = result {
            self.revoke(tab_id);
            return Err(error);
        }
        encode(state)
    }

    async fn wait(&self, params: WaitParams) -> Result<Value, BrowserError> {
        let mut state = self.leases.lock().expect("tab leases").wait(&params.handle, &params.handoff_id)?;
        let value = timeout(
            Duration::from_secs(MAX_HANDOFF_SECS + 1),
            state.wait_for(|state| !matches!(state, HandoffState::WaitingForHuman {handoff_id, ..} if *handoff_id == params.handoff_id)),
        )
        .await
        .map_err(|_| BrowserError::Timeout)?
        .map_err(|_| unavailable())?
        .clone();
        if state_id(&value) != Some(&params.handoff_id) {
            return Err(BrowserError::HandleNotFound);
        }
        encode(value)
    }

    async fn close(&self, params: HandleParams) -> Result<Value, BrowserError> {
        let (tab_id, _operation) = self.operation(&params.handle).await?;
        self.active(&params.handle)?;
        self.native(BridgeMethod::Close, TabParams { tab_id }).await?;
        self.revoke(tab_id);
        Ok(Value::Null)
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Empty {}

struct Pending<'a> {
    id: u64,
    replies: &'a Replies,
}

impl Drop for Pending<'_> {
    fn drop(&mut self) {
        self.replies.lock().expect("bridge replies").remove(&self.id);
    }
}

async fn expire(session: Arc<Session>) {
    let mut tick = interval(Duration::from_millis(200));
    loop {
        tick.tick().await;
        let expired = session.leases.lock().expect("tab leases").expired();
        for tab_id in expired {
            let expired = {
                let table = session.leases.lock().expect("tab leases");
                table.tab(tab_id).ok().and_then(|lease| {
                    let guard = lease.operations.clone().try_lock_owned().ok()?;
                    if !lease.expired(Instant::now()) {
                        return None;
                    }
                    let method = if lease.waiting() {
                        BridgeMethod::Release
                    } else {
                        BridgeMethod::Close
                    };
                    Some((method, guard))
                })
            };
            if let Some((method, _guard)) = expired {
                session.revoke(tab_id);
                let _ = session.native(method, TabParams { tab_id }).await;
            }
        }
    }
}

fn blank_view(handle: BrowserHandle, state: HandoffState) -> PageView {
    PageView {
        handle,
        url: String::new(),
        title: String::new(),
        epoch: 0,
        viewport: octoii_browser_core::ViewportMetrics::default(),
        text: None,
        text_truncated: false,
        a11y: Vec::new(),
        a11y_truncated: false,
        screenshot: None,
        downloads: Vec::new(),
        diagnostics: DiagnosticsBatch::default(),
        next_diag_cursor: 0,
        handoff: Some(state),
    }
}

fn clean(text: &str) -> String {
    Sanitizer::sanitize_text(text, 2_048).0
}

fn unavailable() -> BrowserError {
    BrowserError::BackendUnavailable("Chromium extension is not connected".into())
}
