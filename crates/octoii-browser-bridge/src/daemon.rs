use std::{
    collections::{BTreeSet, HashMap},
    net::IpAddr,
    path::Path,
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};

use octoii_browser_cdp::{CdpPage, CdpTransport, UploadPolicy};
use octoii_browser_core::{
    BoxFuture, BrowserAction, BrowserError, BrowserHandle, BrowserLocation, CdpMethodPolicy, DiagnosticsBatch, HandoffRequest,
    HandoffResolution, HandoffState, ObserveRequest, OpenRequest, OriginMode, OriginPolicy, PageView, Sanitizer, SessionId, Viewport,
};
use serde::Serialize;
use serde_json::{Value, json};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::UnixStream,
    sync::{mpsc, oneshot},
    task::JoinSet,
    time::{Instant, interval, timeout},
};
use url::{Host, Origin, Url};

use crate::{
    grants::{OriginGrants, exact_origin},
    lease::{MAX_HANDOFF_SECS, TabLeaseKind, TabLeaseTable, state_id},
    protocol::{
        BRIDGE_MAX_FRAME, BeginParams, BridgeEvent, BridgeFrame, BridgeMethod, EXTENSION_MAX_FRAME, HandleParams, HandleRequest,
        NativeOpen, OpenedTab, PROTOCOL_VERSION, TabParams, ValidateParams, WaitParams, bad_message, decode, encode, read_frame,
        write_frame,
    },
    socket::{BoundSocket, authenticate},
};

const CALL_TIMEOUT: Duration = Duration::from_secs(15);
type Replies = Mutex<HashMap<u64, oneshot::Sender<BridgeFrame>>>;

#[derive(Debug)]
pub struct BridgeDaemon {
    socket: BoundSocket,
    policy: OriginPolicy,
    grants: OriginGrants,
    uploads: UploadPolicy,
}

#[derive(Debug)]
struct Session {
    baseline: OriginPolicy,
    approved: Mutex<BTreeSet<String>>,
    grants: OriginGrants,
    uploads: UploadPolicy,
    ready: AtomicBool,
    requests: mpsc::Sender<BridgeFrame>,
    replies: Replies,
    serial: AtomicU64,
    leases: Mutex<TabLeaseTable>,
}

#[derive(Debug)]
pub(crate) struct NativeTabTransport {
    tab_id: i64,
    session: Weak<Session>,
}

impl CdpTransport for NativeTabTransport {
    fn call(&self, method: &'static str, params: Value) -> BoxFuture<'_, Result<Value, BrowserError>> {
        Box::pin(async move {
            if !CdpMethodPolicy::is_allowed_method(method) {
                return Err(BrowserError::PolicyDenied("CDP command is outside the tab allowlist".into()));
            }
            let session = self.session.upgrade().ok_or_else(unavailable)?;
            session
                .native(
                    BridgeMethod::CdpCall,
                    json!({"tab_id":self.tab_id,"command":method,"params":params}),
                )
                .await
        })
    }
}

type LeasedPage = Arc<CdpPage<NativeTabTransport>>;
type LeaseOperation<'a> = (i64, LeasedPage, LeaseActivity<'a>);

struct LeaseActivity<'a> {
    id: i64,
    leases: &'a Mutex<TabLeaseTable>,
    _operation: tokio::sync::OwnedMutexGuard<()>,
}

impl Drop for LeaseActivity<'_> {
    fn drop(&mut self) {
        self.leases.lock().expect("tab leases").touch(self.id);
    }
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
    pub fn bind(path: &Path, policy: OriginPolicy, uploads: UploadPolicy) -> Result<Self, BrowserError> {
        Ok(Self {
            socket: BoundSocket::bind(path)?,
            policy,
            grants: OriginGrants::default(),
            uploads,
        })
    }

    #[must_use]
    pub fn origin_grants(&self) -> OriginGrants {
        self.grants.clone()
    }

    /// Serve authenticated socket clients until Native Messaging disconnects.
    ///
    /// # Errors
    /// Returns an error for malformed extension messages or failed transport I/O.
    pub async fn serve(self, reader: impl AsyncRead + Unpin, writer: impl AsyncWrite + Unpin) -> Result<(), BrowserError> {
        let (requests, outbound) = mpsc::channel(64);
        let (notifications, events) = mpsc::channel(256);
        let session = Arc::new(Session {
            baseline: self.policy,
            approved: Mutex::default(),
            grants: self.grants,
            uploads: self.uploads,
            ready: AtomicBool::new(false),
            requests,
            replies: Replies::default(),
            serial: AtomicU64::new(1),
            leases: Mutex::new(TabLeaseTable::default()),
        });
        tokio::select! {
            result = native_read(reader, session.clone(), notifications) => result,
            result = native_events(events, session.clone()) => result,
            result = native_write(writer, outbound) => result,
            result = accept_clients(&self.socket, session.clone()) => result,
            () = expire(session) => unreachable!("expiry task runs until the connection closes"),
        }
    }
}

async fn native_read(
    mut reader: impl AsyncRead + Unpin,
    session: Arc<Session>,
    events: mpsc::Sender<BridgeEvent>,
) -> Result<(), BrowserError> {
    let mut validators = JoinSet::new();
    while let Some(frame) = read_frame(&mut reader, BRIDGE_MAX_FRAME).await? {
        match frame {
            BridgeFrame::Response { id, .. } => {
                let sender = session.replies.lock().expect("bridge replies").remove(&id);
                if let Some(sender) = sender {
                    let _ = sender.send(frame);
                }
            }
            BridgeFrame::Event {
                event: BridgeEvent::CdpEvent { tab_id, method, params },
            } => {
                if CdpMethodPolicy::is_allowed_event(&method)
                    && let Some(page) = session.active_page(tab_id)
                {
                    page.event(&method, &params);
                }
            }
            BridgeFrame::Event { event } => {
                events
                    .try_send(event)
                    .map_err(|_| BrowserError::Protocol("too many native browser events".into()))?;
            }
            BridgeFrame::Request {
                id,
                method: BridgeMethod::ValidateUrl,
                params,
            } => {
                while validators.try_join_next().is_some() {}
                if validators.len() >= 32 {
                    session.enqueue(BridgeFrame::reply(id, Err(BrowserError::Timeout))).await?;
                } else {
                    let session = session.clone();
                    validators.spawn(async move {
                        let result = session.validate(params).await;
                        session.enqueue(BridgeFrame::reply(id, result)).await
                    });
                }
            }
            BridgeFrame::Request { .. } => return Err(bad_message()),
        }
    }
    Ok(())
}

async fn native_events(mut events: mpsc::Receiver<BridgeEvent>, session: Arc<Session>) -> Result<(), BrowserError> {
    while let Some(event) = events.recv().await {
        session.event(event).await?;
    }
    Ok(())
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

    async fn checked_url(&self, raw: &str, scope: Scope) -> Result<Url, BrowserError> {
        if !self.ready.load(Ordering::Acquire) {
            return Err(unavailable());
        }
        let url = self.baseline.check_user_lent_url(raw)?;
        let origin = url.origin();
        let lends = match scope {
            Scope::Granted => {
                let name = origin.ascii_serialization();
                if !self.grants.contains(&name) && !self.approved.lock().expect("origin grants").contains(&name) {
                    return Err(BrowserError::PolicyDenied("origin needs explicit approval".into()));
                }
                false
            }
            Scope::Lending => true,
            Scope::Tab(id) => {
                let table = self.leases.lock().expect("tab leases");
                let lease = table.tab(id)?;
                lease.check_origin(&origin)?;
                matches!(lease.kind, TabLeaseKind::UserLent)
            }
        };
        let apply_baseline = !lends && self.baseline != OriginPolicy::default();
        if apply_baseline {
            let mut policy = self.baseline.clone();
            if policy.mode != OriginMode::PublicInternet && policy.allowed_origins.is_empty() {
                policy.allowed_origins.push(origin.ascii_serialization().parse()?);
            }
            policy.check_url(raw)?;
        }
        if let Some(Host::Domain(host)) = url.host() {
            let ips = resolve_host(host, url.port_or_known_default().ok_or(BrowserError::InvalidUrl)?).await?;
            if apply_baseline {
                self.baseline.check_resolved_ips(&url, &ips)?;
            } else {
                self.baseline.check_user_lent_ips(&ips)?;
            }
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

    async fn event(self: &Arc<Self>, event: BridgeEvent) -> Result<(), BrowserError> {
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
                if self.lend(tab_id, &url).await.is_err() {
                    self.release(tab_id).await;
                }
            }
            BridgeEvent::TabClosed { tab_id } | BridgeEvent::TabReclaimed { tab_id } => self.revoke(tab_id),
            BridgeEvent::TabNavigated { tab_id, url } => {
                if self.page(tab_id).is_ok() && self.checked_url(&url, Scope::Tab(tab_id)).await.is_err() {
                    self.release(tab_id).await;
                }
            }
            BridgeEvent::HandoffResolved {
                tab_id,
                handoff_id,
                resolution,
                url,
            } => {
                self.resolve_handoff(tab_id, &handoff_id, resolution, url.as_deref()).await;
            }
            BridgeEvent::CiteSelected { tab_id, selection } => {
                if let Some(page) = self.active_page(tab_id) {
                    page.cite(&format!("{} {} {}", selection.tag_name, selection.selector, selection.text));
                }
            }
            BridgeEvent::CdpEvent { .. } => return Err(bad_message()),
            BridgeEvent::TabAdopted {
                tab_id,
                opener_id,
                url,
                group_id,
            } => {
                if self.adopt(tab_id, opener_id, &url, group_id).await.is_err() {
                    self.release(tab_id).await;
                }
            }
        }
        Ok(())
    }

    fn page(&self, id: i64) -> Result<LeasedPage, BrowserError> {
        self.leases.lock().expect("tab leases").tab(id).map(|lease| lease.page.clone())
    }

    fn active_page(&self, id: i64) -> Option<LeasedPage> {
        let leases = self.leases.lock().expect("tab leases");
        let lease = leases.tab(id).ok()?;
        lease.check_active().ok()?;
        Some(lease.page.clone())
    }

    async fn lend(self: &Arc<Self>, tab_id: i64, url: &str) -> Result<(), BrowserError> {
        let origin = self.checked_url(url, Scope::Lending).await?.origin();
        let page = self
            .leases
            .lock()
            .expect("tab leases")
            .insert_lent(tab_id, origin, self.transport(tab_id), self.uploads.clone())?;
        self.finish_attach(tab_id, &page, None).await
    }

    async fn adopt(self: &Arc<Self>, id: i64, opener: i64, url: &str, group: i64) -> Result<(), BrowserError> {
        if group < 0 || self.active_page(opener).is_none() {
            return Err(BrowserError::TabNotLeased);
        }
        let origin = self.checked_url(url, Scope::Tab(opener)).await?.origin();
        let parent = self.page(opener)?;
        let page = self.attach_agent(id, origin, parent.handle().owner_session.clone(), None).await?;
        self.leases.lock().expect("tab leases").record_child(opener, page.handle().clone())
    }

    async fn attach_agent(
        self: &Arc<Self>,
        id: i64,
        origin: Origin,
        owner: Option<String>,
        ttl: Option<u64>,
    ) -> Result<LeasedPage, BrowserError> {
        let page =
            self.leases
                .lock()
                .expect("tab leases")
                .insert_agent(id, ttl, owner, origin, self.transport(id), self.uploads.clone())?;
        self.finish_attach(id, &page, None).await?;
        Ok(page)
    }

    async fn finish_attach(&self, id: i64, page: &LeasedPage, viewport: Option<Viewport>) -> Result<(), BrowserError> {
        if let Err(error) = page.initialize(viewport).await {
            self.release(id).await;
            return Err(error);
        }
        self.leases.lock().expect("tab leases").ready(id)
    }

    async fn resolve_handoff(&self, id: i64, handoff_id: &str, resolution: HandoffResolution, url: Option<&str>) {
        let page = {
            let table = self.leases.lock().expect("tab leases");
            table
                .tab(id)
                .ok()
                .filter(|lease| lease.waiting() && state_id(&lease.state()) == Some(handoff_id))
                .map(|lease| lease.page.clone())
        };
        let Some(page) = page else { return };
        if matches!(resolution, HandoffResolution::Reclaim) {
            self.revoke(id);
            return;
        }
        if let Some(url) = url
            && self.checked_url(url, Scope::Tab(id)).await.is_ok()
            && page.initialize(None).await.is_ok()
        {
            self.leases
                .lock()
                .expect("tab leases")
                .resolve(id, handoff_id, HandoffResolution::Continue);
        } else {
            self.release(id).await;
        }
    }

    fn transport(self: &Arc<Self>, id: i64) -> NativeTabTransport {
        NativeTabTransport {
            tab_id: id,
            session: Arc::downgrade(self),
        }
    }

    fn update_origins(&self, names: &[String]) -> Result<(), BrowserError> {
        if names.len() > 256 {
            return Err(bad_message());
        }
        let patterns = names.iter().map(|name| exact_origin(name)).collect::<Result<_, _>>()?;
        *self.approved.lock().expect("origin grants") = patterns;
        Ok(())
    }

    fn revoke(&self, id: i64) {
        self.leases.lock().expect("tab leases").revoke(id);
    }

    async fn release(&self, id: i64) {
        self.revoke(id);
        let _ = self.native(BridgeMethod::Release, TabParams { tab_id: id }).await;
    }

    async fn client_request(self: &Arc<Self>, method: BridgeMethod, params: Value) -> Result<Value, BrowserError> {
        if !self.ready.load(Ordering::Acquire) {
            return Err(unavailable());
        }
        match method {
            BridgeMethod::List => {
                let ListParams { owner_session } = decode(params)?;
                if let Some(owner) = owner_session.as_deref() {
                    SessionId::validate(owner)?;
                }
                encode(self.leases.lock().expect("tab leases").list(owner_session.as_deref()))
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
            BridgeMethod::Release | BridgeMethod::ValidateUrl | BridgeMethod::CdpCall => Err(bad_message()),
        }
    }

    async fn open(self: &Arc<Self>, mut request: OpenRequest) -> Result<Value, BrowserError> {
        if request.location != BrowserLocation::UserBrowser {
            return Err(BrowserError::PolicyDenied("request targets a different backend".into()));
        }
        if let Some(viewport) = request.viewport {
            viewport.validate()?;
        }
        let expected = self.checked_url(&request.url, Scope::Granted).await?;
        let origin = expected.origin();
        request.url = expected.as_str().into();
        request.label = request.label.map(|label| Sanitizer::sanitize_text(&label, 256).0);
        let owner = request.owner_session.clone();
        if let Some(owner) = &owner {
            SessionId::validate(owner)?;
        }
        let ttl = request.idle_ttl_secs;
        let viewport = request.viewport;
        let opened: OpenedTab = decode(
            self.native(
                BridgeMethod::Open,
                NativeOpen {
                    request,
                    origin: origin.ascii_serialization(),
                },
            )
            .await?,
        )?;
        let final_url = self.checked_url(&opened.url, Scope::Granted).await;
        if opened.group_id < 0 || !final_url.is_ok_and(|url| url.origin() == origin) {
            let _ = self.native(BridgeMethod::Close, TabParams { tab_id: opened.tab_id }).await;
            return Err(BrowserError::PolicyDenied("new tab failed to acquire a lease".into()));
        }
        let id = opened.tab_id;
        let page =
            self.leases
                .lock()
                .expect("tab leases")
                .insert_agent(id, ttl, owner, origin, self.transport(id), self.uploads.clone())?;
        self.finish_attach(id, &page, viewport).await?;
        encode(page.handle())
    }

    async fn operation(&self, handle: &BrowserHandle) -> Result<LeaseOperation<'_>, BrowserError> {
        let (tab_id, ops) = {
            let leases = self.leases.lock().expect("tab leases");
            let (id, lease) = leases.get(handle)?;
            (id, lease.operations.clone())
        };
        let guard = ops.lock_owned().await;
        let mut leases = self.leases.lock().expect("tab leases");
        let page = leases.get(handle)?.1.page.clone();
        leases.touch(tab_id);
        Ok((
            tab_id,
            page,
            LeaseActivity {
                id: tab_id,
                leases: &self.leases,
                _operation: guard,
            },
        ))
    }

    fn active(&self, handle: &BrowserHandle) -> Result<(), BrowserError> {
        self.leases.lock().expect("tab leases").get(handle)?.1.check_active()
    }

    async fn observe(&self, handle: &BrowserHandle, request: ObserveRequest) -> Result<Value, BrowserError> {
        let (_, page, _operation) = self.operation(handle).await?;
        let state = self.leases.lock().expect("tab leases").get(handle)?.1.state();
        if matches!(state, HandoffState::WaitingForHuman { .. }) {
            return encode(blank_view(handle.clone(), state));
        }
        let mut view = page.observe(request).await?;
        self.active(handle)?;
        view.handoff = Some(state);
        encode(view)
    }

    async fn act(&self, handle: &BrowserHandle, action: BrowserAction) -> Result<Value, BrowserError> {
        let (id, page, _operation) = self.operation(handle).await?;
        self.active(handle)?;
        if let BrowserAction::Navigate { url } = &action {
            self.checked_url(url, Scope::Tab(id)).await?;
        }
        let mut result = page.act(action).await?;
        self.active(handle)?;
        result.spawned_handle = self.leases.lock().expect("tab leases").take_child(id);
        encode(result)
    }

    async fn handoff(&self, handle: &BrowserHandle, request: HandoffRequest) -> Result<Value, BrowserError> {
        let (tab_id, _, _operation) = self.operation(handle).await?;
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
        let (tab_id, _, _operation) = self.operation(&params.handle).await?;
        self.active(&params.handle)?;
        self.native(BridgeMethod::Close, TabParams { tab_id }).await?;
        self.revoke(tab_id);
        Ok(Value::Null)
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ListParams {
    owner_session: Option<String>,
}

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
        view: octoii_browser_core::ObserveView::Minimal,
        content: None,
        content_truncated: false,
        diagnostics_truncated: false,
        screenshot: None,
        downloads: Vec::new(),
        diagnostics: DiagnosticsBatch::default(),
        next_diag_cursor: 0,
        handoff: Some(state),
    }
}

async fn resolve_host(host: &str, port: u16) -> Result<Vec<IpAddr>, BrowserError> {
    let name = host.trim_end_matches('.');
    if name == "localhost" || name.ends_with(".localhost") {
        return Ok(vec![std::net::Ipv4Addr::LOCALHOST.into(), std::net::Ipv6Addr::LOCALHOST.into()]);
    }
    Ok(timeout(Duration::from_secs(3), tokio::net::lookup_host((host, port)))
        .await
        .map_err(|_| BrowserError::Timeout)?
        .map_err(|_| BrowserError::PolicyDenied("could not resolve tab origin".into()))?
        .map(|address| address.ip())
        .collect())
}

fn unavailable() -> BrowserError {
    BrowserError::BackendUnavailable("Chromium extension is not connected".into())
}
