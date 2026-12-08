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

use octoii_browser_cdp::{CdpPage, CdpTransport, TabQuota, TabSlot, UploadPolicy};
use octoii_browser_core::{
    AuditActionKind, AuditSink, BoxFuture, BrowserAction, BrowserError, BrowserHandle, BrowserLocation, CdpMethodPolicy, DiagnosticsBatch,
    HandoffRequest, HandoffResolution, HandoffState, ObserveRequest, OpenRequest, OriginMode, OriginPolicy, PageView, Sanitizer, SessionId,
};
use serde::Serialize;
use serde_json::{Value, json};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::UnixStream,
    sync::{Notify, mpsc, oneshot},
    task::JoinSet,
    time::{Instant, interval, timeout},
};
use url::{Host, Origin, Url};

use crate::{
    AuditFanout, ControlHandler,
    control::{self, SocketRequest},
    grants::{OriginGrants, exact_origin},
    lease::{MAX_HANDOFF_SECS, TabLeaseKind, TabLeaseTable, state_id},
    protocol::{
        BRIDGE_MAX_FRAME, BeginParams, BridgeEvent, BridgeFrame, BridgeMethod, EXTENSION_MAX_FRAME, HandleParams, HandleRequest,
        NativeOpen, OpenedTab, PROTOCOL_VERSION, TabParams, ValidateParams, WaitParams, bad_message, decode, encode, read_frame,
        write_frame,
    },
    socket::{BoundSocket, authenticate},
};

#[path = "remote.rs"]
mod remote;

const CALL_TIMEOUT: Duration = Duration::from_secs(15);
type Replies = Mutex<HashMap<u64, oneshot::Sender<BridgeFrame>>>;

pub struct BridgeDaemon {
    socket: BoundSocket,
    policy: OriginPolicy,
    grants: OriginGrants,
    uploads: UploadPolicy,
    quota: TabQuota,
    audit: AuditFanout,
}

impl std::fmt::Debug for BridgeDaemon {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BridgeDaemon").field("socket", &self.socket).finish_non_exhaustive()
    }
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
    quota: TabQuota,
    open_timeout: Notify,
    human: remote::HandoffBridge,
}

#[derive(Debug)]
pub(crate) struct NativeTabTransport {
    tab_id: i64,
    session: Weak<Session>,
}

impl CdpTransport for NativeTabTransport {
    fn call(&self, method: &'static str, params: Value) -> BoxFuture<'_, Result<Value, BrowserError>> {
        Box::pin(async move {
            let session = self.session.upgrade().ok_or_else(unavailable)?;
            let remote = session.leases.lock().expect("tab leases").tab(self.tab_id)?.remote_id.clone();
            if let Some(handoff_id) = remote {
                return session.remote_call(self.tab_id, &handoff_id, method, params).await;
            }
            if !CdpMethodPolicy::is_allowed_method(method) {
                return Err(BrowserError::PolicyDenied("CDP command is outside the tab allowlist".into()));
            }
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
    /// Returns an error if the quota is invalid or the socket cannot be bound securely.
    pub fn bind(path: &Path, policy: OriginPolicy, uploads: UploadPolicy, max_tabs_per_session: usize) -> Result<Self, BrowserError> {
        let quota = TabQuota::new(max_tabs_per_session)?;
        Ok(Self {
            socket: BoundSocket::bind(path)?,
            policy,
            grants: OriginGrants::default(),
            uploads,
            quota,
            audit: AuditFanout::default(),
        })
    }

    #[must_use]
    pub fn with_audit_sink(mut self, audit: Arc<dyn AuditSink>) -> Self {
        self.audit = AuditFanout::new(Some(audit));
        self
    }

    #[must_use]
    pub fn origin_grants(&self) -> OriginGrants {
        self.grants.clone()
    }

    /// Serve authenticated socket clients until Native Messaging disconnects.
    ///
    /// # Errors
    /// Returns an error for malformed extension messages or failed transport I/O.
    pub async fn serve(
        self,
        reader: impl AsyncRead + Unpin + Send + 'static,
        writer: impl AsyncWrite + Unpin + Send + 'static,
    ) -> Result<(), BrowserError> {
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
            quota: self.quota,
            open_timeout: Notify::new(),
            human: remote::HandoffBridge::new(self.audit),
        });
        let mut reader = tokio::spawn(native_read(reader, session.clone(), notifications));
        let mut writer = tokio::spawn(native_write(writer, outbound));
        let mut events = tokio::spawn(native_events(events, session.clone()));
        let mut sigterm =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).map_err(|error| crate::protocol::io_error(&error))?;
        let result = tokio::select! {
            result=&mut reader=>result.unwrap_or_else(|_|Err(unavailable())),
            result=&mut writer=>result.unwrap_or_else(|_|Err(unavailable())),
            result=&mut events=>result.unwrap_or_else(|_|Err(unavailable())),
            result=accept_clients(&self.socket,session.clone())=>result,
            ()=expire(session.clone())=>Ok(()),
            ()=session.open_timeout.notified()=>Err(BrowserError::Timeout),
            _=sigterm.recv()=>Ok(()),
        };
        if !reader.is_finished() && !writer.is_finished() {
            remote::RemoteControl(session.clone()).shutdown().await;
        }
        reader.abort();
        writer.abort();
        events.abort();
        result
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
                } else if CdpMethodPolicy::HANDOFF_SCREENCAST_EVENTS.contains(&method.as_str()) {
                    session.screencast_event(tab_id, &params);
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
    let Ok(Ok(Some(request))) = timeout(CALL_TIMEOUT, control::read::<SocketRequest>(&mut stream)).await else {
        return;
    };
    let (id, method, params) = match request {
        SocketRequest::Control { id, request } => {
            let _ = control::serve_connection(&mut stream, Some((id, *request)), Arc::new(remote::RemoteControl(session))).await;
            return;
        }
        SocketRequest::Request { id, method, params } => (id, method, params),
    };
    let outcome = if method == BridgeMethod::Open {
        let result = match decode(params) {
            Ok(request) => session.open(request, id, &mut stream).await,
            Err(error) => Err(error),
        };
        match result {
            Ok(()) => return,
            Err(error) => Err(error),
        }
    } else {
        session.client_request(method, params).await
    };
    let reply = BridgeFrame::reply(id, outcome);
    if matches!(
        write_frame(&mut stream, &reply, crate::CONTROL_MAX_FRAME).await,
        Err(BrowserError::PayloadTooLarge)
    ) {
        let _ = write_frame(
            &mut stream,
            &BridgeFrame::reply(id, Err(BrowserError::PayloadTooLarge)),
            crate::CONTROL_MAX_FRAME,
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
        let outcome = timeout(CALL_TIMEOUT, async {
            self.enqueue(BridgeFrame::Request { id, method, params }).await?;
            receiver.await.map_err(|_| unavailable())?.into_result(id)
        })
        .await;
        if outcome.is_err() && method == BridgeMethod::Open {
            // The extension's disconnect cleanup closes any tab whose ID was never returned.
            self.open_timeout.notify_one();
        }
        outcome.map_err(|_| BrowserError::Timeout)?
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
                self.adopt(tab_id, opener_id, &url, group_id).await;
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
        let (slot, _opening) = self.quota.reserve(None)?;
        let page =
            self.leases
                .lock()
                .expect("tab leases")
                .insert_lent(tab_id, slot, origin, self.transport(tab_id), self.uploads.clone())?;
        page.initialize(None).await?;
        self.leases.lock().expect("tab leases").ready(tab_id)
    }

    async fn adopt(self: &Arc<Self>, id: i64, opener: i64, url: &str, group: i64) {
        if self.page(id).is_ok() {
            return;
        }
        let admission = self
            .active_page(opener)
            .filter(|_| group >= 0)
            .ok_or(BrowserError::TabNotLeased)
            .and_then(|parent| self.quota.reserve(parent.handle().owner_session.as_deref()));
        let Ok((slot, _opening)) = admission else {
            self.discard_agent_tab(id).await;
            return;
        };
        if self.attach_popup(id, opener, url, slot).await.is_err() {
            self.discard_agent_tab(id).await;
        }
    }

    async fn attach_popup(self: &Arc<Self>, id: i64, opener: i64, url: &str, slot: TabSlot) -> Result<(), BrowserError> {
        let origin = self.checked_url(url, Scope::Tab(opener)).await?.origin();
        let page = self.insert_agent(id, None, slot, origin)?;
        page.initialize(None).await?;
        self.leases.lock().expect("tab leases").ready_child(opener, id)
    }

    fn insert_agent(self: &Arc<Self>, id: i64, ttl: Option<u64>, slot: TabSlot, origin: Origin) -> Result<LeasedPage, BrowserError> {
        self.leases
            .lock()
            .expect("tab leases")
            .insert_agent(id, ttl, slot, origin, self.transport(id), self.uploads.clone())
    }

    async fn resolve_handoff(&self, id: i64, handoff_id: &str, resolution: HandoffResolution, url: Option<&str>) {
        let Ok(page) = self.page(id) else { return };
        let Ok((_, page, _operation)) = self.operation(page.handle()).await else {
            return;
        };
        {
            let mut table = self.leases.lock().expect("tab leases");
            let Ok(lease) = table.tab_mut(id) else { return };
            if !lease.waiting() || state_id(&lease.state()) != Some(handoff_id) {
                return;
            }
            // The extension has already detached the handoff debugger before publishing resolution.
            lease.remote_id = None;
        }
        if self.human.drop_screen(id) {
            self.human.record(
                page.handle(),
                AuditActionKind::HandoffScreencastStop,
                Some(handoff_id),
                None,
                &Ok(()),
                None,
            );
        }
        if matches!(resolution, HandoffResolution::Reclaim) {
            self.revoke(id);
            return;
        }
        if let Some(url) = url
            && self.checked_url(url, Scope::Tab(id)).await.is_ok()
            && page.initialize(None).await.is_ok()
        {
            page.invalidate_references();
            self.leases
                .lock()
                .expect("tab leases")
                .resolve(id, handoff_id, HandoffResolution::Continue);
            let state = self
                .leases
                .lock()
                .expect("tab leases")
                .tab(id)
                .ok()
                .map(crate::lease::TabLease::state);
            if let Some(state) = state {
                self.human.notify(
                    page.handle().clone(),
                    state,
                    octoii_browser_core::AuditActionKind::HandoffResolve,
                    Some(handoff_id),
                    None,
                    &Ok(()),
                );
            }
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
        let snapshot = {
            let mut leases = self.leases.lock().expect("tab leases");
            let snapshot = leases.tab(id).ok().map(|lease| (lease.handle().clone(), lease.state()));
            leases.revoke(id);
            snapshot
        };
        self.human.drop_screen(id);
        if let Some((handle, HandoffState::WaitingForHuman { handoff_id, .. })) = snapshot {
            let state = HandoffState::Reclaimed {
                handoff_id: handoff_id.clone(),
                resolved_at_ms: remote::now_ms(),
            };
            self.human.notify(
                handle,
                state,
                octoii_browser_core::AuditActionKind::HandoffResolve,
                Some(&handoff_id),
                None,
                &Ok(()),
            );
        }
    }

    async fn release(&self, id: i64) {
        let remote = self
            .leases
            .lock()
            .expect("tab leases")
            .tab(id)
            .ok()
            .and_then(|lease| lease.remote_id.clone());
        if let Some(remote) = remote {
            let _ = self.stop_remote(id, &remote).await;
        }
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
            BridgeMethod::Open
            | BridgeMethod::Release
            | BridgeMethod::ValidateUrl
            | BridgeMethod::CdpCall
            | BridgeMethod::HandoffRemoteAttach
            | BridgeMethod::HandoffRemoteDetach
            | BridgeMethod::HandoffRemoteCall
            | BridgeMethod::HandoffResolve => Err(bad_message()),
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
        }
    }

    async fn open(self: &Arc<Self>, mut request: OpenRequest, request_id: u64, stream: &mut UnixStream) -> Result<(), BrowserError> {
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
        let owner = request.owner_session.as_deref();
        if let Some(owner) = owner {
            SessionId::validate(owner)?;
        }
        let (slot, _opening) = self.quota.reserve(owner)?;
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
        let id = opened.tab_id;
        if id < 0 || self.page(id).is_ok() {
            return Err(BrowserError::Protocol("invalid or already leased browser tab".into()));
        }
        let reply = async {
            let final_url = self.checked_url(&opened.url, Scope::Granted).await;
            if opened.group_id < 0 || !final_url.is_ok_and(|url| url.origin() == origin) {
                return Err(BrowserError::PolicyDenied("new tab failed to acquire a lease".into()));
            }
            let page = self.insert_agent(id, ttl, slot, origin)?;
            page.initialize(viewport).await?;
            self.leases.lock().expect("tab leases").ready(id)?;
            encode(page.handle())
        }
        .await;
        match reply {
            Ok(handle) => {
                if let Ok(page) = self.page(id) {
                    self.audit_tab(page.handle(), AuditActionKind::Open, &Ok::<(), BrowserError>(()));
                }
                let frame = BridgeFrame::reply(request_id, Ok(handle));
                if write_frame(stream, &frame, crate::CONTROL_MAX_FRAME).await.is_err() {
                    self.discard_agent_tab(id).await;
                }
                Ok(())
            }
            Err(error) => {
                self.discard_agent_tab(id).await;
                Err(error)
            }
        }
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
        let result = async {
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
        .await;
        self.audit_tab(handle, AuditActionKind::Observe, &result);
        result
    }

    async fn act(&self, handle: &BrowserHandle, action: BrowserAction) -> Result<Value, BrowserError> {
        let kind = AuditActionKind::from(&action);
        let result = async {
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
        .await;
        self.audit_tab(handle, kind, &result);
        result
    }

    fn audit_tab<T>(&self, handle: &BrowserHandle, kind: AuditActionKind, result: &Result<T, BrowserError>) {
        let metadata = self
            .leases
            .lock()
            .expect("tab leases")
            .get(handle)
            .ok()
            .map(|(_, lease)| (lease.origin.ascii_serialization(), state_id(&lease.state()).map(str::to_owned)));
        if let Some((origin, handoff)) = metadata {
            self.human.record(handle, kind, handoff.as_deref(), Some(&origin), result, None);
        }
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
        self.human.notify(
            handle.clone(),
            state.clone(),
            octoii_browser_core::AuditActionKind::HandoffBegin,
            state_id(&state),
            None,
            &Ok(()),
        );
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
        let (id, _, _operation) = self.operation(&params.handle).await?;
        self.active(&params.handle)?;
        let origin = self.leases.lock().expect("tab leases").tab(id)?.origin.ascii_serialization();
        let result = self.close_tab(id).await;
        self.human
            .record(&params.handle, AuditActionKind::Close, None, Some(&origin), &result, None);
        result.map(|()| Value::Null)
    }

    async fn close_tab(&self, tab_id: i64) -> Result<(), BrowserError> {
        let remote = self
            .leases
            .lock()
            .expect("tab leases")
            .tab(tab_id)
            .ok()
            .and_then(|lease| lease.remote_id.clone());
        if let Some(id) = remote {
            let _ = self.stop_remote(tab_id, &id).await;
        }
        self.native(BridgeMethod::Close, TabParams { tab_id }).await?;
        self.revoke(tab_id);
        Ok(())
    }

    async fn discard_agent_tab(&self, tab_id: i64) {
        self.revoke(tab_id);
        let _ = self.native(BridgeMethod::Close, TabParams { tab_id }).await;
    }

    async fn close_session_tabs(&self, owner_session: &str) -> Result<usize, BrowserError> {
        SessionId::validate(owner_session)?;
        let _cascade = self.quota.cascade(owner_session).await;
        let handles = self.leases.lock().expect("tab leases").session_handles(owner_session);
        let mut closed = 0;
        let mut failure = None;
        for handle in handles {
            let result = async {
                let (id, _, _operation) = self.operation(&handle).await?;
                self.close_tab(id).await
            }
            .await;
            match result {
                Ok(()) => closed += 1,
                Err(BrowserError::TabNotLeased) => {}
                Err(error) => {
                    failure.get_or_insert(error);
                }
            }
        }
        failure.map_or(Ok(closed), Err)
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
                if method == BridgeMethod::Release {
                    session.release(tab_id).await;
                } else {
                    session.revoke(tab_id);
                    let _ = session.native(method, TabParams { tab_id }).await;
                }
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

#[cfg(test)]
mod tests {
    use super::*;

    const ORIGIN: &str = "https://8.8.8.8";

    fn fixture(limit: usize) -> (Arc<Session>, mpsc::Receiver<BridgeFrame>) {
        let (requests, outbound) = mpsc::channel(4);
        let session = Session {
            baseline: OriginPolicy::default(),
            approved: Mutex::new(BTreeSet::from([ORIGIN.into()])),
            grants: OriginGrants::default(),
            uploads: UploadPolicy::default(),
            ready: AtomicBool::new(true),
            requests,
            replies: Replies::default(),
            serial: AtomicU64::new(1),
            leases: Mutex::new(TabLeaseTable::default()),
            quota: TabQuota::new(limit).unwrap(),
            open_timeout: Notify::new(),
            human: remote::HandoffBridge::new(AuditFanout::default()),
        };
        (Arc::new(session), outbound)
    }

    fn reply(session: &Session, id: u64, result: Value) {
        let reply = session.replies.lock().unwrap().remove(&id).unwrap();
        reply.send(BridgeFrame::reply(id, Ok(result))).unwrap();
    }

    #[tokio::test]
    async fn disconnected_open_client_does_not_leave_a_tab_charged() {
        let (session, mut outbound) = fixture(1);
        let (client, mut server) = UnixStream::pair().unwrap();
        let request = OpenRequest {
            url: ORIGIN.into(),
            location: BrowserLocation::UserBrowser,
            viewport: None,
            label: None,
            idle_ttl_secs: None,
            owner_session: Some("cancelled".into()),
        };
        let extension = async {
            let BridgeFrame::Request { id, method, .. } = outbound.recv().await.unwrap() else {
                panic!("expected an open request");
            };
            assert_eq!(method, BridgeMethod::Open);
            assert!(session.quota.reserve(Some("cancelled")).is_err());
            drop(client);
            reply(&session, id, json!({"tab_id":1,"url":ORIGIN,"group_id":1}));
            loop {
                let BridgeFrame::Request { id, method, params } = outbound.recv().await.unwrap() else {
                    panic!("expected a native request");
                };
                assert_eq!(params["tab_id"], 1);
                reply(&session, id, Value::Null);
                if method == BridgeMethod::Close {
                    break;
                }
                assert_eq!(method, BridgeMethod::CdpCall);
            }
        };
        let (outcome, ()) = timeout(Duration::from_secs(2), async {
            tokio::join!(session.open(request, 1, &mut server), extension)
        })
        .await
        .unwrap();
        outcome.unwrap();
        assert_eq!(session.leases.lock().unwrap().list(None), Vec::new());
        assert!(session.quota.reserve(Some("cancelled")).is_ok());
    }

    #[tokio::test]
    async fn privileged_cascade_closes_only_owned_tabs_and_resolves_handoffs() {
        let (session, mut outbound) = fixture(2);
        let origin = Url::parse(ORIGIN).unwrap().origin();
        for (id, owner) in [(1, Some("alpha")), (2, Some("alpha")), (3, Some("beta")), (4, None)] {
            let (slot, _opening) = session.quota.reserve(owner).unwrap();
            session.insert_agent(id, None, slot, origin.clone()).unwrap();
            session.leases.lock().unwrap().ready(id).unwrap();
        }
        let handoff = {
            let mut leases = session.leases.lock().unwrap();
            let handle = leases.tab(1).unwrap().handle().clone();
            let state = leases
                .begin(
                    1,
                    HandoffRequest {
                        reason: octoii_browser_core::HandoffReason::Login,
                        instructions: "Sign in".into(),
                        timeout_secs: None,
                    },
                )
                .unwrap();
            leases.wait(&handle, state_id(&state).unwrap()).unwrap()
        };
        let extension = async {
            let mut closed = BTreeSet::new();
            for _ in 0..2 {
                let BridgeFrame::Request { id, method, params } = outbound.recv().await.unwrap() else {
                    panic!("expected a close request");
                };
                assert_eq!(method, BridgeMethod::Close);
                closed.insert(params["tab_id"].as_i64().unwrap());
                reply(&session, id, Value::Null);
            }
            assert_eq!(closed, BTreeSet::from([1, 2]));
        };
        let (closed, ()) = timeout(Duration::from_secs(2), async {
            tokio::join!(session.close_session_tabs("alpha"), extension)
        })
        .await
        .unwrap();
        assert_eq!(closed.unwrap(), 2);
        assert_eq!(session.close_session_tabs("alpha").await.unwrap(), 0);
        assert!(matches!(*handoff.borrow(), HandoffState::Reclaimed { .. }));
        assert_eq!(session.leases.lock().unwrap().list(None).len(), 2);
        assert!(session.quota.reserve(Some("alpha")).is_ok());
    }
}
