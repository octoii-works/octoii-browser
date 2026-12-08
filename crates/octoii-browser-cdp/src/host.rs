use std::{
    collections::{BTreeSet, HashMap, VecDeque},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use octoii_browser_core::{
    ActionResult, BoxFuture, BrowserAction, BrowserBackend, BrowserError, BrowserHandle, BrowserLocation, HandoffRequest,
    HandoffResolution, HandoffState, ObserveRequest, OpenRequest, OriginPolicy, PageView, ProfileMode, SessionId, Viewport,
};
use serde_json::{Value, json};
use tokio::{
    sync::{Mutex as AsyncMutex, mpsc, oneshot, watch},
    task::{JoinHandle, JoinSet},
    time::{Instant, timeout},
};

use crate::{
    CdpPage, CdpTransport, PageScope, UploadPolicy,
    discovery::discover_chromium_for,
    downloads::Downloads,
    egress::{EgressProxy, ProxyCredentials},
    pipe::Pipe,
    process::{CLOSE_TIMEOUT, ChromiumProcess, ChromiumSandbox, data_directory, now_ms},
    string_field,
};

mod handoff;
pub(crate) mod quota;
mod screencast;
#[path = "webauthn.rs"]
pub mod webauthn;
use handoff::{Handoffs, Waiting, blank_view};
use quota::{TabQuota, TabSlot};

type Pool = AsyncMutex<Option<Arc<HostProcess>>>;
type Pages = Mutex<HashMap<String, Arc<HostTab>>>;
type Children = Mutex<HashMap<String, VecDeque<oneshot::Receiver<BrowserHandle>>>>;

#[derive(Debug, Clone)]
pub struct HostOptions {
    pub profile: ProfileMode,
    pub chromium_sandbox: ChromiumSandbox,
    /// Absolute Chromium executable path used by Host discovery after the environment override.
    pub browser_binary: Option<PathBuf>,
    pub data_directory: Option<PathBuf>,
    pub idle_timeout: Duration,
    pub approved_eval_digests: BTreeSet<String>,
    pub uploads: UploadPolicy,
    pub max_tabs_per_session: usize,
    pub download_directory: Option<PathBuf>,
    /// Allow macOS Chromium to create APFS code-sign app bundle clones.
    /// Disabled by default so isolated Host runs cannot leak orphaned clones.
    pub allow_mac_code_sign_clone: bool,
}

impl Default for HostOptions {
    fn default() -> Self {
        Self {
            profile: ProfileMode::Ephemeral,
            chromium_sandbox: ChromiumSandbox::default(),
            browser_binary: None,
            data_directory: None,
            idle_timeout: Duration::from_secs(60),
            approved_eval_digests: BTreeSet::new(),
            uploads: UploadPolicy::default(),
            max_tabs_per_session: TabQuota::DEFAULT_LIMIT,
            download_directory: None,
            allow_mac_code_sign_clone: false,
        }
    }
}

impl HostOptions {
    pub(crate) fn data_directory(&self) -> PathBuf {
        self.data_directory.clone().unwrap_or_else(data_directory)
    }
}

#[derive(Debug)]
pub struct HostBackend {
    binary: PathBuf,
    options: HostOptions,
    policy: Arc<OriginPolicy>,
    pool: Arc<Pool>,
    quota: Arc<TabQuota>,
    handoffs: Arc<Handoffs>,
    passkey_operation: AsyncMutex<()>,
}

#[derive(Debug)]
struct HostProcess {
    pipe: Arc<Pipe>,
    policy: Arc<OriginPolicy>,
    options: HostOptions,
    tabs: Pages,
    quota: Arc<TabQuota>,
    handoffs: Arc<Handoffs>,
    opens: AsyncMutex<HashMap<String, PendingOpen>>,
    children: Children,
    last_activity: Mutex<Instant>,
    downloads: Downloads,
    process: Mutex<Option<ChromiumProcess>>,
    events: Mutex<Option<JoinHandle<()>>>,
    _egress: EgressProxy,
}

#[derive(Debug)]
pub(crate) struct HostTab {
    session: String,
    pub(crate) context: Option<String>,
    pub(crate) page: CdpPage<PipeTransport>,
    published: AtomicBool,
    popup: Option<watch::Sender<PopupNavigation>>,
    slot: Mutex<Option<TabSlot>>,
    handoffs: Arc<Handoffs>,
    waiting: Mutex<Option<Waiting>>,
    passkey_events: tokio::sync::broadcast::Sender<webauthn::CredentialEvent>,
}

#[derive(Debug)]
struct PendingOpen {
    slot: Option<TabSlot>,
    context: Option<String>,
    viewport: Viewport,
    ready: oneshot::Sender<Result<Arc<HostTab>, BrowserError>>,
}

#[derive(Debug)]
struct AttachedTarget {
    id: String,
    session: String,
    opener: Option<String>,
    url: String,
    waiting_for_debugger: bool,
}

#[derive(Debug)]
enum PopupNavigation {
    Waiting,
    Allowed,
    Rejected,
}

#[derive(Debug)]
pub(crate) struct PipeTransport {
    session: String,
    pipe: Arc<Pipe>,
}

impl CdpTransport for PipeTransport {
    fn call(&self, method: &'static str, params: Value) -> BoxFuture<'_, Result<Value, BrowserError>> {
        Box::pin(self.pipe.call(Some(&self.session), method, params))
    }
}

impl HostBackend {
    /// # Errors
    /// Returns an error for invalid options, an unusable explicit binary, or no discovered installation.
    pub fn new(policy: OriginPolicy, options: HostOptions) -> Result<Self, BrowserError> {
        let binary = discover_chromium_for(&options)?;
        Self::with_binary(&binary, policy, options)
    }

    /// Construct a Host using the given path directly.
    ///
    /// # Errors
    /// Returns an error for invalid options or a relative browser path.
    pub fn with_binary(binary: &Path, policy: OriginPolicy, mut options: HostOptions) -> Result<Self, BrowserError> {
        options.profile.validate()?;
        if !binary.is_absolute()
            || options.data_directory.as_ref().is_some_and(|path| !path.is_absolute())
            || options.idle_timeout.is_zero()
        {
            return Err(BrowserError::PolicyDenied("invalid Host paths or idle timeout".into()));
        }
        let quota = Arc::new(TabQuota::new(options.max_tabs_per_session)?);
        if options
            .approved_eval_digests
            .iter()
            .any(|digest| digest.len() != 64 || !digest.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)))
        {
            return Err(BrowserError::PolicyDenied(
                "approved Eval digest must be 64 lowercase hexadecimal characters".into(),
            ));
        }
        options.download_directory = options
            .download_directory
            .as_deref()
            .map(Downloads::explicit_directory)
            .transpose()?;
        Ok(Self {
            binary: binary.into(),
            options,
            policy: Arc::new(policy),
            pool: Arc::new(Pool::default()),
            quota,
            handoffs: Arc::new(Handoffs::default()),
            passkey_operation: AsyncMutex::new(()),
        })
    }

    async fn connection(&self) -> Result<Arc<HostProcess>, BrowserError> {
        let mut pool = self.pool.lock().await;
        if let Some(process) = pool.as_ref() {
            process.touch();
            return Ok(process.clone());
        }
        let process = HostProcess::start(
            &self.binary,
            self.policy.clone(),
            self.options.clone(),
            self.quota.clone(),
            self.handoffs.clone(),
        )
        .await?;
        *pool = Some(process.clone());
        tokio::spawn(reap_idle(
            Arc::downgrade(&self.pool),
            Arc::downgrade(&process),
            self.options.idle_timeout,
        ));
        Ok(process)
    }

    async fn tab(&self, handle: &BrowserHandle) -> Result<(Arc<HostProcess>, Arc<HostTab>), BrowserError> {
        let process = self.pool.lock().await.clone().ok_or(BrowserError::HandleNotFound)?;
        let tab = process
            .tab(&handle.id)
            .filter(|tab| tab.published.load(Ordering::Acquire))
            .ok_or(BrowserError::HandleNotFound)?;
        if !tab.page.closed() && tab.page.handle().owner_session != handle.owner_session {
            return Err(BrowserError::PolicyDenied("tab belongs to another session".into()));
        }
        if tab.page.handle() != handle {
            return Err(BrowserError::HandleNotFound);
        }
        process.pipe.check_connected().await?;
        if tab.page.closed() {
            return Err(BrowserError::HandleNotFound);
        }
        process.touch();
        Ok((process, tab))
    }

    pub async fn shutdown(&self) {
        if let Some(process) = self.pool.lock().await.take() {
            process.stop().await;
        }
    }

    /// Close the tabs belonging to a session, including its popups.
    ///
    /// # Errors
    /// Returns an error for an invalid owner or if Chromium fails to close a tab.
    pub async fn close_session_tabs(&self, owner_session: &str) -> Result<usize, BrowserError> {
        SessionId::validate(owner_session)?;
        let _cascade = self.quota.cascade(owner_session).await;
        let Some(process) = self.pool.lock().await.clone() else {
            return Ok(0);
        };
        let mut closed = 0;
        let mut failure = None;
        for tab in process.session_tabs(owner_session) {
            match process.close_tab(&tab).await {
                Ok(true) => closed += 1,
                Ok(false) => {}
                Err(error) => {
                    failure.get_or_insert(error);
                }
            }
        }
        failure.map_or(Ok(closed), Err)
    }
}

impl HostProcess {
    async fn start(
        binary: &Path,
        policy: Arc<OriginPolicy>,
        options: HostOptions,
        quota: Arc<TabQuota>,
        handoffs: Arc<Handoffs>,
    ) -> Result<Arc<Self>, BrowserError> {
        let egress = EgressProxy::start(policy.clone()).await?;
        let credentials = egress.credentials();
        let downloads = Downloads::new(&options)?;
        let (process, reader, writer) = ChromiumProcess::launch(binary, &options, &egress)?;
        let (pipe, messages) = Pipe::new(reader, writer, process.diagnostics());
        let pipe = Arc::new(pipe);
        pipe.handshake().await?;
        let host = Arc::new(Self {
            pipe: pipe.clone(),
            policy,
            options,
            tabs: Pages::default(),
            quota,
            handoffs,
            opens: AsyncMutex::default(),
            children: Mutex::default(),
            last_activity: Mutex::new(Instant::now()),
            downloads,
            process: Mutex::new(Some(process)),
            events: Mutex::default(),
            _egress: egress,
        });
        let events = tokio::spawn(dispatch_events(messages, pipe, Arc::downgrade(&host), credentials));
        *host.events.lock().expect("Host events") = Some(events);
        host.pipe
            .call(
                None,
                "Target.setAutoAttach",
                json!({
                    "autoAttach":true,"waitForDebuggerOnStart":true,"flatten":true,
                    "filter":[{"type":"page"},{"exclude":true}],
                }),
            )
            .await?;
        if matches!(host.options.profile, ProfileMode::Named(_)) {
            host.download_behavior(None).await?;
        }
        Ok(host)
    }

    async fn stop(&self) {
        let process = self.process.lock().expect("Chromium process").take();
        if let Some(process) = process {
            let tabs: Vec<_> = self.tabs.lock().expect("Host tabs").values().cloned().collect();
            for tab in tabs {
                let _operation = tab.page.operation.lock().await;
                let _ = tab.stop_cast().await;
                tab.mark_closed();
            }
            close_browser(&self.pipe).await;
            process.reap().await;
        }
    }

    fn touch(&self) {
        *self.last_activity.lock().expect("Host activity") = Instant::now();
    }

    fn tab(&self, id: &str) -> Option<Arc<HostTab>> {
        self.tabs.lock().expect("Host tabs").get(id).cloned()
    }

    fn session_tab(&self, session: &str) -> Option<Arc<HostTab>> {
        self.tabs
            .lock()
            .expect("Host tabs")
            .values()
            .find(|tab| tab.session == session)
            .cloned()
    }

    fn session_tabs(&self, owner_session: &str) -> Vec<Arc<HostTab>> {
        self.tabs
            .lock()
            .expect("Host tabs")
            .values()
            .filter(|tab| tab.page.handle().owner_session.as_deref() == Some(owner_session))
            .cloned()
            .collect()
    }

    async fn download_behavior(&self, context: Option<&str>) -> Result<(), BrowserError> {
        let mut options = json!({"behavior":"allowAndName","downloadPath":self.downloads.path(),"eventsEnabled":true});
        if let Some(context) = context {
            options["browserContextId"] = json!(context);
        }
        self.pipe.call(None, "Browser.setDownloadBehavior", options).await?;
        Ok(())
    }

    async fn create(&self, url: &str, viewport: Viewport, slot: TabSlot) -> Result<Arc<HostTab>, BrowserError> {
        let context = if self.options.profile == ProfileMode::Ephemeral {
            let context = self
                .pipe
                .call(None, "Target.createBrowserContext", json!({"disposeOnDetach":true}))
                .await?;
            Some(string_field(&context, "browserContextId")?.to_owned())
        } else {
            None
        };
        let created = self.create_in_context(url, viewport, context.as_deref(), slot).await;
        if created.is_err()
            && let Some(context) = context.as_deref()
        {
            self.dispose(context).await;
        }
        created
    }

    async fn create_in_context(
        &self,
        url: &str,
        viewport: Viewport,
        context: Option<&str>,
        slot: TabSlot,
    ) -> Result<Arc<HostTab>, BrowserError> {
        let tab = self.create_blank(viewport, context, Some(slot)).await?;
        if let Err(error) = tab.page.navigate(url).await {
            let _ = self.close_target(&tab.page.handle().id).await;
            return Err(error);
        }
        Ok(tab)
    }

    async fn create_blank(&self, viewport: Viewport, context: Option<&str>, slot: Option<TabSlot>) -> Result<Arc<HostTab>, BrowserError> {
        let mut params = json!({"url":"about:blank","background":true});
        if let Some(context) = context {
            self.download_behavior(Some(context)).await?;
            params["browserContextId"] = json!(context);
        }
        let (ready, attached) = oneshot::channel();
        let target = {
            // Chromium may deliver attachedToTarget before replying to createTarget.
            let mut opens = self.opens.lock().await;
            let result = self.pipe.call(None, "Target.createTarget", params).await?;
            let target = string_field(&result, "targetId")?.to_owned();
            opens.insert(
                target.clone(),
                PendingOpen {
                    context: context.map(str::to_owned),
                    slot,
                    viewport,
                    ready,
                },
            );
            target
        };
        let opened = tokio::select! {
            error = self.pipe.disconnection() => Err(error),
            reply = timeout(Duration::from_secs(20), attached) => match reply {
                Ok(Ok(result)) => result,
                Ok(Err(_)) => Err(BrowserError::HandleNotFound),
                Err(_) => Err(BrowserError::Timeout),
            },
        };
        if opened.is_err() {
            self.opens.lock().await.remove(&target);
            let _ = self.close_target(&target).await;
        }
        opened
    }

    async fn initialize_attached(
        &self,
        target: &AttachedTarget,
        context: Option<String>,
        slot: Option<TabSlot>,
        viewport: Viewport,
    ) -> Result<Arc<HostTab>, BrowserError> {
        let owner_session = slot.as_ref().and_then(TabSlot::owner_session).map(str::to_owned);
        let tab = Arc::new(HostTab {
            session: target.session.clone(),
            context,
            published: AtomicBool::new(false),
            popup: target.opener.as_ref().map(|_| watch::channel(PopupNavigation::Waiting).0),
            slot: Mutex::new(slot),
            handoffs: self.handoffs.clone(),
            waiting: Mutex::default(),
            passkey_events: tokio::sync::broadcast::channel(16).0,
            page: CdpPage::new(
                BrowserHandle {
                    id: target.id.clone(),
                    location: BrowserLocation::Host,
                    target_id: target.id.clone(),
                    created_at_ms: now_ms(),
                    owner_session,
                },
                PipeTransport {
                    session: target.session.clone(),
                    pipe: self.pipe.clone(),
                },
                PageScope::Host(self.policy.clone()),
                self.options.uploads.clone(),
            ),
        });
        self.tabs.lock().expect("Host tabs").insert(target.id.clone(), tab.clone());
        tab.page.call("Fetch.enable", fetch_options()).await?;
        tab.page.initialize(Some(viewport)).await?;
        if target.waiting_for_debugger {
            tab.page.call("Runtime.runIfWaitingForDebugger", json!({})).await?;
        }
        Ok(tab)
    }

    async fn complete_open(&self, target: AttachedTarget) {
        let open = self.opens.lock().await.remove(&target.id);
        if let Some(open) = open {
            let result = self.initialize_attached(&target, open.context, open.slot, open.viewport).await;
            if open.ready.send(result).is_ok() {
                return;
            }
        }
        // The launch target and any other unclaimed page stay outside the Host session.
        let _ = self.close_target(&target.id).await;
    }

    async fn close_target(&self, id: &str) -> Result<(), BrowserError> {
        let result = self.pipe.call(None, "Target.closeTarget", json!({"targetId":id})).await?;
        if result["success"] != true {
            return Err(BrowserError::Protocol("Chromium could not close the tab".into()));
        }
        if let Some(context) = self.remove(id) {
            self.dispose(&context).await;
        }
        Ok(())
    }

    async fn close_tab(&self, tab: &HostTab) -> Result<bool, BrowserError> {
        let _operation = tab.page.operation.lock().await;
        self.close_tab_locked(tab).await
    }

    async fn close_tab_locked(&self, tab: &HostTab) -> Result<bool, BrowserError> {
        if tab.page.closed() {
            return Ok(false);
        }
        let _ = tab.stop_cast().await;
        match self.close_target(&tab.page.handle().id).await {
            Ok(()) => Ok(true),
            Err(_) if tab.page.closed() => Ok(false),
            Err(error) => Err(error),
        }
    }

    fn remove(&self, id: &str) -> Option<String> {
        let context = {
            let mut tabs = self.tabs.lock().expect("Host tabs");
            tabs.remove(id).map(|tab| {
                let context = tab
                    .context
                    .clone()
                    .filter(|context| !tabs.values().any(|tab| tab.context.as_ref() == Some(context)));
                (tab, context)
            })
        };
        let context = context.and_then(|(tab, context)| {
            tab.mark_closed();
            context
        });
        self.children.lock().expect("Host popup handles").remove(id);
        self.touch();
        context
    }

    async fn dispose(&self, context: &str) {
        let _ = self
            .pipe
            .call(None, "Target.disposeBrowserContext", json!({"browserContextId":context}))
            .await;
    }

    async fn adopt(&self, target: &AttachedTarget, parent: &HostTab, slot: TabSlot) -> Result<BrowserHandle, BrowserError> {
        if !target.waiting_for_debugger {
            return Err(BrowserError::Protocol("Chromium did not pause the popup at startup".into()));
        }
        if !matches!(target.url.as_str(), "" | "about:blank") {
            self.policy.check_url(&target.url)?;
        }
        let tab = self
            .initialize_attached(target, parent.context.clone(), Some(slot), Viewport::default())
            .await?;
        tab.wait_for_popup_navigation().await?;
        if tab.page.closed() || parent.page.closed() {
            return Err(BrowserError::HandleNotFound);
        }
        tab.published.store(true, Ordering::Release);
        Ok(tab.page.handle().clone())
    }

    async fn reject_popup(&self, target: &AttachedTarget) {
        if target.waiting_for_debugger && self.pipe.call(Some(&target.session), "Fetch.enable", fetch_options()).await.is_ok() {
            // Resume with a deny-all Fetch gate so a paused popup cannot stall its opener.
            let _ = self
                .pipe
                .call(Some(&target.session), "Runtime.runIfWaitingForDebugger", json!({}))
                .await;
        }
        let _ = self.close_target(&target.id).await;
    }

    async fn next_child(&self, opener: &str) -> Option<BrowserHandle> {
        loop {
            let child = {
                let mut children = self.children.lock().expect("Host popup handles");
                let queue = children.get_mut(opener)?;
                let child = queue.pop_front();
                if queue.is_empty() {
                    children.remove(opener);
                }
                child
            }?;
            if let Ok(handle) = child.await
                && self.tab(&handle.id).is_some_and(|tab| tab.visible())
            {
                return Some(handle);
            }
        }
    }

    pub(crate) fn owner_of_frame(&self, frame: &str) -> Option<Arc<HostTab>> {
        self.tab(frame)
            .or_else(|| self.downloads.owner(frame).and_then(|target| self.tab(&target)))
    }
}

impl HostTab {
    fn visible(&self) -> bool {
        self.published.load(Ordering::Acquire) && !self.page.closed()
    }

    fn mark_closed(&self) {
        self.page.mark_closed();
        self.finish_handoff(HandoffResolution::Reclaim);
        self.slot.lock().expect("Host tab quota").take();
        if let Some(popup) = &self.popup {
            popup.send_replace(PopupNavigation::Rejected);
        }
    }

    async fn wait_for_popup_navigation(&self) -> Result<(), BrowserError> {
        let mut navigation = self.popup.as_ref().expect("popup navigation").subscribe();
        let state = timeout(
            Duration::from_secs(4),
            navigation.wait_for(|state| !matches!(state, PopupNavigation::Waiting)),
        )
        .await
        .map_err(|_| BrowserError::Timeout)?
        .map_err(|_| BrowserError::HandleNotFound)?;
        if matches!(*state, PopupNavigation::Allowed) {
            Ok(())
        } else {
            Err(BrowserError::PolicyDenied("Chromium popup navigation was blocked or failed".into()))
        }
    }

    fn note_popup_navigation(&self, method: &str, params: &Value, policy: &OriginPolicy) {
        let Some(popup) = &self.popup else { return };
        let frame = &params["frame"];
        let url = frame["url"].as_str().unwrap_or_default();
        if method != "Page.frameNavigated" || !frame["parentId"].is_null() || matches!(url, "" | "about:blank") {
            return;
        }
        popup.send_if_modified(|state| {
            if !matches!(state, PopupNavigation::Waiting) {
                return false;
            }
            *state = if policy.check_url(url).is_ok() {
                PopupNavigation::Allowed
            } else {
                PopupNavigation::Rejected
            };
            true
        });
    }
}

impl AttachedTarget {
    fn from_event(params: &Value) -> Option<Self> {
        let info = &params["targetInfo"];
        if info["type"] != "page" {
            return None;
        }
        Some(Self {
            id: info["targetId"].as_str()?.into(),
            session: params["sessionId"].as_str()?.into(),
            opener: info["openerId"].as_str().map(str::to_owned),
            url: info["url"].as_str()?.into(),
            waiting_for_debugger: params["waitingForDebugger"].as_bool()?,
        })
    }
}

impl Drop for HostProcess {
    fn drop(&mut self) {
        if let Some(events) = self.events.get_mut().expect("Host events").take() {
            events.abort();
        }
        if let Some(process) = self.process.get_mut().expect("Chromium process").take()
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            let pipe = self.pipe.clone();
            let tabs = std::mem::take(self.tabs.get_mut().expect("Host tabs"));
            runtime.spawn(async move {
                for tab in tabs.values() {
                    let _ = tab.stop_cast().await;
                    tab.mark_closed();
                }
                close_browser(&pipe).await;
                process.reap().await;
            });
        }
    }
}

async fn close_browser(pipe: &Pipe) {
    let _ = timeout(CLOSE_TIMEOUT, pipe.call(None, "Browser.close", json!({}))).await;
}

async fn reap_idle(pool: Weak<Pool>, process: Weak<HostProcess>, idle: Duration) {
    loop {
        tokio::time::sleep(idle).await;
        let (Some(pool), Some(process)) = (pool.upgrade(), process.upgrade()) else {
            return;
        };
        let mut current = pool.lock().await;
        if current.as_ref().is_none_or(|host| !Arc::ptr_eq(host, &process)) {
            return;
        }
        let empty = process.tabs.lock().expect("Host tabs").is_empty();
        if empty && Arc::strong_count(&process) == 2 && process.last_activity.lock().expect("Host activity").elapsed() >= idle {
            current.take();
            process.stop().await;
            return;
        }
    }
}

impl BrowserBackend for HostBackend {
    fn location(&self) -> BrowserLocation {
        BrowserLocation::Host
    }

    fn open(&self, request: OpenRequest) -> BoxFuture<'_, Result<BrowserHandle, BrowserError>> {
        Box::pin(async move {
            if request.location != self.location() {
                return Err(BrowserError::PolicyDenied("request targets a different backend".into()));
            }
            let viewport = request.viewport.unwrap_or_default();
            viewport.validate()?;
            let url = self.policy.check_url(&request.url)?;
            if let Some(owner) = &request.owner_session {
                SessionId::validate(owner)?;
            }
            let (slot, opening) = self.quota.reserve(request.owner_session.as_deref())?;
            let process = self.connection().await?;
            let (reply, opened) = oneshot::channel();
            let (accept, accepted) = oneshot::channel();
            tokio::spawn(async move {
                // Once sent to Chromium, creation must run through cleanup even if the caller leaves.
                let _opening = opening;
                let result = process.create(url.as_str(), viewport, slot).await;
                let id = result.as_ref().ok().map(|tab| tab.page.handle().id.clone());
                let _ = reply.send(result);
                if let Some(id) = id
                    && accepted.await.is_err()
                {
                    let _ = process.close_target(&id).await;
                }
            });
            let tab = opened.await.map_err(|_| BrowserError::HandleNotFound)??;
            tab.published.store(true, Ordering::Release);
            let _ = accept.send(());
            Ok(tab.page.handle().clone())
        })
    }

    fn observe(&self, handle: &BrowserHandle, request: ObserveRequest) -> BoxFuture<'_, Result<PageView, BrowserError>> {
        let handle = handle.clone();
        Box::pin(async move {
            let (_, tab) = self.tab(&handle).await?;
            if let Some(state) = tab.pending() {
                return Ok(blank_view(handle, state));
            }
            let _operation = tab.page.operation.lock().await;
            if let Some(state) = tab.pending() {
                return Ok(blank_view(handle, state));
            }
            tab.check_agent()?;
            tab.page.observe_locked(request).await
        })
    }

    fn act(&self, handle: &BrowserHandle, action: BrowserAction) -> BoxFuture<'_, Result<ActionResult, BrowserError>> {
        let handle = handle.clone();
        Box::pin(async move {
            let (process, tab) = self.tab(&handle).await?;
            tab.check_agent()?;
            let _operation = tab.page.operation.lock().await;
            tab.check_agent()?;
            if let BrowserAction::Eval { approval_digest, .. } = &action {
                action.validate()?;
                if !self.options.approved_eval_digests.contains(approval_digest) {
                    return Err(BrowserError::PolicyDenied(
                        "Eval script digest requires approval from the Host operator".into(),
                    ));
                }
            }
            let last = tab.page.latest_download();
            let mut result = tab.page.act_locked(action).await?;
            result.spawned_handle = process.next_child(&handle.id).await;
            result.download = tab.page.latest_download().filter(|download| Some(download) != last.as_ref());
            Ok(result)
        })
    }

    fn request_handoff(&self, handle: &BrowserHandle, request: HandoffRequest) -> BoxFuture<'_, Result<HandoffState, BrowserError>> {
        let handle = handle.clone();
        Box::pin(async move { self.begin(&handle, request).await })
    }

    fn wait_handoff(&self, handle: &BrowserHandle, id: &str) -> BoxFuture<'_, Result<HandoffState, BrowserError>> {
        let (handle, id) = (handle.clone(), id.to_owned());
        Box::pin(async move { self.wait(&handle, &id).await })
    }

    fn close(&self, handle: &BrowserHandle) -> BoxFuture<'_, Result<(), BrowserError>> {
        let handle = handle.clone();
        Box::pin(async move {
            let (process, tab) = self.tab(&handle).await?;
            let _operation = tab.page.operation.lock().await;
            tab.check_agent()?;
            process.close_tab_locked(&tab).await?;
            Ok(())
        })
    }

    fn list<'a>(&'a self, owner_session: Option<&'a str>) -> BoxFuture<'a, Result<Vec<BrowserHandle>, BrowserError>> {
        Box::pin(async move {
            if let Some(owner) = owner_session {
                SessionId::validate(owner)?;
            }
            let Some(process) = self.pool.lock().await.clone() else {
                return Ok(Vec::new());
            };
            let mut handles: Vec<_> = process
                .tabs
                .lock()
                .expect("Host tabs")
                .values()
                .filter(|tab| tab.visible() && owner_session.is_none_or(|owner| tab.page.handle().owner_session.as_deref() == Some(owner)))
                .map(|tab| tab.page.handle().clone())
                .collect();
            handles.sort_unstable_by(|left, right| left.id.cmp(&right.id));
            Ok(handles)
        })
    }
}

async fn dispatch_events(mut events: mpsc::Receiver<Value>, pipe: Arc<Pipe>, host: Weak<HostProcess>, credentials: Arc<ProxyCredentials>) {
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            incoming = events.recv() => {
                let Some(event) = incoming else { break };
                let Some(host) = host.upgrade() else { break };
                let method = event["method"].as_str().unwrap_or_default();
                let params = &event["params"];
                if let Some(session) = event["sessionId"].as_str() {
                    let tab = host.session_tab(session);
                    if method.starts_with("Fetch.") {
                        if tasks.len()>=256 || tab.is_none() {
                            gate_fetch(&pipe,session,method,params,None,&credentials).await;
                        } else {
                            let (pipe,credentials)=(pipe.clone(),credentials.clone());
                            let (session,method,params)=(session.to_owned(),method.to_owned(),params.clone());
                            tasks.spawn(async move {
                                gate_fetch(&pipe,&session,&method,&params,Some(&host.policy),&credentials).await;
                            });
                        }
                    } else if let Some(tab)=tab {
                        if method=="Page.frameNavigated" && let Some(frame)=params["frame"]["id"].as_str() {
                            host.downloads.note_frame(frame,&tab.page.handle().id);
                        }
                        tab.cast_event(method, params);
                        if method == "Page.screencastFrame" {
                            continue;
                        }
                        if let Some(event)=webauthn::CredentialEvent::from_event(method,params) {
                            let _=tab.passkey_events.send(event);
                        }
                        tab.page.event(method,params);
                        if tab.page.closed() {
                            tab.mark_closed();
                        } else {
                            tab.note_popup_navigation(method,params,&host.policy);
                        }
                    }
                } else {
                    browser_event(&mut tasks,host,method,params);
                }
            }
            _=tasks.join_next(),if !tasks.is_empty()=>{}
        }
    }
    if let Some(host) = host.upgrade() {
        let tabs: Vec<_> = host.tabs.lock().expect("Host tabs").values().cloned().collect();
        for tab in tabs {
            tab.mark_closed();
        }
    }
}

async fn gate_fetch(
    pipe: &Pipe,
    session: &str,
    method: &str,
    params: &Value,
    policy: Option<&OriginPolicy>,
    credentials: &ProxyCredentials,
) {
    let id = &params["requestId"];
    let (command, response) = if method == "Fetch.authRequired" {
        let auth = if policy.is_some() {
            credentials.auth_response(&params["authChallenge"])
        } else {
            json!({"response":"CancelAuth"})
        };
        ("Fetch.continueWithAuth", json!({"requestId":id,"authChallengeResponse":auth}))
    } else if policy
        .zip(params["request"]["url"].as_str())
        .is_some_and(|(policy, raw)| policy.check_url(raw).is_ok())
    {
        ("Fetch.continueRequest", json!({"requestId":id}))
    } else {
        ("Fetch.failRequest", json!({"requestId":id,"errorReason":"BlockedByClient"}))
    };
    let _ = pipe.call(Some(session), command, response).await;
}

fn fetch_options() -> Value {
    json!({"patterns":[{"urlPattern":"*","requestStage":"Request"}],"handleAuthRequests":true})
}

fn browser_event(tasks: &mut JoinSet<()>, host: Arc<HostProcess>, method: &str, params: &Value) {
    match method {
        "Target.detachedFromTarget" => {
            if let Some(tab) = params["sessionId"].as_str().and_then(|session| host.session_tab(session))
                && let Some(context) = host.remove(&tab.page.handle().id)
            {
                tasks.spawn(async move {
                    host.dispose(&context).await;
                });
            }
        }
        "Target.attachedToTarget" => {
            if let Some(target) = AttachedTarget::from_event(params) {
                attached_target(tasks, host, target);
            }
        }
        "Browser.downloadWillBegin" => host.downloads.begin(params, &host.policy),
        "Browser.downloadProgress" => {
            let download = host.downloads.progress(params);
            if let Some(update) = download {
                tasks.spawn(async move {
                    host.downloads.finish(&host.pipe, update, |frame| host.owner_of_frame(frame)).await;
                });
            }
        }
        _ => {}
    }
}

fn attached_target(tasks: &mut JoinSet<()>, host: Arc<HostProcess>, target: AttachedTarget) {
    if let Some(parent) = target.opener.as_deref().and_then(|opener| host.tab(opener)) {
        let Ok((slot, opening)) = host.quota.reserve(parent.page.handle().owner_session.as_deref()) else {
            tasks.spawn(async move {
                host.reject_popup(&target).await;
            });
            return;
        };
        let (ready, child) = oneshot::channel();
        host.children
            .lock()
            .expect("Host popup handles")
            .entry(parent.page.handle().id.clone())
            .or_default()
            .push_back(child);
        tasks.spawn(async move {
            let _opening = opening;
            match host.adopt(&target, &parent, slot).await {
                Ok(handle) => {
                    let _ = ready.send(handle);
                }
                Err(_) => {
                    let _ = host.close_target(&target.id).await;
                }
            }
        });
    } else {
        tasks.spawn(async move {
            host.complete_open(target).await;
        });
    }
}

#[cfg(test)]
#[path = "host/autofill_tests.rs"]
mod autofill_tests;

#[cfg(test)]
mod tests {
    use std::{fs, os::unix::fs::PermissionsExt};

    use tokio::{
        io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
        net::TcpListener,
    };

    use super::*;
    use crate::discover_chromium;

    #[tokio::test]
    async fn real_chromium_authenticates_the_initial_popup_request_without_cached_credentials() {
        let Some(binary) = discover_chromium() else {
            eprintln!("SKIP real Chromium popup test: no browser executable found");
            return;
        };
        let site = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = site.local_addr().unwrap();
        let root = tempfile::tempdir().unwrap();
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let mut policy = OriginPolicy::default();
        policy.allowed_loopback_ports.insert(address.port());
        let host = HostBackend::with_binary(
            &binary,
            policy,
            HostOptions {
                data_directory: Some(root.path().into()),
                max_tabs_per_session: 1,
                ..HostOptions::default()
            },
        )
        .unwrap();
        let process = host.connection().await.unwrap();
        let opener = process.create_blank(Viewport::default(), None, None).await.unwrap();
        assert_eq!(host.list(None).await.unwrap(), Vec::new());

        // Use an inert opener so the first HTTP navigation has no cached proxy authentication.
        let url = format!("http://{address}/popup");
        let script = format!("window.open({}); true", json!(url));
        let open = opener
            .page
            .call("Runtime.evaluate", json!({"expression":script,"userGesture":true}));
        let served = serve_popup(site);
        timeout(Duration::from_secs(8), async {
            let (response, ()) = tokio::join!(open, served);
            assert!(response.unwrap().get("exceptionDetails").is_none());
        })
        .await
        .expect("the popup's first request should reach the fixture through the authenticated proxy");

        let popup = process.next_child(&opener.page.handle().id).await.unwrap();
        let view = host
            .observe(
                &popup,
                ObserveRequest {
                    view: octoii_browser_core::ObserveView::Markdown,
                    ..ObserveRequest::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(view.url, url);
        assert_eq!(view.content.as_deref(), Some("popup body"));
        assert_eq!(host.list(None).await.unwrap(), vec![popup]);
        host.shutdown().await;
    }

    async fn serve_popup(site: TcpListener) {
        let (stream, _) = site.accept().await.unwrap();
        let mut stream = BufReader::new(stream);
        let mut line = String::new();
        stream.read_line(&mut line).await.unwrap();
        assert_eq!(line, "GET /popup HTTP/1.1\r\n");
        loop {
            line.clear();
            assert_ne!(stream.read_line(&mut line).await.unwrap(), 0);
            if line == "\r\n" {
                break;
            }
        }
        stream
            .get_mut()
            .write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: text/html\r\nContent-Length: 10\r\n\r\npopup body")
            .await
            .unwrap();
    }
}
