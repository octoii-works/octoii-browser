use std::{
    collections::{BTreeSet, HashMap},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, Weak},
    time::Duration,
};

use octoii_browser_core::{
    ActionResult, BoxFuture, BrowserAction, BrowserBackend, BrowserError, BrowserHandle, BrowserLocation, HandoffRequest, HandoffState,
    ObserveRequest, OpenRequest, OriginPolicy, PageView, ProfileMode, Viewport,
};
use serde_json::{Value, json};
use tokio::{
    sync::{Mutex as AsyncMutex, mpsc},
    task::{JoinHandle, JoinSet},
    time::{Instant, timeout},
};

use crate::{
    CdpPage, CdpTransport, PageScope,
    downloads::Downloads,
    egress::{EgressProxy, ProxyCredentials},
    pipe::Pipe,
    process::{CLOSE_TIMEOUT, ChromiumProcess, data_directory, discover_chromium, now_ms},
    string_field,
};

type Pool = AsyncMutex<Option<Arc<HostProcess>>>;
type Pages = Mutex<HashMap<String, Arc<HostTab>>>;

#[derive(Debug, Clone)]
pub struct HostOptions {
    pub profile: ProfileMode,
    pub data_directory: PathBuf,
    pub idle_timeout: Duration,
    pub approved_eval_digests: BTreeSet<String>,
}

impl Default for HostOptions {
    fn default() -> Self {
        Self {
            profile: ProfileMode::Ephemeral,
            data_directory: data_directory(),
            idle_timeout: Duration::from_secs(60),
            approved_eval_digests: BTreeSet::new(),
        }
    }
}

#[derive(Debug)]
pub struct HostBackend {
    binary: PathBuf,
    options: HostOptions,
    policy: Arc<OriginPolicy>,
    pool: Arc<Pool>,
}

#[derive(Debug)]
struct HostProcess {
    pipe: Arc<Pipe>,
    policy: Arc<OriginPolicy>,
    options: HostOptions,
    tabs: Pages,
    children: Mutex<HashMap<String, Vec<BrowserHandle>>>,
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
    /// Returns an error if no supported Chromium installation can be discovered.
    pub fn new(policy: OriginPolicy, options: HostOptions) -> Result<Self, BrowserError> {
        let binary = discover_chromium().ok_or_else(|| {
            BrowserError::BackendUnavailable("install Chromium or set OCTOII_BROWSER_CHROME_BIN to its absolute path".into())
        })?;
        Self::with_binary(&binary, policy, options)
    }

    /// # Errors
    /// Returns an error for invalid options or a relative browser path.
    pub fn with_binary(binary: &Path, policy: OriginPolicy, options: HostOptions) -> Result<Self, BrowserError> {
        options.profile.validate()?;
        if !binary.is_absolute() || !options.data_directory.is_absolute() || options.idle_timeout.is_zero() {
            return Err(BrowserError::PolicyDenied("invalid Host paths or idle timeout".into()));
        }
        if options
            .approved_eval_digests
            .iter()
            .any(|digest| digest.len() != 64 || !digest.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)))
        {
            return Err(BrowserError::PolicyDenied(
                "approved Eval digest must be 64 lowercase hexadecimal characters".into(),
            ));
        }
        Ok(Self {
            binary: binary.into(),
            options,
            policy: Arc::new(policy),
            pool: Arc::new(Pool::default()),
        })
    }

    async fn connection(&self) -> Result<Arc<HostProcess>, BrowserError> {
        let mut pool = self.pool.lock().await;
        if let Some(process) = pool.as_ref() {
            process.touch();
            return Ok(process.clone());
        }
        let process = HostProcess::start(&self.binary, self.policy.clone(), self.options.clone()).await?;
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
            .filter(|tab| tab.page.handle() == handle && !tab.page.closed())
            .ok_or(BrowserError::HandleNotFound)?;
        process.touch();
        Ok((process, tab))
    }

    pub async fn shutdown(&self) {
        if let Some(process) = self.pool.lock().await.take() {
            process.stop().await;
        }
    }
}

impl HostProcess {
    async fn start(binary: &Path, policy: Arc<OriginPolicy>, options: HostOptions) -> Result<Arc<Self>, BrowserError> {
        let egress = EgressProxy::start(policy.clone()).await?;
        let credentials = egress.credentials();
        let downloads = Downloads::new(&options.data_directory)?;
        let (process, reader, writer) = ChromiumProcess::launch(binary, &options.profile, &options.data_directory, egress.addr())?;
        let (pipe, messages) = Pipe::new(reader, writer);
        let pipe = Arc::new(pipe);
        pipe.call(None, "Browser.getVersion", json!({})).await?;
        let host = Arc::new(Self {
            pipe: pipe.clone(),
            policy,
            options,
            tabs: Pages::default(),
            children: Mutex::default(),
            last_activity: Mutex::new(Instant::now()),
            downloads,
            process: Mutex::new(Some(process)),
            events: Mutex::default(),
            _egress: egress,
        });
        let events = tokio::spawn(dispatch_events(messages, pipe, Arc::downgrade(&host), credentials));
        *host.events.lock().expect("Host events") = Some(events);
        host.pipe.call(None, "Target.setDiscoverTargets", json!({"discover":true})).await?;
        if matches!(host.options.profile, ProfileMode::Named(_)) {
            host.download_behavior(None).await?;
        }
        Ok(host)
    }

    async fn stop(&self) {
        let process = self.process.lock().expect("Chromium process").take();
        if let Some(process) = process {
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

    async fn download_behavior(&self, context: Option<&str>) -> Result<(), BrowserError> {
        let mut options = json!({"behavior":"allowAndName","downloadPath":self.downloads.path(),"eventsEnabled":true});
        if let Some(context) = context {
            options["browserContextId"] = json!(context);
        }
        self.pipe.call(None, "Browser.setDownloadBehavior", options).await?;
        Ok(())
    }

    async fn create(&self, url: &str, viewport: Viewport) -> Result<BrowserHandle, BrowserError> {
        let context = if self.options.profile == ProfileMode::Ephemeral {
            let context = self
                .pipe
                .call(None, "Target.createBrowserContext", json!({"disposeOnDetach":true}))
                .await?;
            Some(string_field(&context, "browserContextId")?.to_owned())
        } else {
            None
        };
        let created = self.create_in_context(url, viewport, context.as_deref()).await;
        if created.is_err()
            && let Some(context) = context.as_deref()
        {
            self.dispose(context).await;
        }
        created
    }

    async fn create_in_context(&self, url: &str, viewport: Viewport, context: Option<&str>) -> Result<BrowserHandle, BrowserError> {
        let mut params = json!({"url":"about:blank","background":true});
        if let Some(context) = context {
            self.download_behavior(Some(context)).await?;
            params["browserContextId"] = json!(context);
        }
        let result = self.pipe.call(None, "Target.createTarget", params).await?;
        let target = string_field(&result, "targetId")?;
        let opened = async {
            let tab = self.attach(target, context).await?;
            tab.page.initialize(Some(viewport)).await?;
            tab.page.navigate(url).await?;
            Ok(tab.page.handle().clone())
        }
        .await;
        if opened.is_err() {
            let _ = self.close_target(target).await;
        }
        opened
    }

    async fn attach(&self, target: &str, context: Option<&str>) -> Result<Arc<HostTab>, BrowserError> {
        let result = self
            .pipe
            .call(None, "Target.attachToTarget", json!({"targetId":target,"flatten":true}))
            .await?;
        let session = string_field(&result, "sessionId")?.to_owned();
        let tab = Arc::new(HostTab {
            session: session.clone(),
            context: context.map(str::to_owned),
            page: CdpPage::new(
                BrowserHandle {
                    id: target.into(),
                    location: BrowserLocation::Host,
                    target_id: target.into(),
                    created_at_ms: now_ms(),
                },
                PipeTransport {
                    session,
                    pipe: self.pipe.clone(),
                },
                PageScope::Host(self.policy.clone()),
            ),
        });
        self.tabs.lock().expect("Host tabs").insert(target.into(), tab.clone());
        tab.page
            .call(
                "Fetch.enable",
                json!({
                    "patterns":[{"urlPattern":"*","requestStage":"Request"}],"handleAuthRequests":true,
                }),
            )
            .await?;
        Ok(tab)
    }

    async fn close_target(&self, id: &str) -> Result<(), BrowserError> {
        self.pipe.call(None, "Target.closeTarget", json!({"targetId":id})).await?;
        self.remove(id).await;
        Ok(())
    }

    async fn remove(&self, id: &str) {
        let context = {
            let mut tabs = self.tabs.lock().expect("Host tabs");
            tabs.remove(id).and_then(|tab| {
                tab.page.mark_closed();
                let context = tab.context.clone()?;
                (!tabs.values().any(|tab| tab.context.as_ref() == Some(&context))).then_some(context)
            })
        };
        if let Some(context) = context {
            self.dispose(&context).await;
        }
        self.touch();
    }

    async fn dispose(&self, context: &str) {
        let _ = self
            .pipe
            .call(None, "Target.disposeBrowserContext", json!({"browserContextId":context}))
            .await;
    }

    async fn adopt(&self, target: &str, opener: &str) -> Result<(), BrowserError> {
        let parent = self.tab(opener).ok_or(BrowserError::HandleNotFound)?;
        let tab = self.attach(target, parent.context.as_deref()).await?;
        tab.page.initialize(Some(Viewport::default())).await?;
        timeout(Duration::from_secs(4), async {
            loop {
                let response = self.pipe.call(None, "Target.getTargetInfo", json!({"targetId":target})).await?;
                let raw = response["targetInfo"]["url"].as_str().unwrap_or_default();
                if !matches!(raw, "" | "about:blank") {
                    self.policy.check_url(raw)?;
                    return Ok(());
                }
                tokio::time::sleep(Duration::from_millis(30)).await;
            }
        })
        .await
        .map_err(|_| BrowserError::Timeout)??;
        if parent.page.closed() {
            return Err(BrowserError::HandleNotFound);
        }
        self.children
            .lock()
            .expect("Host popup handles")
            .entry(opener.into())
            .or_default()
            .push(tab.page.handle().clone());
        Ok(())
    }

    pub(crate) fn owner_of_frame(&self, frame: &str) -> Option<Arc<HostTab>> {
        self.tab(frame)
            .or_else(|| self.downloads.owner(frame).and_then(|target| self.tab(&target)))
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
            runtime.spawn(async move {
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
            let process = self.connection().await?;
            process.create(url.as_str(), viewport).await
        })
    }

    fn observe(&self, handle: &BrowserHandle, request: ObserveRequest) -> BoxFuture<'_, Result<PageView, BrowserError>> {
        let handle = handle.clone();
        Box::pin(async move {
            let (_, tab) = self.tab(&handle).await?;
            tab.page.observe(request).await
        })
    }

    fn act(&self, handle: &BrowserHandle, action: BrowserAction) -> BoxFuture<'_, Result<ActionResult, BrowserError>> {
        let handle = handle.clone();
        Box::pin(async move {
            let (process, tab) = self.tab(&handle).await?;
            if let BrowserAction::Eval { approval_digest, .. } = &action {
                action.validate()?;
                if !self.options.approved_eval_digests.contains(approval_digest) {
                    return Err(BrowserError::PolicyDenied(
                        "Eval script digest requires approval from the Host operator".into(),
                    ));
                }
            }
            let last = tab.page.latest_download();
            let mut result = tab.page.act(action).await?;
            let mut children = process.children.lock().expect("Host popup handles");
            if let Some(children) = children.get_mut(&handle.id)
                && !children.is_empty()
            {
                result.spawned_handle = Some(children.remove(0));
            }
            result.download = tab.page.latest_download().filter(|download| Some(download) != last.as_ref());
            Ok(result)
        })
    }

    fn request_handoff(&self, handle: &BrowserHandle, _: HandoffRequest) -> BoxFuture<'_, Result<HandoffState, BrowserError>> {
        self.no_handoff(handle)
    }

    fn wait_handoff(&self, handle: &BrowserHandle, _: &str) -> BoxFuture<'_, Result<HandoffState, BrowserError>> {
        self.no_handoff(handle)
    }

    fn close(&self, handle: &BrowserHandle) -> BoxFuture<'_, Result<(), BrowserError>> {
        let handle = handle.clone();
        Box::pin(async move {
            let (process, tab) = self.tab(&handle).await?;
            let _operation = tab.page.operation.lock().await;
            process.close_target(&handle.id).await
        })
    }

    fn list(&self) -> BoxFuture<'_, Result<Vec<BrowserHandle>, BrowserError>> {
        Box::pin(async move {
            let Some(process) = self.pool.lock().await.clone() else {
                return Ok(Vec::new());
            };
            let mut handles: Vec<_> = process
                .tabs
                .lock()
                .expect("Host tabs")
                .values()
                .filter(|tab| !tab.page.closed())
                .map(|tab| tab.page.handle().clone())
                .collect();
            handles.sort_unstable_by(|left, right| left.id.cmp(&right.id));
            Ok(handles)
        })
    }
}

impl HostBackend {
    fn no_handoff(&self, handle: &BrowserHandle) -> BoxFuture<'_, Result<HandoffState, BrowserError>> {
        let handle = handle.clone();
        Box::pin(async move {
            self.tab(&handle).await?;
            Err(BrowserError::BackendUnavailable("human handoff requires a UserBrowser tab".into()))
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
                    let tab = host.tabs.lock().expect("Host tabs").values().find(|tab|tab.session==session).cloned();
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
                        tab.page.event(method,params);
                    }
                } else {
                    browser_event(&mut tasks,host,method,params);
                }
            }
            _=tasks.join_next(),if !tasks.is_empty()=>{}
        }
    }
    if let Some(host) = host.upgrade() {
        for tab in host.tabs.lock().expect("Host tabs").values() {
            tab.page.mark_closed();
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

fn browser_event(tasks: &mut JoinSet<()>, host: Arc<HostProcess>, method: &str, params: &Value) {
    match method {
        "Target.targetDestroyed" => {
            if let Some(id) = params["targetId"].as_str().map(str::to_owned) {
                tasks.spawn(async move {
                    host.remove(&id).await;
                });
            }
        }
        "Target.targetCreated" => {
            let info = &params["targetInfo"];
            if info["type"] == "page"
                && let Some((id, opener)) = info["targetId"].as_str().zip(info["openerId"].as_str())
                && host.tab(opener).is_some()
            {
                let (id, opener) = (id.to_owned(), opener.to_owned());
                tasks.spawn(async move {
                    if host.adopt(&id, &opener).await.is_err() {
                        let _ = host.close_target(&id).await;
                    }
                });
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
