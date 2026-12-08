//! Isolated headless Chromium controlled through two private Unix pipes.

mod actions;
mod network;
mod page;
mod pipe;
mod process;

use std::{
    collections::HashMap,
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};

use octoii_browser_core::{
    ActionResult, BoxFuture, BrowserAction, BrowserBackend, BrowserError, BrowserHandle, BrowserLocation, HandoffRequest, HandoffState,
    ObserveRequest, OpenRequest, OriginPolicy, PageView, Viewport,
};
use serde_json::{Value, json};
use tokio::{
    sync::mpsc,
    task::{JoinHandle, JoinSet},
    time::timeout,
};

use crate::{
    page::Tab,
    pipe::Pipe,
    process::{CLOSE_TIMEOUT, ChromiumProcess, now_ms},
};
pub use process::discover_chromium;

type Tabs = Mutex<HashMap<String, Arc<Tab>>>;

#[derive(Debug)]
pub struct HostBackend {
    pipe: Arc<Pipe>,
    policy: Arc<OriginPolicy>,
    tabs: Arc<Tabs>,
    process: Option<ChromiumProcess>,
    events: JoinHandle<()>,
}

impl HostBackend {
    /// # Errors
    /// Returns an error if Chromium cannot be located, launched or initialized.
    pub async fn launch(policy: OriginPolicy) -> Result<Self, BrowserError> {
        let binary = discover_chromium().ok_or_else(|| {
            BrowserError::BackendUnavailable("install Chromium or set OCTOII_BROWSER_CHROME_BIN to its absolute path".into())
        })?;
        Self::launch_with(&binary, policy).await
    }

    /// # Errors
    /// Returns an error if the supplied Chromium cannot be launched or initialized.
    pub async fn launch_with(binary: &Path, policy: OriginPolicy) -> Result<Self, BrowserError> {
        let (process, reader, writer) = ChromiumProcess::launch(binary)?;
        let (pipe, messages) = Pipe::new(reader, writer);
        let pipe = Arc::new(pipe);
        let tabs = Arc::new(Tabs::default());
        let policy = Arc::new(policy);
        let events = tokio::spawn(dispatch_events(messages, pipe.clone(), tabs.clone(), policy.clone()));
        let backend = Self {
            pipe,
            policy,
            tabs,
            process: Some(process),
            events,
        };
        backend.pipe.call(None, "Browser.getVersion", json!({})).await?;
        backend
            .pipe
            .call(None, "Browser.setDownloadBehavior", json!({"behavior":"deny"}))
            .await?;
        Ok(backend)
    }

    pub async fn shutdown(mut self) {
        close_browser(&self.pipe).await;
        self.events.abort();
        drop(self.process.take());
    }

    fn tab(&self, handle: &BrowserHandle) -> Result<Arc<Tab>, BrowserError> {
        self.tabs
            .lock()
            .expect("host tabs")
            .get(&handle.id)
            .filter(|tab| tab.handle == *handle && !tab.closed())
            .cloned()
            .ok_or(BrowserError::HandleNotFound)
    }

    async fn create_tab(&self, viewport: Viewport, url: &str) -> Result<BrowserHandle, BrowserError> {
        let target = self
            .pipe
            .call(None, "Target.createTarget", json!({"url":"about:blank","background":true}))
            .await?;
        let target = string_field(&target, "targetId")?.to_owned();
        match self.attach(&target, viewport, url).await {
            Ok(handle) => Ok(handle),
            Err(error) => {
                self.tabs.lock().expect("host tabs").remove(&target);
                let _ = self.pipe.call(None, "Target.closeTarget", json!({"targetId":target})).await;
                Err(error)
            }
        }
    }

    async fn attach(&self, target: &str, viewport: Viewport, url: &str) -> Result<BrowserHandle, BrowserError> {
        let session = self
            .pipe
            .call(None, "Target.attachToTarget", json!({"targetId":target,"flatten":true}))
            .await?;
        let tab = Arc::new(Tab::new(
            BrowserHandle {
                id: target.into(),
                target_id: target.into(),
                location: BrowserLocation::Host,
                created_at_ms: now_ms(),
            },
            string_field(&session, "sessionId")?.to_owned(),
            self.pipe.clone(),
        ));
        self.tabs.lock().expect("host tabs").insert(target.into(), tab.clone());
        tab.initialize(viewport).await?;
        tab.navigate(url, &self.policy).await?;
        Ok(tab.handle.clone())
    }
}

impl Drop for HostBackend {
    fn drop(&mut self) {
        self.events.abort();
        if let Some(process) = self.process.take()
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            let pipe = self.pipe.clone();
            runtime.spawn(async move {
                close_browser(&pipe).await;
                drop(process);
            });
        }
    }
}

async fn close_browser(pipe: &Pipe) {
    let _ = timeout(CLOSE_TIMEOUT, pipe.call(None, "Browser.close", json!({}))).await;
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
            network::resolve(&self.policy, &url).await?;
            self.create_tab(viewport, url.as_str()).await
        })
    }

    fn observe(&self, handle: &BrowserHandle, request: ObserveRequest) -> BoxFuture<'_, Result<PageView, BrowserError>> {
        let tab = self.tab(handle);
        Box::pin(async move {
            let tab = tab?;
            let _operation = tab.operation.lock().await;
            tab.observe(request.bounded(), &self.policy).await
        })
    }

    fn act(&self, handle: &BrowserHandle, action: BrowserAction) -> BoxFuture<'_, Result<ActionResult, BrowserError>> {
        let tab = self.tab(handle);
        Box::pin(async move {
            let tab = tab?;
            let _operation = tab.operation.lock().await;
            action.validate()?;
            tab.act(action, &self.policy).await
        })
    }

    fn request_handoff(&self, handle: &BrowserHandle, _: HandoffRequest) -> BoxFuture<'_, Result<HandoffState, BrowserError>> {
        let tab = self.tab(handle);
        Box::pin(async move {
            tab?;
            Err(headless_handoff())
        })
    }

    fn wait_handoff(&self, handle: &BrowserHandle, _: &str) -> BoxFuture<'_, Result<HandoffState, BrowserError>> {
        let tab = self.tab(handle);
        Box::pin(async move {
            tab?;
            Err(headless_handoff())
        })
    }

    fn close(&self, handle: &BrowserHandle) -> BoxFuture<'_, Result<(), BrowserError>> {
        let tab = self.tab(handle);
        Box::pin(async move {
            let tab = tab?;
            let _operation = tab.operation.lock().await;
            if !tab.closed() {
                self.pipe
                    .call(None, "Target.closeTarget", json!({"targetId":tab.handle.target_id}))
                    .await?;
                tab.mark_closed();
            }
            self.tabs.lock().expect("host tabs").remove(&tab.handle.id);
            Ok(())
        })
    }

    fn list(&self) -> BoxFuture<'_, Result<Vec<BrowserHandle>, BrowserError>> {
        Box::pin(async move {
            let mut handles: Vec<_> = self
                .tabs
                .lock()
                .expect("host tabs")
                .values()
                .filter(|tab| !tab.closed())
                .map(|tab| tab.handle.clone())
                .collect();
            handles.sort_unstable_by(|left, right| left.id.cmp(&right.id));
            Ok(handles)
        })
    }
}

fn headless_handoff() -> BrowserError {
    BrowserError::BackendUnavailable("human handoff requires a UserBrowser tab".into())
}

async fn dispatch_events(mut events: mpsc::Receiver<Value>, pipe: Arc<Pipe>, tabs: Arc<Tabs>, policy: Arc<OriginPolicy>) {
    let mut requests = JoinSet::new();
    loop {
        tokio::select! {
            event = events.recv() => {
                let Some(event) = event else { break };
                let method = event["method"].as_str().unwrap_or_default();
                let params = &event["params"];
                if method == "Target.detachedFromTarget" {
                    tabs.lock().expect("host tabs").retain(|_, tab| {
                        if Some(tab.session.as_str()) == params["sessionId"].as_str() {
                            tab.mark_closed();
                            return false;
                        }
                        true
                    });
                }
                if let Some(session) = event["sessionId"].as_str() {
                    let tab = tabs.lock().expect("host tabs").values()
                        .find(|tab| tab.session == session).cloned();
                    if let Some(tab) = tab {
                        if method == "Fetch.requestPaused" {
                            if requests.len() < 32 {
                                requests.spawn(serve_request(tab, policy.clone(), params.clone()));
                            } else {
                                tab.reject_request(params).await;
                            }
                        } else {
                            tab.event(method, params);
                        }
                    } else if method == "Fetch.requestPaused" {
                        let _ = pipe.call(Some(session), "Fetch.failRequest", json!({
                            "requestId": params["requestId"], "errorReason": "BlockedByClient",
                        })).await;
                    }
                }
            }
            _ = requests.join_next(), if !requests.is_empty() => {}
        }
    }
    for tab in tabs.lock().expect("host tabs").values() {
        tab.mark_closed();
    }
}

async fn serve_request(tab: Arc<Tab>, policy: Arc<OriginPolicy>, paused: Value) {
    let result = timeout(Duration::from_secs(17), network::fulfill(&policy, &paused)).await;
    if let Ok(Ok(response)) = result
        && tab.call("Fetch.fulfillRequest", response).await.is_ok()
    {
        return;
    }
    tab.reject_request(&paused).await;
}

fn string_field<'a>(value: &'a Value, field: &'static str) -> Result<&'a str, BrowserError> {
    value[field]
        .as_str()
        .ok_or_else(|| BrowserError::Protocol(format!("Chromium omitted {field}")))
}
