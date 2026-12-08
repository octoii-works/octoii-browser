use std::{
    collections::{HashMap, VecDeque},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use octoii_browser_core::{
    BoxFuture, BrowserError, BrowserHandle, ConsoleEntry, DiagnosticsBatch, DownloadArtifact, NetworkEntry, ObserveRequest, OriginPolicy,
    PageError, PageView, Sanitizer, ScreenshotArtifact, Viewport, ViewportMetrics, WaitCondition,
};
use serde_json::{Value, json};
use tokio::{
    sync::{Mutex as AsyncMutex, watch},
    time::{Instant, sleep, timeout},
};

use crate::{UploadPolicy, process::now_ms, string_field};
use url::{Origin, Url};

pub trait CdpTransport: Send + Sync {
    fn call(&self, method: &'static str, params: Value) -> BoxFuture<'_, Result<Value, BrowserError>>;
}

#[derive(Debug, Clone)]
pub enum PageScope {
    Host(Arc<OriginPolicy>),
    Leased(Origin),
}

impl PageScope {
    /// # Errors
    /// Rejects any URL outside this page's navigation and observation scope.
    pub fn check_url(&self, raw: &str) -> Result<Url, BrowserError> {
        match self {
            Self::Host(policy) => policy.check_url(raw),
            Self::Leased(origin) => {
                let url = OriginPolicy::default().check_user_lent_url(raw)?;
                if &url.origin() != origin {
                    return Err(BrowserError::PolicyDenied("leased tab left its origin".into()));
                }
                Ok(url)
            }
        }
    }
}

#[derive(Debug)]
pub struct CdpPage<T> {
    pub(crate) handle: BrowserHandle,
    pub(crate) scope: PageScope,
    pub(crate) operation: AsyncMutex<()>,
    transport: T,
    pub(crate) uploads: UploadPolicy,
    closed: AtomicBool,
    loaded: watch::Sender<String>,
    data: Mutex<PageData>,
}

#[derive(Debug, Default)]
struct PageData {
    epoch: u64,
    refs: HashMap<String, ElementRef>,
    network: VecDeque<NetworkEntry>,
    console: VecDeque<ConsoleEntry>,
    errors: VecDeque<PageError>,
    pending_network: HashMap<String, NetworkEntry>,
    seq: u64,
    last_network: Option<Instant>,
    downloads: VecDeque<DownloadArtifact>,
}

#[derive(Debug, Clone)]
pub(crate) struct ElementRef {
    pub(crate) backend_id: u64,
    pub(crate) context: u64,
    pub(crate) frame_id: Arc<str>,
}

#[derive(Debug)]
pub(crate) struct Document {
    pub(crate) url: String,
    pub(crate) context: u64,
    loader: String,
    pub(crate) frame_id: String,
    pub(crate) epoch: u64,
}

impl<T: CdpTransport> CdpPage<T> {
    #[must_use]
    pub fn new(handle: BrowserHandle, transport: T, scope: PageScope, uploads: UploadPolicy) -> Self {
        Self {
            handle,
            scope,
            transport,
            uploads,
            operation: AsyncMutex::new(()),
            closed: AtomicBool::new(false),
            loaded: watch::channel(String::new()).0,
            data: Mutex::new(PageData {
                last_network: Some(Instant::now()),
                ..PageData::default()
            }),
        }
    }

    #[must_use]
    pub fn closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    pub fn mark_closed(&self) {
        self.closed.store(true, Ordering::Release);
        self.loaded.send_replace(String::new());
    }

    pub(crate) async fn call(&self, method: &'static str, params: Value) -> Result<Value, BrowserError> {
        if self.closed() {
            return Err(BrowserError::HandleNotFound);
        }
        self.transport.call(method, params).await
    }

    /// # Errors
    /// Returns a protocol error if a page domain cannot be enabled.
    pub async fn initialize(&self, viewport: Option<Viewport>) -> Result<(), BrowserError> {
        for method in [
            "Page.enable",
            "DOM.enable",
            "Accessibility.enable",
            "Runtime.enable",
            "Network.enable",
        ] {
            self.call(method, json!({})).await?;
        }
        self.call("Page.setLifecycleEventsEnabled", json!({"enabled":true})).await?;
        if let Some(viewport) = viewport {
            self.resize(viewport).await?;
        }
        Ok(())
    }

    #[must_use]
    pub const fn handle(&self) -> &BrowserHandle {
        &self.handle
    }

    #[must_use]
    pub(crate) fn latest_download(&self) -> Option<DownloadArtifact> {
        self.data.lock().expect("page data").downloads.back().cloned()
    }

    pub(crate) fn record_download(&self, artifact: DownloadArtifact) {
        push(&mut self.data.lock().expect("page data").downloads, artifact, 32);
    }

    pub(crate) async fn resize(&self, viewport: Viewport) -> Result<(), BrowserError> {
        self.call(
            "Emulation.setDeviceMetricsOverride",
            json!({
                "width": viewport.width, "height": viewport.height,
                "deviceScaleFactor": viewport.device_scale_factor, "mobile": false,
            }),
        )
        .await
        .map(|_| ())
    }

    pub(crate) async fn navigate(&self, raw: &str) -> Result<(), BrowserError> {
        let url = self.scope.check_url(raw)?;
        self.invalidate_refs();
        let mut loaded = self.loaded.subscribe();
        let response = self.call("Page.navigate", json!({"url":url.as_str()})).await?;
        if response["isDownload"] == true {
            self.settle().await;
            return Ok(());
        }
        if response.get("errorText").is_some() {
            return Err(BrowserError::PolicyDenied("Chromium navigation was blocked or failed".into()));
        }
        if let Some(loader) = response["loaderId"].as_str() {
            timeout(Duration::from_secs(12), loaded.wait_for(|value| value == loader || self.closed()))
                .await
                .map_err(|_| BrowserError::Timeout)?
                .map_err(|_| BrowserError::HandleNotFound)?;
        }
        self.document().await.map(|_| ())
    }

    pub(crate) async fn document(&self) -> Result<Document, BrowserError> {
        let epoch = self.data.lock().expect("host page data").epoch;
        let tree = self.call("Page.getFrameTree", json!({})).await?;
        self.frame_document(&tree["frameTree"]["frame"], epoch).await
    }

    pub(crate) async fn frame_document(&self, frame: &Value, epoch: u64) -> Result<Document, BrowserError> {
        let frame_id = string_field(frame, "id")?;
        let loader = string_field(frame, "loaderId")?.to_owned();
        let mut raw = string_field(frame, "url")?.to_owned();
        if let Some(fragment) = frame["urlFragment"].as_str() {
            raw.push_str(fragment);
        }
        self.scope.check_url(&raw)?;
        let world = self
            .call(
                "Page.createIsolatedWorld",
                json!({
                    "frameId":frame_id,"worldName":"Octoii Browser",
                }),
            )
            .await?;
        let context = world["executionContextId"].as_u64().ok_or_else(bad_response)?;
        let url = self.evaluate(context, "location.href").await?;
        let url = url.as_str().ok_or_else(bad_response)?;
        if url != raw {
            return Err(BrowserError::StaleElementRef);
        }
        self.ensure_epoch(epoch)?;
        Ok(Document {
            url: url.into(),
            context,
            loader,
            frame_id: frame_id.into(),
            epoch,
        })
    }

    pub(crate) async fn wait_after_navigation(&self, before: &Document) -> Result<(), BrowserError> {
        timeout(Duration::from_secs(12), async {
            loop {
                if self.closed() {
                    return Err(BrowserError::HandleNotFound);
                }
                if let Ok(next) = self.document().await
                    && (next.loader != before.loader || next.url != before.url)
                {
                    return Ok(());
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .map_err(|_| BrowserError::Timeout)?
    }

    pub(crate) async fn evaluate(&self, context: u64, expression: &str) -> Result<Value, BrowserError> {
        let result = self
            .call(
                "Runtime.evaluate",
                json!({
                    "expression":expression, "contextId":context, "returnByValue":true,
                    "awaitPromise":true, "timeout":3000,
                }),
            )
            .await?;
        runtime_result(result)
    }

    /// Reset element references after detaching from the browser document.
    pub fn invalidate_references(&self) {
        self.invalidate_refs();
    }

    /// Record a user-selected element in the page's incremental diagnostics.
    pub fn cite(&self, text: &str) {
        let mut data = self.data.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let seq = data.next_seq();
        push(
            &mut data.console,
            ConsoleEntry {
                seq,
                level: "cite".into(),
                text: Sanitizer::sanitize_text(text, 2_048).0,
                timestamp_ms: now_ms(),
            },
            500,
        );
    }

    pub(crate) fn invalidate_refs(&self) {
        let mut data = self.data.lock().expect("host page data");
        data.epoch += 1;
        data.refs.clear();
    }

    pub(crate) fn node(&self, document: &Document, reference: &str) -> Result<ElementRef, BrowserError> {
        let data = self.data.lock().expect("host page data");
        if data.epoch != document.epoch {
            return Err(BrowserError::StaleElementRef);
        }
        data.refs.get(reference).cloned().ok_or(BrowserError::StaleElementRef)
    }

    fn ensure_epoch(&self, epoch: u64) -> Result<(), BrowserError> {
        if self.data.lock().expect("host page data").epoch == epoch {
            Ok(())
        } else {
            Err(BrowserError::StaleElementRef)
        }
    }

    /// # Errors
    /// Returns an error for an ineligible document, invalid screenshot, or failed transport.
    ///
    /// # Panics
    /// Panics if the internal page state lock has been poisoned.
    pub async fn observe(&self, request: ObserveRequest) -> Result<PageView, BrowserError> {
        let _operation = self.operation.lock().await;
        let request = request.bounded();
        if request.include_a11y {
            self.invalidate_refs();
        }
        let document = self.document().await?;
        let expression = format!("({})({})", crate::snapshot::OBSERVE_PAGE, request.include_text);
        let snapshot = self.evaluate(document.context, &expression).await?;
        let (text, text_truncated) = snapshot["text"].as_str().map_or((None, false), |text| {
            let (text, truncated) = Sanitizer::sanitize_text(text, request.max_text_bytes);
            (Some(text), truncated)
        });
        let crate::snapshot::Snapshot {
            a11y,
            refs,
            truncated: a11y_truncated,
            marks,
        } = self.accessibility(&document, request).await?;
        let screenshot = if request.include_screenshot {
            Some(self.screenshot(&document, request.max_screenshot_bytes, &marks).await?)
        } else {
            None
        };
        let mut data = self.data.lock().expect("host page data");
        if data.epoch != document.epoch {
            return Err(BrowserError::StaleElementRef);
        }
        if request.include_a11y {
            data.refs = refs;
        }
        let cursor = request.diag_cursor.unwrap_or_default();
        Ok(PageView {
            handle: self.handle.clone(),
            url: Sanitizer::sanitize_url(&document.url),
            title: short(&snapshot["title"]),
            epoch: data.epoch,
            viewport: serde_json::from_value::<ViewportMetrics>(snapshot["viewport"].clone()).map_err(|_| bad_response())?,
            text,
            text_truncated,
            a11y,
            a11y_truncated,
            screenshot,
            downloads: data.downloads.drain(..).collect(),
            diagnostics: data.diagnostics(cursor),
            next_diag_cursor: data.seq,
            handoff: None,
        })
    }

    async fn screenshot(&self, document: &Document, max: usize, marks: &Value) -> Result<ScreenshotArtifact, BrowserError> {
        self.evaluate(document.context, &format!("({})({marks})", crate::snapshot::OVERLAY))
            .await?;
        let result = self
            .call("Page.captureScreenshot", json!({"format":"png","captureBeyondViewport":false}))
            .await;
        let cleared = self
            .evaluate(document.context, "globalThis.octoiiScreenshotOverlay?.remove()")
            .await;
        let result = result?;
        cleared?;
        let encoded = string_field(&result, "data")?;
        if encoded.len() > max.div_ceil(3) * 4 {
            return Err(BrowserError::PayloadTooLarge);
        }
        let png_bytes = STANDARD.decode(encoded).map_err(|_| bad_response())?;
        ScreenshotArtifact::from_png(png_bytes, max)
    }

    pub(crate) async fn wait(&self, condition: WaitCondition, timeout_ms: Option<u64>) -> Result<(), BrowserError> {
        timeout(Duration::from_millis(timeout_ms.unwrap_or(10_000)), async {
            loop {
                if self.closed() {
                    return Err(BrowserError::HandleNotFound);
                }
                if self.satisfies(&condition).await? {
                    return Ok(());
                }
                sleep(Duration::from_millis(40)).await;
            }
        })
        .await
        .map_err(|_| BrowserError::Timeout)?
    }

    async fn satisfies(&self, condition: &WaitCondition) -> Result<bool, BrowserError> {
        if let WaitCondition::NetworkIdle { quiet_ms } = condition {
            return Ok(self.network_quiet(Duration::from_millis(*quiet_ms)));
        }
        let document = match self.document().await {
            Ok(document) => document,
            Err(BrowserError::StaleElementRef) => return Ok(false),
            Err(error) => return Err(error),
        };
        match condition {
            WaitCondition::Load => Ok(self.evaluate(document.context, "document.readyState").await? == "complete"),
            WaitCondition::UrlContains { substring } => Ok(Sanitizer::sanitize_url(&document.url).contains(substring)),
            WaitCondition::Text { text } => {
                let expression = format!("(document.body?.innerText ?? '').includes({})", json!(text));
                Ok(self.evaluate(document.context, &expression).await? == true)
            }
            WaitCondition::NetworkIdle { .. } => unreachable!("network wait is independent of the document"),
        }
    }

    fn network_quiet(&self, quiet: Duration) -> bool {
        let data = self.data.lock().expect("page data");
        data.pending_network.is_empty() && data.last_network.is_none_or(|last| last.elapsed() >= quiet)
    }

    pub(crate) async fn settle(&self) {
        let started = Instant::now();
        let _ = timeout(Duration::from_millis(250), async {
            loop {
                sleep(Duration::from_millis(40)).await;
                if started.elapsed() >= Duration::from_millis(80) && self.network_quiet(Duration::from_millis(80)) {
                    break;
                }
            }
        })
        .await;
    }

    /// Process a CDP event from the page transport.
    ///
    /// # Panics
    /// Panics if the internal page state lock has been poisoned.
    pub fn event(&self, method: &str, params: &Value) {
        match method {
            "Page.frameNavigated" | "Page.navigatedWithinDocument" | "Runtime.executionContextsCleared" => self.invalidate_refs(),
            "Page.lifecycleEvent" if params["name"] == "load" => {
                if let Some(loader) = params["loaderId"].as_str() {
                    self.loaded.send_replace(loader.into());
                }
            }
            "Inspector.detached" | "Inspector.targetCrashed" => self.mark_closed(),
            _ => self.data.lock().expect("host page data").diagnostic_event(method, params),
        }
    }
}

pub(crate) fn runtime_result(mut value: Value) -> Result<Value, BrowserError> {
    if value.get("exceptionDetails").is_some() {
        return Err(BrowserError::Protocol("Chromium script raised an exception".into()));
    }
    Ok(value["result"]["value"].take())
}

fn bad_response() -> BrowserError {
    BrowserError::Protocol("invalid Chromium page response".into())
}

fn short(value: &Value) -> String {
    Sanitizer::sanitize_text(value.as_str().unwrap_or_default(), 2_048).0
}

fn diagnostic_url(value: &Value) -> String {
    let mut url = Sanitizer::sanitize_url(value.as_str().unwrap_or_default());
    url.truncate(url.floor_char_boundary(2_048));
    url
}

impl PageData {
    fn diagnostics(&self, cursor: u64) -> DiagnosticsBatch {
        DiagnosticsBatch {
            console: self.console.iter().filter(|entry| entry.seq > cursor).cloned().collect(),
            page_errors: self.errors.iter().filter(|entry| entry.seq > cursor).cloned().collect(),
            network: self.network.iter().filter(|entry| entry.seq > cursor).cloned().collect(),
        }
    }

    fn diagnostic_event(&mut self, method: &str, params: &Value) {
        if method.starts_with("Network.") {
            self.last_network = Some(Instant::now());
        }
        match method {
            "Network.requestWillBeSent" => self.network_started(params),
            "Network.responseReceived" | "Network.loadingFailed" => self.network_finished(method, params),
            "Runtime.consoleAPICalled" => self.console_message(params),
            "Runtime.exceptionThrown" => self.page_error(params),
            _ => {}
        }
    }

    fn next_seq(&mut self) -> u64 {
        self.seq += 1;
        self.seq
    }

    fn network_started(&mut self, params: &Value) {
        let Some(id) = params["requestId"].as_str() else { return };
        if self.pending_network.len() >= 1_000 {
            self.pending_network.clear();
        }
        self.pending_network.insert(
            id.into(),
            NetworkEntry {
                seq: 0,
                method: short(&params["request"]["method"]),
                url: diagnostic_url(&params["request"]["url"]),
                status: None,
                resource_type: short(&params["type"]),
                failed_reason: None,
                timestamp_ms: now_ms(),
            },
        );
    }

    fn network_finished(&mut self, method: &str, params: &Value) {
        if let Some(mut entry) = params["requestId"].as_str().and_then(|id| self.pending_network.remove(id)) {
            entry.seq = self.next_seq();
            entry.status = params["response"]["status"].as_u64().and_then(|status| u16::try_from(status).ok());
            if method == "Network.loadingFailed" {
                entry.failed_reason = Some(short(&params["errorText"]));
            }
            push(&mut self.network, entry, 500);
        }
    }

    fn console_message(&mut self, params: &Value) {
        let text = params["args"]
            .as_array()
            .into_iter()
            .flatten()
            .take(16)
            .map(|arg| {
                if arg["value"].is_string() {
                    short(&arg["value"])
                } else {
                    short(&arg["description"])
                }
            })
            .collect::<Vec<_>>()
            .join(" ");
        let entry = ConsoleEntry {
            seq: self.next_seq(),
            level: short(&params["type"]),
            text: Sanitizer::sanitize_text(&text, 2_048).0,
            timestamp_ms: now_ms(),
        };
        push(&mut self.console, entry, 500);
    }

    fn page_error(&mut self, params: &Value) {
        let details = &params["exceptionDetails"];
        let entry = PageError {
            seq: self.next_seq(),
            message: details["exception"]["description"]
                .as_str()
                .map_or_else(|| short(&details["text"]), |text| Sanitizer::sanitize_text(text, 2_048).0),
            source: diagnostic_url(&details["url"]),
            timestamp_ms: now_ms(),
        };
        push(&mut self.errors, entry, 200);
    }
}

fn push<T>(queue: &mut VecDeque<T>, entry: T, limit: usize) {
    if queue.len() == limit {
        queue.pop_front();
    }
    queue.push_back(entry);
}
