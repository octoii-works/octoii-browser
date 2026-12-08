use std::{
    collections::{HashMap, HashSet, VecDeque},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU8, Ordering},
    },
    time::Duration,
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use octoii_browser_core::{
    AuditOrigin, BoxFuture, BrowserError, BrowserHandle, ConsoleEntry, DiagnosticsBatch, DownloadArtifact, NetworkEntry, ObserveRequest,
    ObserveView, OriginPolicy, PageError, PageView, Sanitizer, ScreenshotArtifact, ScreenshotFormat, ScreenshotRequest, Viewport,
    ViewportMetrics, WaitCondition,
};
use serde_json::{Value, json};
use tokio::{
    sync::{Mutex as AsyncMutex, watch},
    time::{Instant, sleep, timeout},
};

use crate::{UploadPolicy, process::now_ms, redactions::Redactions, string_field};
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
    pub(crate) human_mouse_buttons: AtomicU8,
    closed: AtomicBool,
    loaded: watch::Sender<String>,
    data: Mutex<PageData>,
}

#[derive(Debug, Default)]
struct PageData {
    epoch: u64,
    refs: HashMap<String, ElementRef>,
    refs_loader: Option<String>,
    form_generation: u64,
    redactions: Option<Redactions>,
    private_loaders: HashSet<String>,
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
    pub(crate) loader: String,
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
            human_mouse_buttons: AtomicU8::new(0),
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
        self.transport.call(method, params).await.map_err(|mut error| {
            if let BrowserError::PolicyDenied(detail)
            | BrowserError::BackendUnavailable(detail)
            | BrowserError::Protocol(detail)
            | BrowserError::Io(detail) = &mut error
            {
                *detail = self.redact_text(detail);
            }
            error
        })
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
        let (frame, epoch) = self.main_frame().await?;
        self.frame_document(&frame, epoch).await
    }

    pub(crate) async fn trusted_document(&self, origin: &str) -> Result<Document, BrowserError> {
        let (frame, epoch) = self.main_frame().await?;
        if AuditOrigin::from_url(string_field(&frame, "url")?).is_none_or(|actual| actual.as_str() != origin) {
            return Err(BrowserError::OriginOrRpMismatch);
        }
        let document = self.frame_document(&frame, epoch).await?;
        self.verify_document(&document).await?;
        Ok(document)
    }

    pub(crate) async fn verify_document(&self, document: &Document) -> Result<(), BrowserError> {
        let (frame, _) = self.main_frame().await?;
        let url = frame_url(&frame)?;
        if AuditOrigin::from_url(&url) != AuditOrigin::from_url(&document.url) {
            return Err(BrowserError::OriginOrRpMismatch);
        }
        if frame["id"] != document.frame_id || frame["loaderId"] != document.loader || url != document.url {
            return Err(BrowserError::StaleElementRef);
        }
        self.ensure_epoch(document.epoch)
    }

    async fn main_frame(&self) -> Result<(Value, u64), BrowserError> {
        let epoch = self.data.lock().expect("host page data").epoch;
        let mut tree = self.call("Page.getFrameTree", json!({})).await?;
        Ok((tree["frameTree"]["frame"].take(), epoch))
    }

    pub(crate) async fn frame_document(&self, frame: &Value, epoch: u64) -> Result<Document, BrowserError> {
        let frame_id = string_field(frame, "id")?;
        let loader = string_field(frame, "loaderId")?.to_owned();
        let raw = frame_url(frame)?;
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
        let text = data.clean_text(text, 2_048);
        push(
            &mut data.console,
            ConsoleEntry {
                seq,
                level: "cite".into(),
                text,
                timestamp_ms: now_ms(),
            },
            500,
        );
    }

    pub(crate) fn invalidate_refs(&self) {
        let mut data = self.data.lock().expect("host page data");
        data.epoch += 1;
        data.refs.clear();
        data.refs_loader = None;
    }

    pub(crate) fn node(&self, document: &Document, reference: &str) -> Result<ElementRef, BrowserError> {
        let data = self.data.lock().expect("host page data");
        if data.epoch != document.epoch || data.refs_loader.as_ref() != Some(&document.loader) {
            return Err(BrowserError::StaleElementRef);
        }
        data.refs.get(reference).cloned().ok_or(BrowserError::StaleElementRef)
    }

    pub(crate) fn register_form_refs(&self, document: &Document, nodes: Vec<ElementRef>) -> Result<Vec<String>, BrowserError> {
        let mut data = self.data.lock().expect("page data");
        if data.epoch != document.epoch {
            return Err(BrowserError::StaleElementRef);
        }
        data.form_generation += 1;
        let generation = data.form_generation;
        data.refs.clear();
        let refs = nodes
            .into_iter()
            .enumerate()
            .map(|(index, node)| {
                let reference = format!("f{generation}-{index}");
                data.refs.insert(reference.clone(), node);
                reference
            })
            .collect();
        data.refs_loader = Some(document.loader.clone());
        Ok(refs)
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
        self.observe_locked(request).await
    }

    pub(crate) async fn observe_locked(&self, request: ObserveRequest) -> Result<PageView, BrowserError> {
        request.validate()?;
        let request = request.bounded();
        if request.view.has_tree() {
            self.invalidate_refs();
        }
        let document = self.document().await?;
        if request.screenshot.is_some() && self.private_document(&document.loader) {
            return Err(BrowserError::PolicyDenied(
                "screenshots are disabled for a document containing trusted input".into(),
            ));
        }
        let expression = format!("({})({})", crate::snapshot::OBSERVE_PAGE, json!(request.root_selector));
        let page = self.evaluate(document.context, &expression).await?;
        if page["missing"] == true {
            let selector = request.root_selector.as_deref().unwrap_or_default();
            return Err(BrowserError::SelectorNotFound(self.clean_text(selector, 512)));
        }
        let (content, content_truncated, refs, marks) = match request.view {
            ObserveView::Viewport | ObserveView::FullPage => {
                let tree = self.accessibility(&document, &request).await?;
                (Some(tree.content), tree.truncated, Some(tree.refs), tree.marks)
            }
            ObserveView::Markdown | ObserveView::Html => {
                let (content, truncated) = self.extract_content(&document, &request).await?;
                (Some(content), truncated, None, json!([]))
            }
            ObserveView::Minimal => (None, false, None, json!([])),
        };
        let screenshot = if let Some(shot) = request.screenshot {
            Some(self.screenshot(&document, shot, &marks).await?)
        } else {
            None
        };
        let mut data = self.data.lock().expect("host page data");
        if data.epoch != document.epoch {
            return Err(BrowserError::StaleElementRef);
        }
        if let Some(refs) = refs {
            data.refs = refs;
            data.refs_loader = Some(document.loader.clone());
        }
        let cursor = request.diag_cursor.unwrap_or_default();
        Ok(PageView {
            handle: self.handle.clone(),
            url: data.clean_url(&document.url),
            title: data.short(&page["title"]),
            epoch: data.epoch,
            viewport: serde_json::from_value::<ViewportMetrics>(page["viewport"].clone()).map_err(|_| bad_response())?,
            view: request.view,
            content,
            content_truncated,
            diagnostics_truncated: false,
            screenshot,
            downloads: data.downloads.drain(..).collect(),
            diagnostics: data.diagnostics(cursor),
            next_diag_cursor: data.seq,
            handoff: None,
        })
    }

    async fn extract_content(&self, document: &Document, request: &ObserveRequest) -> Result<(String, bool), BrowserError> {
        let expression = format!(
            "(()=>{{const autofilled={};const sensitive={};return ({})({},{},{});}})()",
            include_str!("autofilled.js"),
            include_str!("sensitive_field.js"),
            include_str!("content.js"),
            json!(request.view),
            request.max_content_bytes,
            request.root_selector.is_some()
        );
        let data = self.evaluate(document.context, &expression).await?;
        let source = string_field(&data, "content")?;
        let source = self.redact_text(source);
        let (source, source_truncated) = Sanitizer::sanitize_text(&source, request.max_content_bytes);
        let mut parts = source.split("@@OCTOII_URL_");
        let mut body = parts.next().unwrap_or_default().to_owned();
        for part in parts {
            if let Some((index, tail)) = part.split_once("@@")
                && let Ok(index) = index.parse::<usize>()
            {
                if let Some(link) = data["links"][index].as_str() {
                    let url = self.data.lock().expect("page data").clean_url(link);
                    if request.view == ObserveView::Html {
                        body.push_str(
                            &url.replace('&', "&amp;")
                                .replace('"', "&quot;")
                                .replace('<', "&lt;")
                                .replace('>', "&gt;"),
                        );
                    } else {
                        body.push_str(&url.replace('(', "%28").replace(')', "%29"));
                    }
                }
                body.push_str(tail);
            } else {
                body.push_str(part);
            }
        }
        let mut body = self.redact_text(&body);
        let truncated = body.len() > request.max_content_bytes;
        body.truncate(body.floor_char_boundary(request.max_content_bytes.min(body.len())));
        Ok((body, source_truncated || truncated || data["truncated"] == true))
    }

    async fn screenshot(&self, document: &Document, request: ScreenshotRequest, marks: &Value) -> Result<ScreenshotArtifact, BrowserError> {
        self.evaluate(document.context, &format!("({})({marks})", crate::snapshot::OVERLAY))
            .await?;
        let config = match request.format {
            ScreenshotFormat::Png => json!({"format":"png","captureBeyondViewport":false}),
            ScreenshotFormat::Jpeg { quality } => json!({"format":"jpeg","quality":quality,"captureBeyondViewport":false}),
        };
        let result = self.call("Page.captureScreenshot", config).await;
        let cleared = self
            .evaluate(document.context, "globalThis.octoiiScreenshotOverlay?.remove()")
            .await;
        let result = result?;
        cleared?;
        let encoded = string_field(&result, "data")?;
        if encoded.len() > request.max_bytes.div_ceil(3) * 4 {
            return Err(BrowserError::PayloadTooLarge);
        }
        let bytes = STANDARD.decode(encoded).map_err(|_| bad_response())?;
        ScreenshotArtifact::decode(request.format, bytes, request.max_bytes)
    }

    pub(crate) fn remember_secret(&self, secret: &str, loader: &str) -> Result<(), BrowserError> {
        let mut data = self.data.lock().expect("page data");
        data.mark_private(loader)?;
        if data.redactions.is_none() {
            data.redactions = Some(Redactions::new()?);
        }
        let redactions = data.redactions.as_mut().expect("initialized redactions");
        redactions.remember(secret)
    }

    pub(crate) fn mark_private(&self, loader: &str) -> Result<(), BrowserError> {
        self.data.lock().expect("page data").mark_private(loader)
    }

    pub(crate) fn private_document(&self, loader: &str) -> bool {
        self.data.lock().expect("page data").private_loaders.contains(loader)
    }

    pub(crate) fn redact_text(&self, text: &str) -> String {
        self.data.lock().expect("page data").redact(text)
    }

    pub(crate) fn clean_text(&self, text: &str, max_bytes: usize) -> String {
        self.data.lock().expect("page data").clean_text(text, max_bytes)
    }

    pub(crate) fn redact_value(&self, value: &mut Value) {
        if let Some(redactions) = &self.data.lock().expect("page data").redactions {
            redactions.redact_value(value);
        }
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
            WaitCondition::UrlContains { substring } => Ok(self.redact_text(&Sanitizer::sanitize_url(&document.url)).contains(substring)),
            WaitCondition::Text { text } => {
                if self.private_document(&document.loader) {
                    let body = self
                        .evaluate(document.context, "(document.body?.innerText ?? '').slice(0, 1048576)")
                        .await?;
                    return Ok(self.redact_text(body.as_str().ok_or_else(bad_response)?).contains(text));
                }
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

fn frame_url(frame: &Value) -> Result<String, BrowserError> {
    let mut url = string_field(frame, "url")?.to_owned();
    if let Some(fragment) = frame["urlFragment"].as_str() {
        url.push_str(fragment);
    }
    Ok(url)
}

fn bad_response() -> BrowserError {
    BrowserError::Protocol("invalid Chromium page response".into())
}

impl PageData {
    fn mark_private(&mut self, loader: &str) -> Result<(), BrowserError> {
        if self.private_loaders.len() >= 128 && !self.private_loaders.contains(loader) {
            return Err(BrowserError::PolicyDenied("trusted input document capacity reached".into()));
        }
        self.private_loaders.insert(loader.to_owned());
        Ok(())
    }

    fn redact(&self, text: &str) -> String {
        self.redactions
            .as_ref()
            .map_or_else(|| text.to_owned(), |redactions| redactions.redact(text))
    }

    fn clean_text(&self, text: &str, max_bytes: usize) -> String {
        let text = self.redact(text);
        Sanitizer::sanitize_text(&text, max_bytes).0
    }

    fn short(&self, value: &Value) -> String {
        self.clean_text(value.as_str().unwrap_or_default(), 2_048)
    }

    fn clean_url(&self, raw: &str) -> String {
        self.redact(&Sanitizer::sanitize_url(raw))
    }

    fn diagnostic_url(&self, value: &Value) -> String {
        let mut url = self.clean_url(value.as_str().unwrap_or_default());
        url.truncate(url.floor_char_boundary(2_048));
        url
    }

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
                method: self.short(&params["request"]["method"]),
                url: self.diagnostic_url(&params["request"]["url"]),
                status: None,
                resource_type: self.short(&params["type"]),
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
                entry.failed_reason = Some(self.short(&params["errorText"]));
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
                    arg["value"].as_str().unwrap_or_default()
                } else {
                    arg["description"].as_str().unwrap_or_default()
                }
            })
            .collect::<Vec<_>>()
            .join(" ");
        let entry = ConsoleEntry {
            seq: self.next_seq(),
            level: self.short(&params["type"]),
            text: self.clean_text(&text, 2_048),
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
                .map_or_else(|| self.short(&details["text"]), |text| self.clean_text(text, 2_048)),
            source: self.diagnostic_url(&details["url"]),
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
