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
    A11yNode, BrowserError, BrowserHandle, ConsoleEntry, DiagnosticsBatch, NetworkEntry, ObserveRequest, OriginPolicy, PageError, PageView,
    Sanitizer, ScreenshotArtifact, Viewport,
};
use serde_json::{Value, json};
use tokio::{
    sync::{Mutex as AsyncMutex, watch},
    time::timeout,
};

use crate::{network, pipe::Pipe, process::now_ms, string_field};

#[derive(Debug)]
pub(crate) struct Tab {
    pub(crate) handle: BrowserHandle,
    pub(crate) session: String,
    pub(crate) operation: AsyncMutex<()>,
    pipe: Arc<Pipe>,
    closed: AtomicBool,
    loaded: watch::Sender<String>,
    data: Mutex<PageData>,
}

#[derive(Debug, Default)]
struct PageData {
    epoch: u64,
    refs: HashMap<String, u64>,
    network: VecDeque<NetworkEntry>,
    console: VecDeque<ConsoleEntry>,
    errors: VecDeque<PageError>,
    pending_network: HashMap<String, NetworkEntry>,
    seq: u64,
}

#[derive(Debug)]
pub(crate) struct Document {
    pub(crate) url: String,
    pub(crate) context: u64,
    loader: String,
    epoch: u64,
}

impl Tab {
    pub(crate) fn new(handle: BrowserHandle, session: String, pipe: Arc<Pipe>) -> Self {
        Self {
            handle,
            session,
            pipe,
            operation: AsyncMutex::new(()),
            closed: AtomicBool::new(false),
            loaded: watch::channel(String::new()).0,
            data: Mutex::new(PageData::default()),
        }
    }

    pub(crate) fn closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    pub(crate) fn mark_closed(&self) {
        self.closed.store(true, Ordering::Release);
        self.loaded.send_replace(String::new());
    }

    pub(crate) async fn call(&self, method: &'static str, params: Value) -> Result<Value, BrowserError> {
        if self.closed() {
            return Err(BrowserError::HandleNotFound);
        }
        self.pipe.call(Some(&self.session), method, params).await
    }

    pub(crate) async fn initialize(&self, viewport: Viewport) -> Result<(), BrowserError> {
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
        self.call("Network.setBypassServiceWorker", json!({"bypass":true})).await?;
        self.call("Network.setCacheDisabled", json!({"cacheDisabled":true})).await?;
        self.call("Fetch.enable", json!({"patterns":[{"urlPattern":"*","requestStage":"Request"}]}))
            .await?;
        self.resize(viewport).await
    }

    pub(crate) async fn reject_request(&self, params: &Value) {
        let _ = self
            .call(
                "Fetch.failRequest",
                json!({
                    "requestId": params["requestId"], "errorReason": "BlockedByClient",
                }),
            )
            .await;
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

    pub(crate) async fn navigate(&self, raw: &str, policy: &OriginPolicy) -> Result<(), BrowserError> {
        let url = policy.check_url(raw)?;
        network::resolve(policy, &url).await?;
        self.invalidate_refs();
        let mut loaded = self.loaded.subscribe();
        let response = self.call("Page.navigate", json!({"url":url.as_str()})).await?;
        if response.get("errorText").is_some() {
            return Err(BrowserError::PolicyDenied("Chromium navigation was blocked or failed".into()));
        }
        if let Some(loader) = response["loaderId"].as_str() {
            timeout(Duration::from_secs(12), loaded.wait_for(|value| value == loader || self.closed()))
                .await
                .map_err(|_| BrowserError::Timeout)?
                .map_err(|_| BrowserError::HandleNotFound)?;
        }
        self.document(policy).await.map(|_| ())
    }

    pub(crate) async fn document(&self, policy: &OriginPolicy) -> Result<Document, BrowserError> {
        let epoch = self.data.lock().expect("host page data").epoch;
        let tree = self.call("Page.getFrameTree", json!({})).await?;
        let frame = &tree["frameTree"]["frame"];
        let frame_id = string_field(frame, "id")?;
        let loader = string_field(frame, "loaderId")?.to_owned();
        let mut raw = string_field(frame, "url")?.to_owned();
        if let Some(fragment) = frame["urlFragment"].as_str() {
            raw.push_str(fragment);
        }
        policy.check_url(&raw)?;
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
            epoch,
        })
    }

    pub(crate) async fn wait_after_navigation(&self, before: &Document, policy: &OriginPolicy) -> Result<(), BrowserError> {
        timeout(Duration::from_secs(12), async {
            loop {
                if self.closed() {
                    return Err(BrowserError::HandleNotFound);
                }
                if let Ok(next) = self.document(policy).await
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

    pub(crate) fn invalidate_refs(&self) {
        let mut data = self.data.lock().expect("host page data");
        data.epoch += 1;
        data.refs.clear();
    }

    pub(crate) fn node(&self, document: &Document, reference: &str) -> Result<u64, BrowserError> {
        let data = self.data.lock().expect("host page data");
        if data.epoch != document.epoch {
            return Err(BrowserError::StaleElementRef);
        }
        data.refs.get(reference).copied().ok_or(BrowserError::StaleElementRef)
    }

    fn ensure_epoch(&self, epoch: u64) -> Result<(), BrowserError> {
        if self.data.lock().expect("host page data").epoch == epoch {
            Ok(())
        } else {
            Err(BrowserError::StaleElementRef)
        }
    }

    pub(crate) async fn observe(&self, request: ObserveRequest, policy: &OriginPolicy) -> Result<PageView, BrowserError> {
        if request.include_a11y {
            self.invalidate_refs();
        }
        let document = self.document(policy).await?;
        let snapshot = self
            .evaluate(
                document.context,
                &format!(
                    "({{title:document.title,text:{} }})",
                    if request.include_text {
                        "(document.body?.innerText ?? '').slice(0,256001)"
                    } else {
                        "null"
                    },
                ),
            )
            .await?;
        let (text, text_truncated) = snapshot["text"].as_str().map_or((None, false), |text| {
            let (text, truncated) = Sanitizer::sanitize_text(text, request.max_text_bytes);
            (Some(text), truncated)
        });
        let nodes = if request.include_a11y {
            self.call("Accessibility.getFullAXTree", json!({})).await?
        } else {
            Value::Null
        };
        let screenshot = if request.include_screenshot {
            Some(self.screenshot(request.max_screenshot_bytes).await?)
        } else {
            None
        };
        let mut data = self.data.lock().expect("host page data");
        if data.epoch != document.epoch {
            return Err(BrowserError::StaleElementRef);
        }
        let (a11y, a11y_truncated) = nodes["nodes"]
            .as_array()
            .map_or((Vec::new(), false), |nodes| build_tree(&mut data, nodes, request.max_a11y_nodes));
        let cursor = request.diag_cursor.unwrap_or_default();
        Ok(PageView {
            handle: self.handle.clone(),
            url: Sanitizer::sanitize_url(&document.url),
            title: short(&snapshot["title"]),
            epoch: data.epoch,
            viewport: octoii_browser_core::ViewportMetrics::default(),
            text,
            text_truncated,
            a11y,
            a11y_truncated,
            screenshot,
            downloads: Vec::new(),
            diagnostics: data.diagnostics(cursor),
            next_diag_cursor: data.seq,
            handoff: None,
        })
    }

    async fn screenshot(&self, max: usize) -> Result<ScreenshotArtifact, BrowserError> {
        let result = self
            .call("Page.captureScreenshot", json!({"format":"png","captureBeyondViewport":false}))
            .await?;
        let encoded = string_field(&result, "data")?;
        if encoded.len() > max.div_ceil(3) * 4 {
            return Err(BrowserError::PayloadTooLarge);
        }
        let png_bytes = STANDARD.decode(encoded).map_err(|_| bad_response())?;
        ScreenshotArtifact::from_png(png_bytes, max)
    }

    pub(crate) fn event(&self, method: &str, params: &Value) {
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

fn build_tree(data: &mut PageData, nodes: &[Value], max: usize) -> (Vec<A11yNode>, bool) {
    let mut parent_by_id = HashMap::new();
    let mut indices = HashMap::new();
    let mut tree = Vec::new();
    for (index, node) in nodes.iter().filter(|node| node["ignored"] != true).enumerate() {
        if index == max {
            return (tree, true);
        }
        let node_id = node["nodeId"].as_str().unwrap_or_default();
        let parent_index = parent_by_id.get(node_id).and_then(|id| indices.get(id)).copied();
        indices.insert(node_id, index);
        for child in node["childIds"].as_array().into_iter().flatten().filter_map(Value::as_str) {
            parent_by_id.insert(child, node_id);
        }
        let role = short(&node["role"]["value"]);
        let ref_id = format!("e{}-{}", data.epoch, index + 1);
        if let Some(id) = node["backendDOMNodeId"].as_u64() {
            data.refs.insert(ref_id.clone(), id);
        }
        let property = |name: &str| {
            node["properties"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|prop| prop["name"] == name && prop["value"]["value"] == true)
        };
        let disabled = property("disabled");
        let value = if matches!(role.as_str(), "textbox" | "searchbox" | "combobox") {
            None
        } else {
            node["value"]["value"].as_str().map(|text| Sanitizer::sanitize_text(text, 2_048).0)
        };
        tree.push(A11yNode {
            ref_id,
            role,
            name: short(&node["name"]["value"]),
            value,
            description: node["description"]["value"]
                .as_str()
                .map(|text| Sanitizer::sanitize_text(text, 2_048).0),
            focused: property("focused"),
            disabled,
            interactive: !disabled && property("focusable"),
            in_viewport: false,
            parent_index,
        });
    }
    (tree, false)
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
                url: Sanitizer::sanitize_url(params["request"]["url"].as_str().unwrap_or_default()),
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
            source: Sanitizer::sanitize_url(details["url"].as_str().unwrap_or_default()),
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
