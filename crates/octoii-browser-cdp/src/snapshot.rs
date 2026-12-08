use std::{
    collections::{BTreeMap, HashMap, HashSet},
    sync::Arc,
};

use futures_util::{StreamExt as _, stream};
use octoii_browser_core::{A11yCandidate, A11yNode, BrowserError, ObserveRequest, SelectOptions, compress_a11y, render_compact};
use serde_json::{Value, json};

use crate::page::{CdpPage, CdpTransport, Document, ElementRef, runtime_result};

const SNAPSHOT_OBJECTS: &str = "octoii-snapshot";
const RESOLVE_CONCURRENCY: usize = 16;
const MAX_MEASURED_NODES: usize = 4_000;
const MEASURE_BATCH: usize = 256;

pub(crate) const OBSERVE_PAGE: &str = r"
    function(selector) {
        let root;
        try { root = selector ? document.querySelector(selector) : document.documentElement; } catch { return {missing:true}; }
        globalThis.octoiiObservationRoot = root;
        const scroll = document.scrollingElement;
        return {title:document.title,missing:!root,
            viewport:{width:innerWidth,height:innerHeight,scroll_x:Math.round(scrollX),scroll_y:Math.round(scrollY),
                scroll_width:scroll?.scrollWidth ?? innerWidth,scroll_height:scroll?.scrollHeight ?? innerHeight}};
    }
";

pub(crate) const HANDOFF_REASON: &str = r#"
    function(element) {
        if (!(element instanceof Element)) return null;
        const scope = element.form ?? element.closest('form') ?? element;
        if (scope.matches('[data-sitekey],iframe[src*="captcha"]') ||
            scope.querySelector('[data-sitekey],iframe[src*="captcha"]')) return 'captcha';
        const inputs = scope === element ? [scope] : Array.from(scope.elements ?? []);
        const autocomplete = inputs.flatMap(input => (input.getAttribute('autocomplete') ?? '').toLowerCase().split(/\s+/));
        if (autocomplete.includes('one-time-code')) return 'two_factor';
        if (autocomplete.includes('webauthn')) return 'passkey';
        if (autocomplete.some(word => word.startsWith('cc-'))) return 'payment';
        if (inputs.some(input => input.type === 'password') ||
            autocomplete.includes('current-password') || autocomplete.includes('new-password')) return 'login';
        return null;
    }
"#;

pub(crate) const ELEMENT_GEOMETRY: &str = concat!(
    "function() {\nconst autofilled = ",
    include_str!("autofilled.js"),
    ";\nconst sensitive = ",
    include_str!("sensitive_field.js"),
    ";\n",
    r"
        const doc = this.ownerDocument;
        const view = doc?.defaultView;
        const element = this.nodeType === 1 ? this : this.parentElement;
        if (!view || !element?.isConnected) return null;
        const root = globalThis.octoiiObservationRoot;
        if (root && root !== doc.documentElement) {
            let current = element;
            while (current && !root.contains(current)) current = current.getRootNode().host;
            if (!current) return null;
        }
        const r = element.getBoundingClientRect();
        let left = r.left, topEdge = r.top;
        let within = r.bottom > 0 && r.right > 0 && left < view.innerWidth && topEdge < view.innerHeight;
        for (let win = view; win !== win.top;) {
            const frame = win.frameElement;
            if (!frame) return null;
            const bounds = frame.getBoundingClientRect();
            left += bounds.left + frame.clientLeft;
            topEdge += bounds.top + frame.clientTop;
            win = frame.ownerDocument.defaultView;
            within &&= bounds.bottom > 0 && bounds.right > 0 && bounds.left < win.innerWidth && bounds.top < win.innerHeight;
        }
        const style = view.getComputedStyle(element);
        const shown = r.width > 0 && r.height > 0 && style.visibility === 'visible' && style.opacity !== '0';
        const privateValue = sensitive(element) || element.localName === 'option' && sensitive(element.closest('select'));
        const options = element instanceof HTMLSelectElement ? {
            labels: Array.from(element.options).slice(0,6).map(option=>option.label.slice(0,128)), count:element.options.length
        } : null;
        return {visible: shown && within, rendered:shown, sensitive:privateValue, options,
            x:Math.round(left + r.width / 2), y:Math.round(topEdge + r.height / 2), left, top:topEdge, width:r.width,height:r.height};
    }
"
);

pub(crate) const OVERLAY: &str = concat!(
    "function(marks) {\nconst autofilled = ",
    include_str!("autofilled.js"),
    ";\nconst sensitive = ",
    include_str!("sensitive_field.js"),
    ";\n",
    r"
        globalThis.octoiiScreenshotOverlay?.remove();
        const layer = document.createElement('div');
        layer.style.cssText = 'all:initial;position:fixed;inset:0;z-index:2147483647;pointer-events:none';
        const shadow = layer.attachShadow({mode:'closed'});
        for (const mark of marks) {
            const badge = document.createElement('span');
            badge.style.cssText = 'position:absolute;left:'+mark.left+'px;top:'+mark.top+
                'px;background:#16428c;color:white;font:11px sans-serif;padding:2px;border-radius:2px';
            badge.textContent = mark.ref_id;
            shadow.append(badge);
        }
        const pending = [document];
        for (let root = pending.pop(); root; root = pending.pop()) {
            for (const field of root.querySelectorAll('*')) {
                if (field.shadowRoot) pending.push(field.shadowRoot);
                let unobservedFrame = false;
                if (field.localName === 'iframe') {
                    if (field.contentDocument) pending.push(field.contentDocument);
                    else unobservedFrame = true;
                }
                if (!unobservedFrame && !sensitive(field)) continue;
                const bounds = field.getBoundingClientRect();
                let left = bounds.left, top = bounds.top;
                for (let win = field.ownerDocument.defaultView; win && win !== window;) {
                    const frame = win.frameElement;
                    if (!frame) break;
                    const rect = frame.getBoundingClientRect();
                    left += rect.left + frame.clientLeft; top += rect.top + frame.clientTop;
                    win = frame.ownerDocument.defaultView;
                }
                const mask = document.createElement('span');
                mask.style.cssText = 'position:absolute;background:#212121;left:'+left+'px;top:'+top+
                    'px;width:'+bounds.width+'px;height:'+bounds.height+'px';
                shadow.append(mask);
            }
        }
        document.documentElement.append(layer);
        globalThis.octoiiScreenshotOverlay = layer;
        setTimeout(() => layer.remove(), 3500);
    }
"
);

pub(crate) struct Snapshot {
    pub(crate) content: String,
    pub(crate) refs: HashMap<String, ElementRef>,
    pub(crate) truncated: bool,
    pub(crate) marks: Value,
}

impl<T: CdpTransport> CdpPage<T> {
    pub(crate) async fn accessibility(&self, document: &Document, request: &ObserveRequest) -> Result<Snapshot, BrowserError> {
        let mut refs = HashMap::new();
        let mut nodes = Vec::new();
        self.frame_tree(document, &mut nodes, &mut refs, request).await?;
        // Visibility must be measured before applying the observation budget, within a bounded ceiling.
        let (mut nodes, mut pre_truncated) = compress_a11y(nodes, MAX_MEASURED_NODES);
        let geometry = self.measure_nodes(&nodes, &refs).await;
        let mut marks = Vec::new();
        for (node, measured) in nodes.iter_mut().zip(&geometry) {
            node.in_viewport = measured["visible"] == true;
            node.rendered = measured["rendered"] == true || node.in_viewport;
            if measured["sensitive"] != false {
                node.value = None;
            }
            if measured["sensitive"] == true {
                node.checked = false;
            }
            node.options = serde_json::from_value::<SelectOptions>(measured["options"].clone())
                .ok()
                .map(|mut options| {
                    for label in &mut options.labels {
                        *label = self.redact_text(label);
                    }
                    options
                });
        }
        let tree = render_compact(&nodes, request.view, request.max_nodes, request.max_content_bytes);
        pre_truncated |= tree.truncated;
        let observed: HashSet<_> = tree.references.iter().map(String::as_str).collect();
        refs.retain(|reference, _| observed.contains(reference.as_str()));
        if request.screenshot.is_some_and(|shot| shot.annotate) {
            for (node, measured) in nodes.iter().zip(&geometry) {
                if node.in_viewport && observed.contains(node.ref_id.as_str()) {
                    marks.push(json!({"ref_id":node.ref_id,"left":measured["left"],"top":measured["top"]}));
                }
            }
        }
        Ok(Snapshot {
            content: tree.content,
            refs,
            truncated: pre_truncated,
            marks: json!(marks),
        })
    }

    async fn measure_nodes(&self, nodes: &[A11yNode], refs: &HashMap<String, ElementRef>) -> Vec<Value> {
        let mut geometry = vec![Value::Null; nodes.len()];
        let mut frames = BTreeMap::<u64, Vec<_>>::new();
        for (index, node) in nodes.iter().enumerate() {
            if let Some(reference) = refs.get(&node.ref_id) {
                frames.entry(reference.context).or_default().push((index, reference.clone()));
            }
        }
        if frames.is_empty() {
            return geometry;
        }
        for (context, references) in frames {
            let measured = self.measure_frame(context, references).await;
            for (index, value) in measured {
                geometry[index] = value;
            }
        }
        let _ = self
            .call("Runtime.releaseObjectGroup", json!({"objectGroup":SNAPSHOT_OBJECTS}))
            .await;
        geometry
    }

    async fn measure_frame(&self, context: u64, references: Vec<(usize, ElementRef)>) -> Vec<(usize, Value)> {
        let resolved: Vec<_> = stream::iter(references)
            .map(|(index, reference)| -> octoii_browser_core::BoxFuture<'_, Option<(usize, Value)>> {
                Box::pin(async move {
                    self.resolve_node(&reference, SNAPSHOT_OBJECTS)
                        .await
                        .ok()
                        .map(|object| (index, json!({"objectId":object})))
                })
            })
            .buffer_unordered(RESOLVE_CONCURRENCY)
            .collect()
            .await;
        let resolved = resolved.into_iter().flatten();
        let (indices, arguments): (Vec<_>, Vec<_>) = resolved.unzip();
        if indices.is_empty() {
            return Vec::new();
        }
        let function = format!("function(...nodes){{const measure={ELEMENT_GEOMETRY};return nodes.map(node=>measure.call(node));}}");
        let mut results = Vec::with_capacity(indices.len());
        for (index_chunk, arg_chunk) in indices.chunks(MEASURE_BATCH).zip(arguments.chunks(MEASURE_BATCH)) {
            let response = self
                .call(
                    "Runtime.callFunctionOn",
                    json!({
                        "executionContextId":context,"functionDeclaration":function,"arguments":arg_chunk,"returnByValue":true,
                    }),
                )
                .await
                .and_then(runtime_result);
            if let Ok(Value::Array(values)) = response {
                results.extend(index_chunk.iter().copied().zip(values));
            }
        }
        results
    }

    async fn frame_tree(
        &self,
        document: &Document,
        nodes: &mut Vec<A11yCandidate>,
        refs: &mut HashMap<String, ElementRef>,
        request: &ObserveRequest,
    ) -> Result<(), BrowserError> {
        let tree = self.call("Page.getFrameTree", json!({})).await?;
        let frame_tree = &tree["frameTree"];
        self.append_frame(document, nodes, refs).await?;
        if request.root_selector.is_some() {
            return Ok(());
        }
        let mut child_frames: Vec<_> = frame_tree["childFrames"].as_array().into_iter().flatten().collect();
        while let Some(tree) = child_frames.pop() {
            let Ok(child) = self.frame_document(&tree["frame"], document.epoch).await else {
                continue;
            };
            self.append_frame(&child, nodes, refs).await?;
            child_frames.extend(tree["childFrames"].as_array().into_iter().flatten());
        }
        Ok(())
    }

    async fn append_frame(
        &self,
        document: &Document,
        nodes: &mut Vec<A11yCandidate>,
        refs: &mut HashMap<String, ElementRef>,
    ) -> Result<(), BrowserError> {
        let _ = self.call("DOM.getDocument", json!({"depth":0,"pierce":true})).await?;
        let result = self
            .call("Accessibility.getFullAXTree", json!({"frameId":document.frame_id}))
            .await?;
        let Some(ax) = result["nodes"].as_array() else { return Ok(()) };
        let start = nodes.len();
        let frame_id: Arc<str> = Arc::from(document.frame_id.as_str());
        let indices: HashMap<_, _> = ax
            .iter()
            .enumerate()
            .filter_map(|(index, node)| node["nodeId"].as_str().map(|id| (id, start + index)))
            .collect();
        for entry in ax {
            let index = nodes.len();
            let mut candidate = candidate(entry, &indices, |text| self.clean_text(text, 2_048));
            let reference = if candidate.node.interactive {
                format!("e{}-{}", document.epoch, index + 1)
            } else {
                format!("node-{index}")
            };
            if let Some(backend_id) = entry["backendDOMNodeId"].as_u64() {
                refs.insert(
                    reference.clone(),
                    ElementRef {
                        backend_id,
                        context: document.context,
                        frame_id: frame_id.clone(),
                    },
                );
            }
            candidate.node.ref_id = reference;
            nodes.push(candidate);
        }
        Ok(())
    }
}

fn candidate(entry: &Value, indices: &HashMap<&str, usize>, clean_text: impl Fn(&str) -> String) -> A11yCandidate {
    let clean = |value: &Value| value.as_str().map(&clean_text);
    let property = |name: &str| {
        entry["properties"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|property| property["name"] == name && (property["value"]["value"] == true || property["value"]["value"] == "true"))
    };
    let disabled = property("disabled");
    let role = clean(&entry["role"]["value"]).unwrap_or_default();
    let interactive = !disabled
        && (property("focusable") && !matches!(role.as_str(), "RootWebArea" | "dialog" | "document" | "region" | "heading" | "main")
            || matches!(
                role.as_str(),
                "button" | "link" | "checkbox" | "radio" | "combobox" | "menuitem" | "textbox"
            ));
    A11yCandidate {
        ignored: entry["ignored"] == true,
        node: A11yNode {
            ref_id: String::new(),
            role,
            name: clean(&entry["name"]["value"]).unwrap_or_default(),
            value: clean(&entry["value"]["value"]),
            description: clean(&entry["description"]["value"]),
            focused: property("focused"),
            disabled,
            interactive,
            in_viewport: false,
            rendered: false,
            checked: property("checked"),
            options: None,
            parent_index: entry["parentId"].as_str().and_then(|id| indices.get(id)).copied(),
        },
    }
}
