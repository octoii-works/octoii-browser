use octoii_browser_core::{ActionResult, BrowserAction, BrowserError, KeyModifier, MouseButton, Sanitizer};
use serde_json::{Value, json};

use crate::page::{CdpPage, CdpTransport, Document, ElementRef, runtime_result};

use crate::snapshot::HANDOFF_REASON;

impl<T: CdpTransport> CdpPage<T> {
    /// # Errors
    /// Returns an error for an invalid action, stale reference, or failed browser call.
    pub async fn act(&self, action: BrowserAction) -> Result<ActionResult, BrowserError> {
        let _operation = self.operation.lock().await;
        self.act_locked(action).await
    }

    pub(crate) async fn act_locked(&self, action: BrowserAction) -> Result<ActionResult, BrowserError> {
        action.validate()?;
        match action {
            BrowserAction::Navigate { url } => self.navigate(&url).await?,
            BrowserAction::Back => self.history(-1).await?,
            BrowserAction::Forward => self.history(1).await?,
            BrowserAction::Reload { ignore_cache } => {
                let before = self.document().await?;
                self.invalidate_refs();
                self.call("Page.reload", json!({"ignoreCache":ignore_cache})).await?;
                self.wait_after_navigation(&before).await?;
            }
            BrowserAction::Resize { viewport } => self.resize(viewport).await?,
            BrowserAction::Dialog { accept, prompt_text } => {
                self.call("Page.handleJavaScriptDialog", json!({"accept":accept,"promptText":prompt_text}))
                    .await?;
            }
            BrowserAction::Wait { condition, timeout_ms } => self.wait(condition, timeout_ms).await?,
            BrowserAction::Upload { ref_id, paths } => {
                let paths = self.uploads.authorize(&paths).await?;
                let document = self.document().await?;
                let node = self.node(&document, &ref_id)?;
                self.guard_input(&node).await?;
                let node = self.node(&document, &ref_id)?;
                self.call("DOM.setFileInputFiles", json!({"backendNodeId":node.backend_id,"files":paths}))
                    .await?;
            }
            action => {
                let should_settle = matches!(&action, BrowserAction::Click { .. } | BrowserAction::Type { submit: true, .. })
                    || matches!(&action, BrowserAction::Press { key, .. } if key == "Enter");
                let document = self.document().await?;
                let result = self.interact(action, &document).await?;
                if should_settle {
                    self.settle().await;
                }
                return Ok(result);
            }
        }
        Ok(ActionResult::default())
    }

    async fn interact(&self, action: BrowserAction, document: &Document) -> Result<ActionResult, BrowserError> {
        match action {
            BrowserAction::Click {
                ref_id,
                button,
                click_count,
            } => {
                self.click(document, &ref_id, button, click_count).await?;
            }
            BrowserAction::Type {
                ref_id,
                text,
                clear_first,
                submit,
            } => {
                let node = self.node(document, &ref_id)?;
                self.guard_input(&node).await?;
                self.call("DOM.focus", json!({"backendNodeId":node.backend_id})).await?;
                if clear_first {
                    self.clear_focused(&node).await?;
                }
                if !text.is_empty() {
                    self.call("Input.insertText", json!({"text":text})).await?;
                }
                if submit {
                    self.key("Enter", 0).await?;
                }
            }
            BrowserAction::Press { key, modifiers } => {
                let focused = format!("({HANDOFF_REASON})(document.activeElement)");
                require_human(&self.evaluate(document.context, &focused).await?)?;
                let modifiers = modifiers
                    .iter()
                    .map(|key| match key {
                        KeyModifier::Alt => 1,
                        KeyModifier::Ctrl => 2,
                        KeyModifier::Meta => 4,
                        KeyModifier::Shift => 8,
                    })
                    .sum();
                self.key(&key, modifiers).await?;
            }
            BrowserAction::Select { ref_id, values } => {
                let node = self.node(document, &ref_id)?;
                self.element_function(&node,
                    "function(values){if (!(this instanceof HTMLSelectElement)) throw new Error(); if (!values.every(value => Array.from(this.options).some(option => option.value === value && !option.disabled))) throw new Error(); this.selectedIndex = -1; for (const option of this.options) option.selected = values.includes(option.value); this.dispatchEvent(new Event('input',{bubbles:true})); this.dispatchEvent(new Event('change',{bubbles:true}));}",
                    vec![json!(values)],
                ).await?;
            }
            BrowserAction::Hover { ref_id } => {
                let (x, y) = self.point(document, &ref_id).await?;
                self.call("Input.dispatchMouseEvent", json!({"type":"mouseMoved","x":x,"y":y}))
                    .await?;
            }
            BrowserAction::Scroll { delta_x, delta_y, ref_id } => {
                if let Some(reference) = ref_id {
                    let node = self.node(document, &reference)?;
                    self.element_function(&node, "function(x,y){this.scrollBy(x,y);}", vec![json!(delta_x), json!(delta_y)])
                        .await?;
                } else {
                    self.evaluate(document.context, &format!("scrollBy({delta_x},{delta_y})")).await?;
                }
            }
            BrowserAction::Eval { script, .. } => {
                if matches!(self.scope, crate::PageScope::Leased(_)) {
                    return Err(BrowserError::PolicyDenied("page Eval requires an isolated Host tab".into()));
                }
                let mut value = self.evaluate(document.context, &script).await?;
                self.redact_value(&mut value);
                sanitize_value(&mut value);
                return Ok(ActionResult {
                    value: Some(value),
                    ..ActionResult::default()
                });
            }
            _ => unreachable!("navigation and browser actions are handled by Tab::act"),
        }
        Ok(ActionResult::default())
    }

    pub(crate) async fn clear_focused(&self, node: &ElementRef) -> Result<(), BrowserError> {
        self.element_function(node, crate::privileged::SELECT_FOCUSED, vec![]).await?;
        self.key("Backspace", 0).await
    }

    async fn history(&self, offset: i64) -> Result<(), BrowserError> {
        let before = self.document().await?;
        let history = self.call("Page.getNavigationHistory", json!({})).await?;
        let index = history["currentIndex"].as_i64().ok_or_else(bad_history)?;
        let index = usize::try_from(index + offset).map_err(|_| bad_history())?;
        let entry = history["entries"].get(index).ok_or_else(bad_history)?;
        let raw = entry["url"].as_str().ok_or_else(bad_history)?;
        self.scope.check_url(raw)?;
        self.invalidate_refs();
        self.call("Page.navigateToHistoryEntry", json!({"entryId":entry["id"]})).await?;
        self.wait_after_navigation(&before).await
    }

    async fn click(&self, document: &Document, reference: &str, button: MouseButton, count: u8) -> Result<(), BrowserError> {
        let node = self.node(document, reference)?;
        self.guard_input(&node).await?;
        let (x, y) = self.point(document, reference).await?;
        let button = match button {
            MouseButton::Left => "left",
            MouseButton::Right => "right",
            MouseButton::Middle => "middle",
        };
        for click_count in 1..=count {
            for event in ["mousePressed", "mouseReleased"] {
                self.call(
                    "Input.dispatchMouseEvent",
                    json!({
                        "type":event, "x":x, "y":y, "button":button, "clickCount":click_count,
                    }),
                )
                .await?;
            }
        }
        Ok(())
    }

    async fn point(&self, document: &Document, reference: &str) -> Result<(f64, f64), BrowserError> {
        let node = self.node(document, reference)?;
        self.call("DOM.scrollIntoViewIfNeeded", json!({"backendNodeId": node.backend_id}))
            .await
            .map_err(|_| BrowserError::ElementObscured(reference.into()))?;
        let geometry = self.element_function(&node, crate::snapshot::ELEMENT_GEOMETRY, vec![]).await?;
        let (x, y) = geometry["x"]
            .as_f64()
            .zip(geometry["y"].as_f64())
            .filter(|_| geometry["visible"] == true)
            .ok_or_else(|| BrowserError::ElementObscured(reference.into()))?;
        let hit = self
            .call("DOM.getNodeForLocation", json!({"x": geometry["x"], "y": geometry["y"]}))
            .await?;
        let hit_id = hit["backendNodeId"]
            .as_u64()
            .ok_or_else(|| BrowserError::ElementObscured(reference.into()))?;
        if hit["frameId"].as_str().is_some_and(|frame| frame != node.frame_id.as_ref()) {
            return Err(BrowserError::ElementObscured(reference.into()));
        }
        if hit_id != node.backend_id {
            self.check_hit(&node, hit_id, reference).await?;
        }
        Ok((x, y))
    }

    async fn check_hit(&self, node: &ElementRef, hit_id: u64, reference: &str) -> Result<(), BrowserError> {
        let hit = ElementRef {
            backend_id: hit_id,
            ..node.clone()
        };
        let object = self
            .resolve_node(&hit, "octoii-action")
            .await
            .map_err(|_| BrowserError::ElementObscured(reference.into()))?;
        let result = self
            .call_on_element(
                node,
                "function(hit){while(hit){if(this===hit || this.contains(hit))return true;hit=hit.getRootNode()?.host;}return false;}",
                vec![json!({"objectId": object})],
            )
            .await;
        self.release_object(&object).await;
        if result? != true {
            return Err(BrowserError::ElementObscured(reference.into()));
        }
        Ok(())
    }

    async fn guard_input(&self, node: &ElementRef) -> Result<(), BrowserError> {
        let function = format!("function(){{return ({HANDOFF_REASON})(this);}}");
        require_human(&self.element_function(node, &function, vec![]).await?)
    }

    pub(crate) async fn element_function(&self, node: &ElementRef, function: &str, params: Vec<Value>) -> Result<Value, BrowserError> {
        let arguments = params.into_iter().map(|value| json!({"value":value})).collect();
        self.call_on_element(node, function, arguments).await
    }

    pub(crate) async fn resolve_node(&self, node: &ElementRef, group: &str) -> Result<String, BrowserError> {
        let result = self
            .call(
                "DOM.resolveNode",
                json!({
                    "backendNodeId":node.backend_id, "executionContextId":node.context, "objectGroup":group,
                }),
            )
            .await
            .map_err(|error| match error {
                BrowserError::OriginOrRpMismatch => error,
                _ => BrowserError::StaleElementRef,
            })?;
        result["object"]["objectId"]
            .as_str()
            .map(str::to_owned)
            .ok_or(BrowserError::StaleElementRef)
    }

    async fn call_on_element(&self, node: &ElementRef, function: &str, arguments: Vec<Value>) -> Result<Value, BrowserError> {
        let object = self.resolve_node(node, "octoii-action").await?;
        let outcome = self
            .call(
                "Runtime.callFunctionOn",
                json!({
                    "objectId":object,"functionDeclaration":function,"arguments":arguments,"returnByValue":true,
                }),
            )
            .await
            .and_then(runtime_result);
        self.release_object(&object).await;
        outcome
    }

    async fn release_object(&self, object: &str) {
        let _ = self.call("Runtime.releaseObject", json!({"objectId":object})).await;
    }

    pub(crate) async fn key(&self, key: &str, modifiers: u8) -> Result<(), BrowserError> {
        let code = match key {
            "Backspace" => 8,
            "Tab" => 9,
            "Enter" => 13,
            "Escape" => 27,
            " " => 32,
            "PageUp" => 33,
            "PageDown" => 34,
            "End" => 35,
            "Home" => 36,
            "ArrowLeft" => 37,
            "ArrowUp" => 38,
            "ArrowRight" => 39,
            "ArrowDown" => 40,
            "Delete" => 46,
            key if key.len() == 1 => key.as_bytes()[0].to_ascii_uppercase(),
            _ if key.chars().count() == 1 => 0,
            _ => return Err(BrowserError::PolicyDenied("unsupported key name".into())),
        };
        let text = match key {
            "Enter" => "\r",
            key if key.chars().count() == 1 => key,
            _ => "",
        };
        self.call(
            "Input.dispatchKeyEvent",
            json!({
                "type":"keyDown","key":key,"text":if modifiers.trailing_zeros() >= 3 { text } else { "" },
                "windowsVirtualKeyCode":code, "modifiers":modifiers,
            }),
        )
        .await?;
        self.call(
            "Input.dispatchKeyEvent",
            json!({
                "type":"keyUp","key":key,"windowsVirtualKeyCode":code,"modifiers":modifiers,
            }),
        )
        .await?;
        Ok(())
    }
}

fn require_human(value: &Value) -> Result<(), BrowserError> {
    match value.as_str() {
        Some("login") => Err(BrowserError::HandoffRequired(octoii_browser_core::HandoffReason::Login)),
        Some("two_factor") => Err(BrowserError::HandoffRequired(octoii_browser_core::HandoffReason::TwoFactor)),
        Some("passkey") => Err(BrowserError::HandoffRequired(octoii_browser_core::HandoffReason::Passkey)),
        Some("payment") => Err(BrowserError::HandoffRequired(octoii_browser_core::HandoffReason::Payment)),
        Some("captcha") => Err(BrowserError::HandoffRequired(octoii_browser_core::HandoffReason::Captcha)),
        _ => Ok(()),
    }
}

fn bad_history() -> BrowserError {
    BrowserError::PolicyDenied("there is no eligible history entry".into())
}

fn sanitize_value(value: &mut Value) {
    match value {
        Value::String(text) => *text = Sanitizer::sanitize_text(text, 32_768).0,
        Value::Array(values) => values.iter_mut().for_each(sanitize_value),
        Value::Object(values) => values.retain(|key, value| {
            if Sanitizer::is_sensitive_header(key) {
                false
            } else {
                sanitize_value(value);
                true
            }
        }),
        _ => {}
    }
}
