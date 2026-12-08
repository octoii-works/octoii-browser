use octoii_browser_core::{ActionResult, BrowserAction, BrowserError, KeyModifier, MouseButton, OriginPolicy, Sanitizer};
use serde_json::{Value, json};

use crate::{
    network,
    page::{Document, Tab, runtime_result},
};

const REQUIRES_HUMAN: &str = r#"
    function(element) {
        const inputs = 'input[type="password"],[autocomplete~="one-time-code"],[autocomplete~="current-password"],[autocomplete~="new-password"],[autocomplete~="cc-number"],[autocomplete~="cc-csc"],[autocomplete~="cc-exp"]';
        return !!element && (element.matches(inputs) || !!element.closest('form')?.querySelector(inputs) ||
            !!element.closest('[data-sitekey]'));
    }
"#;

impl Tab {
    pub(crate) async fn act(&self, action: BrowserAction, policy: &OriginPolicy) -> Result<ActionResult, BrowserError> {
        match action {
            BrowserAction::Navigate { url } => self.navigate(&url, policy).await?,
            BrowserAction::Back => self.history(-1, policy).await?,
            BrowserAction::Forward => self.history(1, policy).await?,
            BrowserAction::Reload { ignore_cache } => {
                let before = self.document(policy).await?;
                self.invalidate_refs();
                self.call("Page.reload", json!({"ignoreCache":ignore_cache})).await?;
                self.wait_after_navigation(&before, policy).await?;
            }
            BrowserAction::Resize { viewport } => self.resize(viewport).await?,
            BrowserAction::Dialog { accept, prompt_text } => {
                self.call("Page.handleJavaScriptDialog", json!({"accept":accept,"promptText":prompt_text}))
                    .await?;
            }
            BrowserAction::Wait { .. } => {
                return Err(BrowserError::BackendUnavailable("wait requires the shared CDP engine".into()));
            }
            action => {
                let document = self.document(policy).await?;
                return self.interact(action, &document).await;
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
                self.guard_input(document, node).await?;
                self.call("DOM.focus", json!({"backendNodeId":node})).await?;
                if clear_first {
                    self.element_function(document, node,
                        "function(){ if (typeof this.select === 'function') { this.select(); } else if (this.isContentEditable) { getSelection().selectAllChildren(this); } else { throw new Error(); } }",
                        vec![],
                    ).await?;
                    self.key("Backspace", 0).await?;
                }
                if !text.is_empty() {
                    self.call("Input.insertText", json!({"text":text})).await?;
                }
                if submit {
                    self.key("Enter", 0).await?;
                }
            }
            BrowserAction::Press { key, modifiers } => {
                let focused = format!("({REQUIRES_HUMAN})(document.activeElement)");
                require_human(self.evaluate(document.context, &focused).await?.as_bool())?;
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
                self.element_function(document, node,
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
                    self.element_function(
                        document,
                        node,
                        "function(x,y){this.scrollBy(x,y);}",
                        vec![json!(delta_x), json!(delta_y)],
                    )
                    .await?;
                } else {
                    self.evaluate(document.context, &format!("scrollBy({delta_x},{delta_y})")).await?;
                }
            }
            BrowserAction::Upload { ref_id, paths } => {
                let node = self.node(document, &ref_id)?;
                self.call("DOM.setFileInputFiles", json!({"backendNodeId":node,"files":paths}))
                    .await?;
            }
            BrowserAction::Eval { script, .. } => {
                let mut value = self.evaluate(document.context, &script).await?;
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

    async fn history(&self, offset: i64, policy: &OriginPolicy) -> Result<(), BrowserError> {
        let before = self.document(policy).await?;
        let history = self.call("Page.getNavigationHistory", json!({})).await?;
        let index = history["currentIndex"].as_i64().ok_or_else(bad_history)?;
        let index = usize::try_from(index + offset).map_err(|_| bad_history())?;
        let entry = history["entries"].get(index).ok_or_else(bad_history)?;
        let raw = entry["url"].as_str().ok_or_else(bad_history)?;
        let url = policy.check_url(raw)?;
        network::resolve(policy, &url).await?;
        self.invalidate_refs();
        self.call("Page.navigateToHistoryEntry", json!({"entryId":entry["id"]})).await?;
        self.wait_after_navigation(&before, policy).await
    }

    async fn click(&self, document: &Document, reference: &str, button: MouseButton, count: u8) -> Result<(), BrowserError> {
        let node = self.node(document, reference)?;
        self.guard_input(document, node).await?;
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
        let value = self.element_function(document, node,
            "function(){if(!this.isConnected) throw new Error(); this.scrollIntoView({block:'center',inline:'center'}); const r=this.getBoundingClientRect(); return [r.left+r.width/2,r.top+r.height/2];}",
            vec![],
        ).await?;
        value[0].as_f64().zip(value[1].as_f64()).ok_or(BrowserError::StaleElementRef)
    }

    async fn guard_input(&self, document: &Document, node: u64) -> Result<(), BrowserError> {
        let function = format!("function(){{return ({REQUIRES_HUMAN})(this);}}");
        require_human(self.element_function(document, node, &function, vec![]).await?.as_bool())
    }

    async fn element_function(&self, document: &Document, node: u64, function: &str, params: Vec<Value>) -> Result<Value, BrowserError> {
        let result = self
            .call(
                "DOM.resolveNode",
                json!({
                    "backendNodeId":node, "executionContextId":document.context, "objectGroup":"octoii-action",
                }),
            )
            .await
            .map_err(|_| BrowserError::StaleElementRef)?;
        let id = result["object"]["objectId"].as_str().ok_or(BrowserError::StaleElementRef)?;
        let arguments: Vec<_> = params.into_iter().map(|value| json!({"value":value})).collect();
        let outcome = self
            .call(
                "Runtime.callFunctionOn",
                json!({
                    "objectId":id, "functionDeclaration":function, "arguments":arguments, "returnByValue":true,
                }),
            )
            .await
            .and_then(runtime_result);
        let _ = self.call("Runtime.releaseObject", json!({"objectId":id})).await;
        outcome
    }

    async fn key(&self, key: &str, modifiers: u8) -> Result<(), BrowserError> {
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

fn require_human(value: Option<bool>) -> Result<(), BrowserError> {
    if value == Some(false) {
        Ok(())
    } else {
        Err(BrowserError::PolicyDenied(
            "credentials, verification and payment require human input".into(),
        ))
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
