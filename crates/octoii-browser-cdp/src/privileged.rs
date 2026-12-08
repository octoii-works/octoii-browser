use std::sync::atomic::Ordering;

use octoii_browser_core::{
    BrowserError, HumanInputEvent, KeyModifier, MouseButton, ScreencastConfig, ScreencastFormat, SecretField, SecretFillOperation,
    SecretText,
};
use serde_json::{Value, json};

use crate::forms::{SELECT_TRUSTED, SUBMIT_TRUSTED};
use crate::page::{CdpPage, CdpTransport, Document, ElementRef};

pub const CONFIRM_FOCUSED: &str = "function(){return this.ownerDocument===document && this.isConnected && this.getRootNode().activeElement===this && !this.matches(':disabled') && !this.readOnly && (this.isContentEditable || this instanceof HTMLTextAreaElement || this instanceof HTMLInputElement && ['text','email','password','tel','search','url','number'].includes(this.type))}";
pub const SELECT_FOCUSED: &str = "function(){if(typeof this.select==='function'){this.select()}else if(this.isContentEditable){getSelection().selectAllChildren(this)}else{throw new Error()}}";

impl<T: CdpTransport> CdpPage<T> {
    /// Apply a human-approved operation after the caller locks the handoff.
    ///
    /// # Errors
    /// Returns an error for ineligible documents, stale references, or failed input.
    pub async fn trusted_fill(
        &self,
        origin: &str,
        expected_loader: Option<&str>,
        operation: SecretFillOperation,
    ) -> Result<(), BrowserError> {
        let _operation = self.operation.lock().await;
        let document = self.trusted_document(origin).await?;
        if expected_loader.is_some_and(|loader| loader != document.loader) {
            return Err(BrowserError::StaleElementRef);
        }
        self.fill_document(&document, operation).await
    }

    pub(crate) async fn fill_document(&self, document: &Document, operation: SecretFillOperation) -> Result<(), BrowserError> {
        match operation {
            SecretFillOperation::InjectAndSubmit { fields, submit_ref_id } => {
                if fields.is_empty() {
                    return Err(BrowserError::PolicyDenied("trusted fill requires at least one field".into()));
                }
                let mut targets = Vec::with_capacity(fields.len());
                for field in &fields {
                    match field {
                        SecretField::Text { ref_id, value, .. } => {
                            targets.push(self.trusted_node(document, ref_id)?);
                            self.remember_secret(value.expose_secret(), &document.loader)?;
                        }
                        SecretField::Select { ref_id, values } => {
                            if !(1..=64).contains(&values.len()) {
                                return Err(BrowserError::PolicyDenied("trusted select requires 1 to 64 values".into()));
                            }
                            targets.push(self.trusted_node(document, ref_id)?);
                            for value in values {
                                self.remember_secret(value.expose_secret(), &document.loader)?;
                            }
                        }
                    }
                }
                let submit = submit_ref_id.map(|id| self.trusted_node(document, &id)).transpose()?;
                for (field, target) in fields.into_iter().zip(targets) {
                    match field {
                        SecretField::Text { value, clear_first, .. } => {
                            self.focus(&target).await?;
                            self.confirm_focus(&target).await?;
                            if clear_first {
                                self.clear_focused(&target).await?;
                                self.confirm_focus(&target).await?;
                            }
                            self.verify_document(document).await?;
                            self.insert_secret(value.expose_secret()).await?;
                        }
                        SecretField::Select { values, .. } => self.select_secret(document, &target, &values).await?,
                    }
                }
                if let Some(submit) = submit {
                    self.submit(document, &submit, "injected").await?;
                }
            }
            SecretFillOperation::SubmitAutofilled { submit_ref_id } => {
                let target = self.trusted_node(document, &submit_ref_id)?;
                self.mark_private(&document.loader)?;
                self.submit(document, &target, "autofilled").await?;
            }
        }
        Ok(())
    }

    fn trusted_node(&self, document: &Document, reference: &str) -> Result<ElementRef, BrowserError> {
        let mut node = self.node(document, reference)?;
        node.context = document.context;
        if node.frame_id.as_ref() != document.frame_id {
            return Err(BrowserError::OriginOrRpMismatch);
        }
        Ok(node)
    }

    async fn focus(&self, node: &ElementRef) -> Result<(), BrowserError> {
        self.call("DOM.focus", json!({"backendNodeId": node.backend_id})).await?;
        Ok(())
    }

    async fn confirm_focus(&self, node: &ElementRef) -> Result<(), BrowserError> {
        let focused = self.element_function(node, CONFIRM_FOCUSED, vec![]).await?;
        if focused != true {
            return Err(BrowserError::StaleElementRef);
        }
        Ok(())
    }

    async fn select_secret(&self, document: &Document, node: &ElementRef, values: &[SecretText]) -> Result<(), BrowserError> {
        let values = Value::Array(values.iter().map(|value| json!(value.expose_secret())).collect());
        let selected = self
            .element_function(node, SELECT_TRUSTED, vec![json!(document.url), values])
            .await
            .map_err(|error| match error {
                BrowserError::PolicyDenied(_) | BrowserError::BackendUnavailable(_) | BrowserError::Protocol(_) | BrowserError::Io(_) => {
                    BrowserError::Protocol("Chromium could not select trusted options".into())
                }
                error => error,
            })?;
        if selected != true {
            return Err(BrowserError::PolicyDenied("target does not accept the trusted selection".into()));
        }
        Ok(())
    }

    async fn submit(&self, document: &Document, node: &ElementRef, mode: &str) -> Result<(), BrowserError> {
        let submitted = self
            .element_function(node, SUBMIT_TRUSTED, vec![json!(document.url), json!(mode)])
            .await?;
        if submitted != true {
            return Err(BrowserError::PolicyDenied(
                "target is not an eligible trusted submit control".into(),
            ));
        }
        Ok(())
    }

    async fn insert_secret(&self, text: &str) -> Result<(), BrowserError> {
        self.call("Input.insertText", json!({"text": text}))
            .await
            .map(|_| ())
            .map_err(|error| match error {
                BrowserError::OriginOrRpMismatch => error,
                _ => BrowserError::Protocol("Chromium could not insert trusted input".into()),
            })
    }

    /// Inject input from an active remote human session.
    ///
    /// # Errors
    /// Returns a policy error for invalid coordinates or failed input.
    pub async fn trusted_input(&self, origin: &str, event: HumanInputEvent) -> Result<(), BrowserError> {
        let _operation = self.operation.lock().await;
        let document = self.trusted_document(origin).await?;
        self.input_document(&document, event).await
    }

    pub(crate) async fn input_document(&self, document: &Document, event: HumanInputEvent) -> Result<(), BrowserError> {
        let buttons = self.human_mouse_buttons.load(Ordering::Relaxed);
        match event {
            HumanInputEvent::MouseMove { x, y } => self.human_mouse("mouseMoved", x, y, json!({"buttons": buttons})).await,
            HumanInputEvent::MouseDown { x, y, button } => {
                let (name, mask) = mouse_button(button);
                let buttons = buttons | mask;
                self.human_mouse("mousePressed", x, y, json!({"button":name,"buttons":buttons,"clickCount":1}))
                    .await?;
                self.human_mouse_buttons.store(buttons, Ordering::Relaxed);
                Ok(())
            }
            HumanInputEvent::MouseUp { x, y, button } => {
                let (name, mask) = mouse_button(button);
                let buttons = buttons & !mask;
                self.human_mouse("mouseReleased", x, y, json!({"button":name,"buttons":buttons,"clickCount":1}))
                    .await?;
                self.human_mouse_buttons.store(buttons, Ordering::Relaxed);
                Ok(())
            }
            HumanInputEvent::Wheel { x, y, delta_x, delta_y } => {
                if !delta_x.is_finite() || !delta_y.is_finite() {
                    return Err(BrowserError::PolicyDenied("invalid scroll input".into()));
                }
                self.human_mouse("mouseWheel", x, y, json!({"buttons":buttons,"deltaX":delta_x,"deltaY":delta_y}))
                    .await
            }
            HumanInputEvent::Key { key, modifiers } => {
                let mask: u8 = modifiers
                    .iter()
                    .map(|key| match key {
                        KeyModifier::Alt => 1,
                        KeyModifier::Ctrl => 2,
                        KeyModifier::Meta => 4,
                        KeyModifier::Shift => 8,
                    })
                    .sum();
                if mask.trailing_zeros() >= 3 && key.chars().count() == 1 {
                    self.remember_secret(&key, &document.loader)?;
                }
                self.key(&key, mask).await
            }
            HumanInputEvent::InsertText(value) => {
                self.remember_secret(value.expose_secret(), &document.loader)?;
                self.insert_secret(value.expose_secret()).await
            }
        }
    }

    async fn human_mouse(&self, event: &str, x: f64, y: f64, details: Value) -> Result<(), BrowserError> {
        if !x.is_finite() || !y.is_finite() || !(0.0..=4096.0).contains(&x) || !(0.0..=4096.0).contains(&y) {
            return Err(BrowserError::PolicyDenied("invalid screencast coordinates".into()));
        }
        let mut params = json!({"type":event,"x":x,"y":y});
        if let Value::Object(details) = details {
            params.as_object_mut().expect("mouse event fields").extend(details);
        }
        self.call("Input.dispatchMouseEvent", params).await.map(|_| ())
    }
}

fn mouse_button(button: MouseButton) -> (&'static str, u8) {
    match button {
        MouseButton::Left => ("left", 1),
        MouseButton::Right => ("right", 2),
        MouseButton::Middle => ("middle", 4),
    }
}

/// CDP argument projection for a validated privileged screencast.
#[must_use]
pub fn screencast_arguments(config: ScreencastConfig) -> Value {
    let mut params = json!({"maxWidth":config.max_width,"maxHeight":config.max_height,"everyNthFrame":config.every_nth_frame});
    match config.format {
        ScreencastFormat::Png => {
            params["format"] = json!("png");
        }
        ScreencastFormat::Jpeg { quality } => {
            params["format"] = json!("jpeg");
            params["quality"] = json!(quality);
        }
    }
    params
}
