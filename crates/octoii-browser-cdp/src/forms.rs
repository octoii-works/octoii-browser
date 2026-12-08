use std::{collections::HashMap, sync::Arc};

use futures_util::{StreamExt as _, TryStreamExt as _, stream};
use octoii_browser_core::{AuditOrigin, BrowserError, FormInspection};
use serde_json::{Value, json};

use crate::page::{CdpPage, CdpTransport, Document, ElementRef};

pub const INSPECT_FORMS: &str = concat!(
    "function(url) {\n    const autofilled = ",
    include_str!("autofilled.js"),
    ";\n    const sensitive = ",
    include_str!("sensitive_field.js"),
    ";\n",
    include_str!("trusted_form_shared.js"),
    include_str!("inspect_forms.js"),
    "}"
);
pub const SELECT_TRUSTED: &str = include_str!("select_trusted.js");
pub const SUBMIT_TRUSTED: &str = concat!(
    "function(url, mode) {\n    const autofilled = ",
    include_str!("autofilled.js"),
    ";\n",
    include_str!("trusted_form_shared.js"),
    include_str!("submit_trusted.js"),
    "}"
);

const FORM_OBJECTS: &str = "octoii-forms";
const MAX_FORMS: usize = 16;
const MAX_FIELDS: usize = 64;
const MAX_NODES: usize = MAX_FORMS * (MAX_FIELDS + 1);
const MAX_METADATA_BYTES: usize = 3 * 1024 * 1024;
const MAX_TEXT_BYTES: usize = 128;

impl<T: CdpTransport> CdpPage<T> {
    /// Inspect form metadata in the exact top-level origin and return its loader binding.
    ///
    /// # Errors
    /// Returns an error if the document is ineligible, changed, or cannot be inspected.
    pub async fn trusted_inspect_forms(&self, origin: &str) -> Result<(FormInspection, String), BrowserError> {
        let _operation = self.operation.lock().await;
        let document = self.trusted_document(origin).await?;
        let inspection = self.inspect_document(&document).await?;
        Ok((inspection, document.loader))
    }

    pub(crate) async fn inspect_document(&self, document: &Document) -> Result<FormInspection, BrowserError> {
        let result = self.read_forms(document).await;
        let released = self.call("Runtime.releaseObjectGroup", json!({"objectGroup":FORM_OBJECTS})).await;
        let (mut inspection, nodes) = result?;
        released?;
        self.verify_document(document).await?;
        let refs = self.register_form_refs(document, nodes)?;
        for form in &mut inspection.forms {
            for field in &mut form.fields {
                rebind(&mut field.ref_id, &refs)?;
            }
            for reference in [&mut form.submit_ref_id, &mut form.webauthn_trigger_ref_id].into_iter().flatten() {
                rebind(reference, &refs)?;
            }
        }
        Ok(inspection)
    }

    async fn read_forms(&self, document: &Document) -> Result<(FormInspection, Vec<ElementRef>), BrowserError> {
        let response = self
            .call(
                "Runtime.callFunctionOn",
                json!({
                    "executionContextId": document.context, "functionDeclaration": INSPECT_FORMS,
                    "arguments": [{"value": document.url}], "returnByValue": false, "objectGroup": FORM_OBJECTS,
                }),
            )
            .await?;
        if response.get("exceptionDetails").is_some() {
            return Err(bad_forms());
        }
        let object = response["result"]["objectId"].as_str().ok_or(BrowserError::StaleElementRef)?;
        let properties = self
            .call("Runtime.getProperties", json!({"objectId":object,"ownProperties":true}))
            .await?;
        let (mut inspection, objects) = form_properties(&properties)?;
        let origin = AuditOrigin::from_url(&document.url).ok_or(BrowserError::OriginOrRpMismatch)?;
        if inspection.origin != origin.as_str() {
            return Err(BrowserError::OriginOrRpMismatch);
        }
        self.sanitize_forms(&mut inspection, objects.len())?;
        let frame_id: Arc<str> = Arc::from(document.frame_id.as_str());
        let nodes = stream::iter(objects)
            .map(|object| {
                let frame_id = Arc::clone(&frame_id);
                async move {
                    let response = self.call("DOM.describeNode", json!({"objectId":object,"depth":0})).await?;
                    let backend_id = response["node"]["backendNodeId"].as_u64().ok_or_else(bad_forms)?;
                    Ok(ElementRef {
                        backend_id,
                        context: document.context,
                        frame_id,
                    })
                }
            })
            .buffered(16)
            .try_collect()
            .await?;
        Ok((inspection, nodes))
    }

    fn sanitize_forms(&self, inspection: &mut FormInspection, node_count: usize) -> Result<(), BrowserError> {
        let mut next = 0;
        for form in &mut inspection.forms {
            if form.fields.is_empty() || form.fields.len() > MAX_FIELDS {
                return Err(bad_forms());
            }
            if let Some(origin) = &form.action_origin
                && (origin.len() > MAX_TEXT_BYTES || AuditOrigin::from_url(origin).is_none_or(|url| url.as_str() != origin))
            {
                return Err(bad_forms());
            }
            let mut trigger_matches = form.webauthn_trigger_ref_id.is_none();
            for field in &mut form.fields {
                if parse_ref(&field.ref_id) != Some(next) {
                    return Err(bad_forms());
                }
                next += 1;
                trigger_matches |= form.webauthn_trigger_ref_id.as_ref() == Some(&field.ref_id);
                for text in [&mut field.input_type, &mut field.name_hint, &mut field.label] {
                    *text = self.clean_text(text, MAX_TEXT_BYTES);
                }
                for token in &mut field.autocomplete {
                    *token = self.clean_text(token, MAX_TEXT_BYTES);
                }
                if let Some(options) = &mut field.options {
                    for label in &mut options.labels {
                        *label = self.clean_text(label, MAX_TEXT_BYTES);
                    }
                }
            }
            if !trigger_matches {
                return Err(bad_forms());
            }
            if let Some(submit) = &form.submit_ref_id {
                if parse_ref(submit) != Some(next) {
                    return Err(bad_forms());
                }
                next += 1;
            }
        }
        if next != node_count {
            return Err(bad_forms());
        }
        Ok(())
    }
}

fn form_properties(properties: &Value) -> Result<(FormInspection, Vec<String>), BrowserError> {
    let properties = properties["result"].as_array().ok_or_else(bad_forms)?;
    if properties.is_empty() || properties.len() > MAX_NODES + 1 {
        return Err(bad_forms());
    }
    let mut metadata = None;
    let mut objects = HashMap::with_capacity(properties.len() - 1);
    for property in properties {
        let name = property["name"].as_str().ok_or_else(bad_forms)?;
        if name == "metadata" && metadata.is_none() {
            metadata = property["value"]["value"].as_str();
        } else {
            let index = parse_ref(name).ok_or_else(bad_forms)?;
            let object = property["value"]["objectId"].as_str().ok_or_else(bad_forms)?;
            if objects.insert(index, object.to_owned()).is_some() {
                return Err(bad_forms());
            }
        }
    }
    let metadata = metadata.filter(|data| data.len() <= MAX_METADATA_BYTES).ok_or_else(bad_forms)?;
    let inspection: FormInspection = serde_json::from_str(metadata).map_err(|_| bad_forms())?;
    if inspection.forms.len() > MAX_FORMS {
        return Err(bad_forms());
    }
    let objects = (0..objects.len())
        .map(|index| objects.remove(&index).ok_or_else(bad_forms))
        .collect::<Result<_, _>>()?;
    Ok((inspection, objects))
}

fn parse_ref(reference: &str) -> Option<usize> {
    reference.strip_prefix('n')?.parse().ok()
}

fn rebind(reference: &mut String, registered: &[String]) -> Result<(), BrowserError> {
    let next = parse_ref(reference).and_then(|index| registered.get(index)).ok_or_else(bad_forms)?;
    reference.clone_from(next);
    Ok(())
}

fn bad_forms() -> BrowserError {
    BrowserError::Protocol("invalid Chromium form inspection response".into())
}
