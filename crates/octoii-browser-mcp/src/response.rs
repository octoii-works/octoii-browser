use octoii_browser_core::{BrowserError, HandoffReason, Sanitizer};
use serde::Serialize;
use serde_json::{Value, json};

use crate::result;

#[derive(Clone, Copy)]
pub(crate) struct Budget(usize);

impl Budget {
    pub(crate) fn for_result(limit: usize, id: &Value) -> Self {
        // Replace the four bytes occupied by null with the serialized result.
        let envelope = result(id.clone(), Value::Null).to_string().len() + 1 - "null".len();
        Self(limit.saturating_sub(envelope))
    }

    pub(crate) const fn bytes(self) -> usize {
        self.0
    }

    pub(crate) fn remaining(self, output: &Value) -> Result<Option<usize>, BrowserError> {
        let size = serde_json::to_vec(output).map_err(|_| format_error())?.len();
        Ok(self.0.checked_sub(size))
    }

    pub(crate) fn fits(self, output: &Value) -> Result<bool, BrowserError> {
        Ok(self.remaining(output)?.is_some())
    }
}

pub(crate) fn success(summary: &str, output: impl Serialize) -> Result<Value, BrowserError> {
    let structured = serde_json::to_value(output).map_err(|_| format_error())?;
    Ok(json!({"content":[{"type":"text","text":summary}],"isError":false,"structuredContent":structured}))
}

pub(crate) fn tool_error(error: &BrowserError) -> Value {
    let code = serde_json::to_value(error)
        .ok()
        .and_then(|value| value["code"].as_str().map(str::to_owned));
    let message = Sanitizer::sanitize_text(&error.to_string(), 2_048).0;
    let mut payload = json!({"error":{"code":code,"message":message}});
    if let BrowserError::HandoffRequired(reason) = error {
        let reason = match reason {
            HandoffReason::Custom(reason) => HandoffReason::Custom(Sanitizer::sanitize_text(reason, 256).0),
            reason => reason.clone(),
        };
        payload["error"]["reason"] = json!(reason);
    }
    json!({"content":[{"type":"text","text":message}],"isError":true,"structuredContent":payload})
}

pub(crate) fn format_error() -> BrowserError {
    BrowserError::Protocol("could not format MCP tool response".into())
}
