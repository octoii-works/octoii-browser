use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::{BrowserAction, BrowserError, BrowserLocation};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AuditActionKind {
    Open,
    Observe,
    Act(BrowserActionKind),
    HandoffBegin,
    HandoffResolve,
    InspectForms,
    SecretFill,
    HandoffScreencastStart,
    HandoffScreencastStop,
    PasskeyRegister,
    PasskeyAssert,
    Download,
    Close,
}

impl From<&BrowserAction> for AuditActionKind {
    fn from(action: &BrowserAction) -> Self {
        Self::Act(match action {
            BrowserAction::Navigate { .. } => BrowserActionKind::Navigate,
            BrowserAction::Back => BrowserActionKind::Back,
            BrowserAction::Forward => BrowserActionKind::Forward,
            BrowserAction::Reload { .. } => BrowserActionKind::Reload,
            BrowserAction::Click { .. } => BrowserActionKind::Click,
            BrowserAction::Type { .. } => BrowserActionKind::Type,
            BrowserAction::Press { .. } => BrowserActionKind::Press,
            BrowserAction::Select { .. } => BrowserActionKind::Select,
            BrowserAction::Hover { .. } => BrowserActionKind::Hover,
            BrowserAction::Scroll { .. } => BrowserActionKind::Scroll,
            BrowserAction::Upload { .. } => BrowserActionKind::Upload,
            BrowserAction::Resize { .. } => BrowserActionKind::Resize,
            BrowserAction::Dialog { .. } => BrowserActionKind::Dialog,
            BrowserAction::Wait { .. } => BrowserActionKind::Wait,
            BrowserAction::Eval { .. } => BrowserActionKind::Eval,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum BrowserActionKind {
    Navigate,
    Back,
    Forward,
    Reload,
    Click,
    Type,
    Press,
    Select,
    Hover,
    Scroll,
    Upload,
    Resize,
    Dialog,
    Wait,
    Eval,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AuditOutcome {
    Ok,
    Denied(AuditErrorCode),
    Error(AuditErrorCode),
}

impl<T> From<&Result<T, BrowserError>> for AuditOutcome {
    fn from(result: &Result<T, BrowserError>) -> Self {
        match result {
            Ok(_) => Self::Ok,
            Err(error) => error.into(),
        }
    }
}

impl From<&BrowserError> for AuditOutcome {
    fn from(error: &BrowserError) -> Self {
        match error {
            BrowserError::PolicyDenied(_) => Self::Denied(AuditErrorCode::PolicyDenied),
            BrowserError::InvalidUrl => Self::Error(AuditErrorCode::InvalidUrl),
            BrowserError::TabNotLeased => Self::Denied(AuditErrorCode::TabNotLeased),
            BrowserError::HandleNotFound => Self::Error(AuditErrorCode::HandleNotFound),
            BrowserError::StaleElementRef => Self::Error(AuditErrorCode::StaleElementRef),
            BrowserError::SelectorNotFound(_) => Self::Error(AuditErrorCode::SelectorNotFound),
            BrowserError::ElementObscured(_) => Self::Error(AuditErrorCode::ElementObscured),
            BrowserError::HandoffRequired(_) => Self::Denied(AuditErrorCode::HandoffRequired),
            BrowserError::HandoffPending => Self::Denied(AuditErrorCode::HandoffPending),
            BrowserError::HandoffReclaimed => Self::Denied(AuditErrorCode::HandoffReclaimed),
            BrowserError::HandoffNotActive => Self::Denied(AuditErrorCode::HandoffNotActive),
            BrowserError::ApprovalExpiredOrReplayed => Self::Denied(AuditErrorCode::ApprovalExpiredOrReplayed),
            BrowserError::OriginOrRpMismatch => Self::Denied(AuditErrorCode::OriginOrRpMismatch),
            BrowserError::PasskeyHardwareRequired => Self::Denied(AuditErrorCode::PasskeyHardwareRequired),
            BrowserError::EvalApprovalMismatch => Self::Denied(AuditErrorCode::EvalApprovalMismatch),
            BrowserError::PayloadTooLarge => Self::Error(AuditErrorCode::PayloadTooLarge),
            BrowserError::Timeout => Self::Error(AuditErrorCode::Timeout),
            BrowserError::BackendUnavailable(_) => Self::Error(AuditErrorCode::BackendUnavailable),
            BrowserError::Protocol(_) => Self::Error(AuditErrorCode::Protocol),
            BrowserError::Io(_) => Self::Error(AuditErrorCode::Io),
        }
    }
}

/// Stable, payload-free browser error codes for audits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AuditErrorCode {
    PolicyDenied,
    InvalidUrl,
    TabNotLeased,
    HandleNotFound,
    StaleElementRef,
    SelectorNotFound,
    ElementObscured,
    HandoffRequired,
    HandoffPending,
    HandoffReclaimed,
    HandoffNotActive,
    ApprovalExpiredOrReplayed,
    OriginOrRpMismatch,
    PasskeyHardwareRequired,
    EvalApprovalMismatch,
    PayloadTooLarge,
    Timeout,
    BackendUnavailable,
    Protocol,
    Io,
}

/// An HTTP(S) origin stripped of userinfo, path, query, and fragment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(try_from = "String")]
pub struct AuditOrigin(String);

impl AuditOrigin {
    #[must_use]
    pub fn from_url(raw: &str) -> Option<Self> {
        let url = Url::parse(raw).ok()?;
        matches!(url.scheme(), "http" | "https").then(|| Self(url.origin().ascii_serialization()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for AuditOrigin {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::from_url(&value).ok_or("invalid audit origin")
    }
}

/// Audit metadata. Use identifier fields for identifiers issued by the host or
/// backend, and artifact metadata for content digests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AuditEvent {
    pub timestamp_ms: u64,
    pub location: BrowserLocation,
    pub owner_session: Option<String>,
    pub handle_id: Option<String>,
    pub idempotency_key: Option<String>,
    pub handoff_id: Option<String>,
    pub origin: Option<AuditOrigin>,
    pub action_kind: AuditActionKind,
    pub outcome: AuditOutcome,
    pub approval_source: Option<String>,
    pub artifact_blake3: Option<String>,
}

pub trait AuditSink: Send + Sync {
    fn record(&self, event: AuditEvent);
}

#[derive(Debug, Default)]
pub struct NoopAuditSink;

impl AuditSink for NoopAuditSink {
    fn record(&self, _: AuditEvent) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_origin_is_canonical_on_construction_and_deserialization() {
        let raw = "https://customer:canary@example.test:8443/canary?ordinary=canary#canary";
        let origin = AuditOrigin::from_url(raw).unwrap();
        assert_eq!(origin.as_str(), "https://example.test:8443");
        assert_eq!(serde_json::to_value(&origin).unwrap(), "https://example.test:8443");
        assert_eq!(serde_json::from_value::<AuditOrigin>(raw.into()).unwrap(), origin);
        assert!(AuditOrigin::from_url("about:blank").is_none());
        assert!(AuditOrigin::from_url("blob:https://example.test/canary").is_none());
    }
}
