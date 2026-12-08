use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

use crate::{ScreenshotArtifact, ScreenshotRequest, eval_digest};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum BrowserLocation {
    Host,
    UserBrowser,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ProfileMode {
    #[default]
    Ephemeral,
    Named(String),
}

impl ProfileMode {
    /// # Errors
    /// Fails when a profile name is empty, too long or unsuitable as a path component.
    pub fn validate(&self) -> Result<(), BrowserError> {
        if let Self::Named(name) = self
            && (name.is_empty() || name.len() > 64 || !name.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')))
        {
            return Err(BrowserError::PolicyDenied("invalid Chrome profile name".into()));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BrowserHandle {
    pub id: String,
    pub location: BrowserLocation,
    pub target_id: String,
    pub created_at_ms: u64,
    pub owner_session: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct Viewport {
    pub width: u32,
    pub height: u32,
    pub device_scale_factor: f32,
}

impl Default for Viewport {
    fn default() -> Self {
        Self {
            width: 1280,
            height: 800,
            device_scale_factor: 1.0,
        }
    }
}

impl Viewport {
    /// # Errors
    /// Returns a policy error if the viewport is outside the supported range.
    pub fn validate(self) -> Result<(), BrowserError> {
        if (320..=4096).contains(&self.width) && (320..=4096).contains(&self.height) && (0.5..=2.0).contains(&self.device_scale_factor) {
            Ok(())
        } else {
            Err(BrowserError::PolicyDenied("viewport out of range".into()))
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ViewportMetrics {
    pub width: u32,
    pub height: u32,
    pub scroll_x: i32,
    pub scroll_y: i32,
    pub scroll_width: u32,
    pub scroll_height: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DownloadArtifact {
    pub filename: String,
    pub mime_type: String,
    pub path: String,
    pub size_bytes: u64,
    pub blake3_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OpenRequest {
    pub url: String,
    pub location: BrowserLocation,
    pub viewport: Option<Viewport>,
    pub label: Option<String>,
    pub idle_ttl_secs: Option<u64>,
    pub owner_session: Option<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ObserveView {
    #[default]
    Viewport,
    FullPage,
    Markdown,
    Html,
    Minimal,
}

impl ObserveView {
    #[must_use]
    pub const fn has_tree(self) -> bool {
        matches!(self, Self::Viewport | Self::FullPage)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct ObserveRequest {
    pub view: ObserveView,
    pub root_selector: Option<String>,
    pub screenshot: Option<ScreenshotRequest>,
    pub diag_cursor: Option<u64>,
    pub max_content_bytes: usize,
    pub max_nodes: usize,
}

impl Default for ObserveRequest {
    fn default() -> Self {
        Self {
            view: ObserveView::default(),
            root_selector: None,
            screenshot: None,
            diag_cursor: None,
            max_content_bytes: 16_384,
            max_nodes: 200,
        }
    }
}

impl ObserveRequest {
    /// # Errors
    /// Rejects a malformed root selector or screenshot format.
    pub fn validate(&self) -> Result<(), BrowserError> {
        if self
            .root_selector
            .as_ref()
            .is_some_and(|selector| selector.trim().is_empty() || selector.len() > 512 || selector.chars().any(char::is_control))
        {
            return Err(BrowserError::PolicyDenied("invalid observation root selector".into()));
        }
        self.screenshot.as_ref().map_or(Ok(()), |request| request.format.validate())
    }

    #[must_use]
    pub fn bounded(mut self) -> Self {
        self.max_content_bytes = self.max_content_bytes.min(128_000);
        self.max_nodes = self.max_nodes.min(1_000);
        if let Some(screenshot) = &mut self.screenshot {
            screenshot.max_bytes = screenshot.max_bytes.min(4_194_304);
        }
        self
    }
}

#[derive(Debug, Clone, Copy)]
pub struct SessionId;

impl SessionId {
    /// # Errors
    /// Rejects empty or oversized identifiers and bytes outside the session alphabet.
    pub fn validate(id: &str) -> Result<(), BrowserError> {
        if id.is_empty() || id.len() > 64 || !id.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"._:-".contains(&byte)) {
            return Err(BrowserError::PolicyDenied("invalid owner session".into()));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[expect(clippy::struct_excessive_bools, reason = "wire fields are independent observations or options")]
pub struct A11yNode {
    pub ref_id: String,
    pub role: String,
    pub name: String,
    pub value: Option<String>,
    pub description: Option<String>,
    pub focused: bool,
    pub disabled: bool,
    pub interactive: bool,
    pub in_viewport: bool,
    pub rendered: bool,
    pub checked: bool,
    pub options: Option<SelectOptions>,
    pub parent_index: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelectOptions {
    pub labels: Vec<String>,
    pub count: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DiagnosticsBatch {
    pub console: Vec<ConsoleEntry>,
    pub page_errors: Vec<PageError>,
    pub network: Vec<NetworkEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ConsoleEntry {
    pub seq: u64,
    pub level: String,
    pub text: String,
    pub timestamp_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PageError {
    pub seq: u64,
    pub message: String,
    pub source: String,
    pub timestamp_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NetworkEntry {
    pub seq: u64,
    pub method: String,
    pub url: String,
    pub status: Option<u16>,
    pub resource_type: String,
    pub failed_reason: Option<String>,
    pub timestamp_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PageView {
    pub handle: BrowserHandle,
    pub url: String,
    pub title: String,
    pub epoch: u64,
    pub viewport: ViewportMetrics,
    pub view: ObserveView,
    pub content: Option<String>,
    pub content_truncated: bool,
    pub diagnostics_truncated: bool,
    pub screenshot: Option<ScreenshotArtifact>,
    pub downloads: Vec<DownloadArtifact>,
    pub diagnostics: DiagnosticsBatch,
    pub next_diag_cursor: u64,
    pub handoff: Option<HandoffState>,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum MouseButton {
    #[default]
    Left,
    Middle,
    Right,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum KeyModifier {
    Alt,
    Ctrl,
    Meta,
    Shift,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum BrowserAction {
    Navigate {
        url: String,
    },
    Back,
    Forward,
    Reload {
        #[serde(default)]
        ignore_cache: bool,
    },
    Click {
        ref_id: String,
        #[serde(default)]
        button: MouseButton,
        #[serde(default = "one")]
        click_count: u8,
    },
    Type {
        ref_id: String,
        text: String,
        #[serde(default)]
        clear_first: bool,
        #[serde(default)]
        submit: bool,
    },
    Press {
        key: String,
        #[serde(default)]
        modifiers: std::collections::BTreeSet<KeyModifier>,
    },
    Select {
        ref_id: String,
        values: Vec<String>,
    },
    Hover {
        ref_id: String,
    },
    Scroll {
        delta_x: i32,
        delta_y: i32,
        ref_id: Option<String>,
    },
    Upload {
        ref_id: String,
        paths: Vec<String>,
    },
    Resize {
        viewport: Viewport,
    },
    Dialog {
        accept: bool,
        prompt_text: Option<String>,
    },
    Wait {
        condition: WaitCondition,
        #[schemars(range(min = 1, max = 30_000))]
        timeout_ms: Option<u64>,
    },
    Eval {
        script: String,
        approval_digest: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum WaitCondition {
    Text {
        text: String,
    },
    UrlContains {
        substring: String,
    },
    NetworkIdle {
        #[schemars(range(min = 1, max = 30_000))]
        quiet_ms: u64,
    },
    Load,
}

const fn one() -> u8 {
    1
}

impl BrowserAction {
    /// # Errors
    /// Returns a policy error for invalid action data or an unmatched Eval digest.
    pub fn validate(&self) -> Result<(), BrowserError> {
        match self {
            Self::Eval { script, approval_digest } if eval_digest(script) != *approval_digest => Err(BrowserError::EvalApprovalMismatch),
            Self::Resize { viewport } => viewport.validate(),
            Self::Wait { timeout_ms: Some(ms), .. } if !(1..=30_000).contains(ms) => {
                Err(BrowserError::PolicyDenied("wait timeout must be between 1 and 30000 ms".into()))
            }
            Self::Wait {
                condition: WaitCondition::NetworkIdle { quiet_ms },
                ..
            } if !(1..=30_000).contains(quiet_ms) => Err(BrowserError::PolicyDenied(
                "network quiet time must be between 1 and 30000 ms".into(),
            )),

            Self::Click { click_count, .. } if !(1..=3).contains(click_count) => {
                Err(BrowserError::PolicyDenied("click_count must be in 1..=3".into()))
            }
            _ => Ok(()),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ActionResult {
    pub value: Option<Value>,
    pub spawned_handle: Option<BrowserHandle>,
    pub download: Option<DownloadArtifact>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum HandoffReason {
    Login,
    TwoFactor,
    Passkey,
    Captcha,
    Payment,
    Permission,
    Custom(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HandoffRequest {
    pub reason: HandoffReason,
    pub instructions: String,
    pub timeout_secs: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum HandoffState {
    Active,
    WaitingForHuman {
        handoff_id: String,
        handle_id: String,
        origin: String,
        expires_at_ms: Option<u64>,
        reason: HandoffReason,
        instructions: String,
        started_at_ms: u64,
    },
    Resumed {
        handoff_id: String,
        resolved_at_ms: u64,
    },
    Reclaimed {
        handoff_id: String,
        resolved_at_ms: u64,
    },
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum HandoffResolution {
    Continue,
    Reclaim,
}

#[derive(Debug, Clone, Error, Serialize, Deserialize)]
#[serde(tag = "code", content = "detail", rename_all = "snake_case")]
pub enum BrowserError {
    #[error("origin or operation denied: {0}")]
    PolicyDenied(String),
    #[error("invalid browser URL")]
    InvalidUrl,
    #[error("tab is not leased")]
    TabNotLeased,
    #[error("browser handle not found")]
    HandleNotFound,
    #[error("element reference is stale")]
    StaleElementRef,
    #[error("element is obscured: {0}")]
    ElementObscured(String),
    #[error("human input required for {0:?}; call browser.handoff")]
    HandoffRequired(HandoffReason),
    #[error("tab is waiting for the human")]
    HandoffPending,
    #[error("handoff is not active")]
    HandoffNotActive,
    #[error("approval has expired or was already consumed")]
    ApprovalExpiredOrReplayed,
    #[error("page origin or relying party does not match")]
    OriginOrRpMismatch,
    #[error("site requires hardware passkey verification")]
    PasskeyHardwareRequired,
    #[error("observation root selector not found: {0}")]
    SelectorNotFound(String),
    #[error("the human reclaimed the tab")]
    HandoffReclaimed,
    #[error("Eval approval digest does not match")]
    EvalApprovalMismatch,
    #[error("browser payload exceeds its size limit")]
    PayloadTooLarge,
    #[error("browser operation timed out")]
    Timeout,
    #[error("browser backend unavailable: {0}")]
    BackendUnavailable(String),
    #[error("browser protocol error: {0}")]
    Protocol(String),
    #[error("browser I/O error: {0}")]
    Io(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_names_waits_and_screenshot_options_are_bounded() {
        assert!(ProfileMode::Ephemeral.validate().is_ok());
        assert!(ProfileMode::Named("team_work-2".into()).validate().is_ok());
        for name in ["", "..", "../user", "/tmp", "profile 1"] {
            assert!(ProfileMode::Named(name.into()).validate().is_err());
        }
        let action = |quiet_ms, timeout_ms| BrowserAction::Wait {
            condition: WaitCondition::NetworkIdle { quiet_ms },
            timeout_ms: Some(timeout_ms),
        };
        assert!(action(30_000, 30_000).validate().is_ok());
        assert!(action(0, 30_000).validate().is_err());
        assert!(action(1, 30_001).validate().is_err());
        let valid = ObserveRequest {
            root_selector: Some("main".into()),
            ..ObserveRequest::default()
        };
        assert!(valid.validate().is_ok());
        let invalid = ObserveRequest {
            root_selector: Some("main\n".into()),
            ..valid
        };
        assert!(invalid.validate().is_err());
        assert!(SessionId::validate("job:one-2").is_ok());
        assert!(SessionId::validate("bad scope").is_err());
    }

    #[test]
    fn eval_approval_is_bound_to_the_exact_script() {
        let script = "1 + 2";
        let action = |source: &str| BrowserAction::Eval {
            script: source.into(),
            approval_digest: eval_digest(script),
        };
        assert!(action(script).validate().is_ok());
        assert!(matches!(action("1 + 2 ").validate(), Err(BrowserError::EvalApprovalMismatch)));
    }
}
