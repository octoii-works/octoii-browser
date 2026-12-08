use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

use crate::eval_digest;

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

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ViewportMetrics {
    pub width: u32,
    pub height: u32,
    pub scroll_x: i32,
    pub scroll_y: i32,
    pub scroll_width: u32,
    pub scroll_height: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
#[expect(clippy::struct_excessive_bools, reason = "wire fields are independent observations or options")]
pub struct ObserveRequest {
    pub include_text: bool,
    pub include_a11y: bool,
    pub include_screenshot: bool,
    pub annotate_screenshot: bool,
    pub diag_cursor: Option<u64>,
    pub max_text_bytes: usize,
    pub max_a11y_nodes: usize,
    pub max_screenshot_bytes: usize,
}

impl Default for ObserveRequest {
    fn default() -> Self {
        Self {
            include_text: true,
            include_a11y: true,
            include_screenshot: false,
            annotate_screenshot: false,
            diag_cursor: None,
            max_text_bytes: 32_768,
            max_a11y_nodes: 250,
            max_screenshot_bytes: 1_048_576,
        }
    }
}

impl ObserveRequest {
    #[must_use]
    pub fn bounded(self) -> Self {
        Self {
            max_text_bytes: self.max_text_bytes.min(256_000),
            max_a11y_nodes: self.max_a11y_nodes.min(1_000),
            max_screenshot_bytes: self.max_screenshot_bytes.min(4_194_304),
            annotate_screenshot: self.include_screenshot && self.annotate_screenshot,
            ..self
        }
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
    pub parent_index: Option<usize>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiagnosticsBatch {
    pub console: Vec<ConsoleEntry>,
    pub page_errors: Vec<PageError>,
    pub network: Vec<NetworkEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsoleEntry {
    pub seq: u64,
    pub level: String,
    pub text: String,
    pub timestamp_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PageError {
    pub seq: u64,
    pub message: String,
    pub source: String,
    pub timestamp_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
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

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(try_from = "ScreenshotWire")]
pub struct ScreenshotArtifact {
    pub mime_type: String,
    pub width: u32,
    pub height: u32,
    #[serde(with = "base64_bytes")]
    pub png_bytes: Vec<u8>,
    pub blake3_hex: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ScreenshotWire {
    mime_type: String,
    width: u32,
    height: u32,
    #[serde(with = "base64_bytes")]
    png_bytes: Vec<u8>,
    blake3_hex: String,
}

impl TryFrom<ScreenshotWire> for ScreenshotArtifact {
    type Error = BrowserError;

    fn try_from(wire: ScreenshotWire) -> Result<Self, BrowserError> {
        let screenshot = Self::from_png(wire.png_bytes, 4_194_304)?;
        if screenshot.mime_type == wire.mime_type
            && screenshot.width == wire.width
            && screenshot.height == wire.height
            && screenshot.blake3_hex == wire.blake3_hex
        {
            Ok(screenshot)
        } else {
            Err(BrowserError::Protocol("PNG screenshot metadata does not match its bytes".into()))
        }
    }
}

impl ScreenshotArtifact {
    /// # Errors
    /// Returns an error if the payload exceeds its budget or does not contain a valid PNG.
    pub fn from_png(png_bytes: Vec<u8>, max_bytes: usize) -> Result<Self, BrowserError> {
        if png_bytes.len() > max_bytes {
            return Err(BrowserError::PayloadTooLarge);
        }
        let invalid = |_| BrowserError::Protocol("invalid PNG screenshot".into());
        let decoder = png::Decoder::new(std::io::Cursor::new(&png_bytes));
        let mut reader = decoder.read_info().map_err(invalid)?;
        let (width, height) = reader.info().size();
        if width > 8192 || height > 8192 {
            return Err(BrowserError::PayloadTooLarge);
        }
        let output_size = reader
            .output_buffer_size()
            .filter(|size| *size <= 128 * 1024 * 1024)
            .ok_or(BrowserError::PayloadTooLarge)?;
        reader.next_frame(&mut vec![0; output_size]).map_err(invalid)?;
        reader.finish().map_err(invalid)?;
        Ok(Self {
            mime_type: "image/png".into(),
            width,
            height,
            blake3_hex: blake3::hash(&png_bytes).to_hex().to_string(),
            png_bytes,
        })
    }
}

mod base64_bytes {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use serde::{Deserialize, Deserializer, Serializer, de::Error as _};

    pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&STANDARD.encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        let encoded = String::deserialize(deserializer)?;
        if encoded.len() > 4_194_304_usize.div_ceil(3) * 4 {
            return Err(D::Error::custom("PNG screenshot exceeds its size limit"));
        }
        STANDARD.decode(encoded).map_err(D::Error::custom)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PageView {
    pub handle: BrowserHandle,
    pub url: String,
    pub title: String,
    pub epoch: u64,
    pub viewport: ViewportMetrics,
    pub text: Option<String>,
    pub text_truncated: bool,
    pub a11y: Vec<A11yNode>,
    pub a11y_truncated: bool,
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

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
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

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum HandoffState {
    Active,
    WaitingForHuman {
        handoff_id: String,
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

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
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
    fn screenshot_wire_rejects_invalid_png_and_mismatched_metadata() {
        use base64::{Engine as _, engine::general_purpose::STANDARD};
        let encoded = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAIAAACQd1PeAAAADElEQVR4nGP4//8/AAX+Av4N70a4AAAAAElFTkSuQmCC";
        let artifact = ScreenshotArtifact::from_png(STANDARD.decode(encoded).unwrap(), 100).unwrap();
        let mut wire = serde_json::to_value(artifact).unwrap();
        assert!(serde_json::from_value::<ScreenshotArtifact>(wire.clone()).is_ok());
        wire["width"] = serde_json::json!(2);
        assert!(serde_json::from_value::<ScreenshotArtifact>(wire.clone()).is_err());
        wire["png_bytes"] = serde_json::json!("bm90IGFuIGltYWdl");
        assert!(serde_json::from_value::<ScreenshotArtifact>(wire).is_err());
    }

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
        let observe = ObserveRequest {
            annotate_screenshot: true,
            ..ObserveRequest::default()
        };
        assert!(!observe.bounded().annotate_screenshot);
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
