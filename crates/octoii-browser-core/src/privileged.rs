use std::{collections::BTreeSet, fmt};

use serde::{Deserialize, Deserializer, Serialize, de::Error as _};
use zeroize::Zeroizing;

use crate::{BrowserError, BrowserHandle, KeyModifier, MouseButton, SelectOptions};

/// Owned text for the trusted control plane. Its buffer is zeroized on drop.
pub struct SecretText(Zeroizing<String>);

impl SecretText {
    #[must_use]
    pub fn new(value: String) -> Self {
        Self(Zeroizing::new(value))
    }

    /// Borrow the plaintext at the point where it is sent to the browser.
    #[must_use]
    pub fn expose_secret(&self) -> &str {
        self.0.as_str()
    }
}

impl fmt::Debug for SecretText {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("[REDACTED]")
    }
}

impl<'de> Deserialize<'de> for SecretText {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)
            .map(Self::new)
            .map_err(|_| D::Error::custom("secret text must be a string"))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FormKind {
    Login,
    TwoFactor,
    Passkey,
    Identity,
    Payment,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FormControlKind {
    Text,
    Select,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FormFieldSlot {
    pub ref_id: String,
    pub control: FormControlKind,
    pub input_type: String,
    pub autocomplete: Vec<String>,
    pub name_hint: String,
    pub label: String,
    pub autofilled: bool,
    pub has_value: bool,
    pub sensitive: bool,
    pub options: Option<SelectOptions>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FormSlot {
    pub kind: FormKind,
    pub action_origin: Option<String>,
    pub fields: Vec<FormFieldSlot>,
    pub submit_ref_id: Option<String>,
    pub webauthn_trigger_ref_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FormInspection {
    pub origin: String,
    pub forms: Vec<FormSlot>,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum SecretField {
    Text {
        ref_id: String,
        value: SecretText,
        #[serde(default)]
        clear_first: bool,
    },
    Select {
        ref_id: String,
        values: Vec<SecretText>,
    },
}

#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum SecretFillOperation {
    InjectAndSubmit {
        fields: Vec<SecretField>,
        submit_ref_id: Option<String>,
    },
    SubmitAutofilled {
        submit_ref_id: String,
    },
}

impl SecretFillOperation {
    /// Check whether metadata contains any nonempty plaintext from this operation.
    #[must_use]
    pub fn contains_secret_in(&self, text: &str) -> bool {
        let contains = |value: &SecretText| {
            let secret = value.expose_secret();
            !secret.is_empty() && text.contains(secret)
        };
        match self {
            Self::InjectAndSubmit { fields, .. } => fields.iter().any(|field| match field {
                SecretField::Text { value, .. } => contains(value),
                SecretField::Select { values, .. } => values.iter().any(contains),
            }),
            Self::SubmitAutofilled { .. } => false,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretFillRequest {
    pub handle: BrowserHandle,
    pub handoff_id: String,
    pub approval_id: String,
    pub expires_at_ms: Option<u64>,
    pub operation: SecretFillOperation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "format", rename_all = "snake_case", deny_unknown_fields)]
pub enum ScreencastFormat {
    Jpeg { quality: u8 },
    Png,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScreencastConfig {
    pub format: ScreencastFormat,
    pub max_width: u32,
    pub max_height: u32,
    pub every_nth_frame: u8,
}

impl ScreencastConfig {
    /// Maximum image bytes after decoding a frame's base64 payload.
    pub const MAX_FRAME_BYTES: usize = 2 * 1024 * 1024;
    pub const FRAME_QUEUE_CAPACITY: usize = 4;

    /// # Errors
    /// Returns a policy error for unsupported dimensions, cadence, or JPEG quality.
    pub fn validate(self) -> Result<(), BrowserError> {
        if !(1..=1920).contains(&self.max_width) || !(1..=1920).contains(&self.max_height) || self.every_nth_frame == 0 {
            return Err(BrowserError::PolicyDenied(
                "screencast dimensions or frame interval out of range".into(),
            ));
        }
        if let ScreencastFormat::Jpeg { quality } = self.format
            && !(30..=90).contains(&quality)
        {
            return Err(BrowserError::PolicyDenied("screencast JPEG quality out of range".into()));
        }
        Ok(())
    }
}

#[derive(Debug, Deserialize)]
#[serde(tag = "kind", content = "data", rename_all = "snake_case", deny_unknown_fields)]
pub enum HumanInputEvent {
    MouseMove { x: f64, y: f64 },
    MouseDown { x: f64, y: f64, button: MouseButton },
    MouseUp { x: f64, y: f64, button: MouseButton },
    Wheel { x: f64, y: f64, delta_x: f64, delta_y: f64 },
    Key { key: String, modifiers: BTreeSet<KeyModifier> },
    InsertText(SecretText),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PasskeyRecordMeta {
    pub credential_id_b64url: String,
    pub rp_id: String,
    pub user_handle_b64url: String,
    pub label: String,
    pub created_at_ms: u64,
    pub sign_count: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasskeyVaultMode {
    Platform,
    External,
    None,
}

impl Default for PasskeyVaultMode {
    fn default() -> Self {
        if cfg!(target_os = "macos") { Self::Platform } else { Self::None }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalPasskeyMaterial {
    pub meta: PasskeyRecordMeta,
    pub private_key_pkcs8_b64: SecretText,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PasskeyApproval {
    pub approval_id: String,
    pub rp_id: String,
    pub credential_id_b64url: String,
    pub expires_at_ms: u64,
}

impl fmt::Debug for PasskeyApproval {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PasskeyApproval")
            .field("rp_id", &self.rp_id)
            .field("credential_id_b64url", &self.credential_id_b64url)
            .field("expires_at_ms", &self.expires_at_ms)
            .finish_non_exhaustive()
    }
}

impl PasskeyApproval {
    /// Check the time window and exact relying party. The backend consumes the approval once.
    ///
    /// # Errors
    /// Returns an error for a missing or expired approval ID or a mismatched relying party.
    pub fn validate(&self, rp_id: &str, now_ms: u64) -> Result<(), BrowserError> {
        if self.approval_id.is_empty() || self.expires_at_ms <= now_ms {
            return Err(BrowserError::ApprovalExpiredOrReplayed);
        }
        if self.rp_id.is_empty() || self.rp_id != rp_id {
            return Err(BrowserError::OriginOrRpMismatch);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_inputs_deserialize_with_redacted_debug() {
        let secret = serde_json::from_str::<SecretText>(r#""canary-secret""#).unwrap();
        assert_eq!(secret.expose_secret(), "canary-secret");
        assert_eq!(format!("{secret:?}"), "[REDACTED]");
        assert!(
            !serde_json::from_str::<SecretText>("123456")
                .unwrap_err()
                .to_string()
                .contains("123456")
        );

        let operation = serde_json::from_str::<SecretFillOperation>(
            r#"{"kind":"inject_and_submit","fields":[{"kind":"text","ref_id":"e1-1","value":"canary-secret"},{"kind":"select","ref_id":"e1-2","values":["","canary-option"]}]}"#,
        )
        .unwrap();
        assert!(!format!("{operation:?}").contains("canary-secret"));
        assert!(!format!("{operation:?}").contains("canary-option"));
        assert!(operation.contains_secret_in("before canary-secret after"));
        assert!(operation.contains_secret_in("before canary-option after"));
        assert!(!operation.contains_secret_in("unrelated"));
        let SecretFillOperation::InjectAndSubmit { fields, submit_ref_id } = operation else {
            panic!("expected credential injection");
        };
        assert!(matches!(&fields[0], SecretField::Text { value, clear_first: false, .. } if value.expose_secret() == "canary-secret"));
        assert!(matches!(&fields[1], SecretField::Select { values, .. } if values[1].expose_secret() == "canary-option"));
        assert!(submit_ref_id.is_none());

        let event = serde_json::from_str::<HumanInputEvent>(r#"{"kind":"insert_text","data":"canary-secret"}"#).unwrap();
        assert_eq!(format!("{event:?}"), "InsertText([REDACTED])");
    }

    #[test]
    fn screencast_and_passkey_approval_enforce_bounds() {
        let config = ScreencastConfig {
            format: ScreencastFormat::Jpeg { quality: 90 },
            max_width: 1920,
            max_height: 1,
            every_nth_frame: 1,
        };
        assert!(config.validate().is_ok());
        for invalid in [
            ScreencastConfig { max_width: 1921, ..config },
            ScreencastConfig { max_height: 0, ..config },
            ScreencastConfig {
                every_nth_frame: 0,
                ..config
            },
            ScreencastConfig {
                format: ScreencastFormat::Jpeg { quality: 29 },
                ..config
            },
        ] {
            assert!(matches!(invalid.validate(), Err(BrowserError::PolicyDenied(_))));
        }

        let approval = PasskeyApproval {
            approval_id: "canary-approval".into(),
            rp_id: "example.test".into(),
            credential_id_b64url: "YQ".into(),
            expires_at_ms: 5,
        };
        assert!(approval.validate("example.test", 4).is_ok());
        assert!(matches!(
            approval.validate("sub.example.test", 4),
            Err(BrowserError::OriginOrRpMismatch)
        ));
        assert!(matches!(
            approval.validate("example.test", 5),
            Err(BrowserError::ApprovalExpiredOrReplayed)
        ));
        assert!(!format!("{approval:?}").contains("canary-approval"));
    }
}
