//! Shared CDP page engine and isolated Chromium backend.
mod actions;
mod approvals;
mod downloads;
mod egress;
mod host;
mod page;
mod pipe;
mod privileged;
mod process;
mod redactions;
mod snapshot;
mod upload;

use octoii_browser_core::BrowserError;
use serde_json::Value;

pub use approvals::ApprovalLedger;
pub use host::quota::{TabQuota, TabSlot};
pub use host::{HostBackend, HostOptions, webauthn};
pub use page::{CdpPage, CdpTransport, PageScope};
pub use privileged::{CONFIRM_FOCUSED, SELECT_FOCUSED, screencast_arguments};
pub use process::{ChromiumSandbox, discover_chromium};
pub use upload::UploadPolicy;

fn string_field<'a>(value: &'a Value, field: &'static str) -> Result<&'a str, BrowserError> {
    value[field]
        .as_str()
        .ok_or_else(|| BrowserError::Protocol(format!("Chromium omitted {field}")))
}
