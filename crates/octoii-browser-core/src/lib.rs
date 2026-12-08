//! Runtime-independent browser contracts and policy.

mod a11y;
mod audit;
mod cdp_policy;
pub mod credential;
mod hooks;
mod model;
mod origin;
mod privileged;
mod sanitize;
mod screenshot;

use std::{future::Future, pin::Pin};

pub use a11y::{A11yCandidate, CompactTree, compress_a11y, render_compact};
pub use audit::*;
pub use cdp_policy::CdpMethodPolicy;
pub use credential::*;
pub use hooks::*;
pub use model::*;
pub use origin::{OriginMode, OriginPattern, OriginPolicy};
pub use privileged::*;
pub use sanitize::{Sanitizer, eval_digest};
pub use screenshot::{ScreenshotArtifact, ScreenshotFormat, ScreenshotMode, ScreenshotRequest};

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

pub trait BrowserBackend: Send + Sync {
    fn location(&self) -> BrowserLocation;
    fn open(&self, request: OpenRequest) -> BoxFuture<'_, Result<BrowserHandle, BrowserError>>;
    fn observe(&self, handle: &BrowserHandle, request: ObserveRequest) -> BoxFuture<'_, Result<PageView, BrowserError>>;
    fn act(&self, handle: &BrowserHandle, action: BrowserAction) -> BoxFuture<'_, Result<ActionResult, BrowserError>>;
    fn request_handoff(&self, handle: &BrowserHandle, request: HandoffRequest) -> BoxFuture<'_, Result<HandoffState, BrowserError>>;
    fn wait_handoff(&self, handle: &BrowserHandle, handoff_id: &str) -> BoxFuture<'_, Result<HandoffState, BrowserError>>;
    fn close(&self, handle: &BrowserHandle) -> BoxFuture<'_, Result<(), BrowserError>>;
    fn list<'a>(&'a self, owner_session: Option<&'a str>) -> BoxFuture<'a, Result<Vec<BrowserHandle>, BrowserError>>;
}
