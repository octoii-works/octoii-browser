use std::{
    path::{Path, PathBuf},
    time::Duration,
};

use octoii_browser_core::{
    ActionResult, BoxFuture, BrowserAction, BrowserBackend, BrowserError, BrowserHandle, BrowserLocation, HandoffRequest, HandoffState,
    ObserveRequest, OpenRequest, PageView,
};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::json;
use tokio::time::timeout;

use crate::{
    lease::MAX_HANDOFF_SECS,
    protocol::{BridgeFrame, BridgeMethod, HandleParams, HandleRequest, WaitParams, decode, encode, read_frame, write_frame},
    socket,
};

const TIMEOUT: Duration = Duration::from_secs(45);

#[derive(Debug, Clone)]
pub struct BridgeClient {
    path: PathBuf,
}

impl BridgeClient {
    #[must_use]
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    async fn request<T: DeserializeOwned>(&self, method: BridgeMethod, params: impl Serialize) -> Result<T, BrowserError> {
        let duration = if method == BridgeMethod::HandoffWait {
            Duration::from_secs(MAX_HANDOFF_SECS + 5)
        } else {
            TIMEOUT
        };
        let params = encode(params)?;
        timeout(duration, async {
            let mut stream = socket::connect(&self.path).await?;
            write_frame(
                &mut stream,
                &BridgeFrame::Request { id: 1, method, params },
                crate::CONTROL_MAX_FRAME,
            )
            .await?;
            let response = read_frame(&mut stream, crate::CONTROL_MAX_FRAME).await?.ok_or_else(disconnected)?;
            decode(response.into_result(1)?)
        })
        .await
        .map_err(|_| BrowserError::Timeout)?
    }

    /// # Errors
    /// Returns an error if no authenticated daemon accepts connections.
    pub async fn ready(&self) -> Result<(), BrowserError> {
        let _: Vec<BrowserHandle> = self.request(BridgeMethod::List, json!({})).await?;
        Ok(())
    }
}

fn disconnected() -> BrowserError {
    BrowserError::BackendUnavailable("native messaging bridge disconnected".into())
}

impl BrowserBackend for BridgeClient {
    fn location(&self) -> BrowserLocation {
        BrowserLocation::UserBrowser
    }

    fn open(&self, request: OpenRequest) -> BoxFuture<'_, Result<BrowserHandle, BrowserError>> {
        Box::pin(self.request(BridgeMethod::Open, request))
    }

    fn observe(&self, handle: &BrowserHandle, request: ObserveRequest) -> BoxFuture<'_, Result<PageView, BrowserError>> {
        Box::pin(self.request(
            BridgeMethod::Observe,
            HandleRequest {
                handle: handle.clone(),
                request,
            },
        ))
    }

    fn act(&self, handle: &BrowserHandle, request: BrowserAction) -> BoxFuture<'_, Result<ActionResult, BrowserError>> {
        Box::pin(self.request(
            BridgeMethod::Act,
            HandleRequest {
                handle: handle.clone(),
                request,
            },
        ))
    }

    fn request_handoff(&self, handle: &BrowserHandle, request: HandoffRequest) -> BoxFuture<'_, Result<HandoffState, BrowserError>> {
        Box::pin(self.request(
            BridgeMethod::HandoffBegin,
            HandleRequest {
                handle: handle.clone(),
                request,
            },
        ))
    }

    fn wait_handoff(&self, handle: &BrowserHandle, handoff_id: &str) -> BoxFuture<'_, Result<HandoffState, BrowserError>> {
        Box::pin(self.request(
            BridgeMethod::HandoffWait,
            WaitParams {
                handle: handle.clone(),
                handoff_id: handoff_id.into(),
            },
        ))
    }

    fn close(&self, handle: &BrowserHandle) -> BoxFuture<'_, Result<(), BrowserError>> {
        Box::pin(self.request(BridgeMethod::Close, HandleParams { handle: handle.clone() }))
    }

    fn list<'a>(&'a self, owner_session: Option<&'a str>) -> BoxFuture<'a, Result<Vec<BrowserHandle>, BrowserError>> {
        Box::pin(self.request(BridgeMethod::List, json!({"owner_session":owner_session})))
    }
}
