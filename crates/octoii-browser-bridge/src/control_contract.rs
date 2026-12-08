use octoii_browser_core::{
    BoxFuture, BrowserError, BrowserHandle, HandoffResolution, HandoffState, HumanInputEvent, PasskeyApproval, ScreencastConfig,
    ScreenshotArtifact, SecretFillRequest,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Deserialize)]
#[serde(tag = "method", content = "params", rename_all = "snake_case", deny_unknown_fields)]
pub enum ControlRequest {
    SecretFill(SecretFillRequest),
    ScreencastStart {
        handle: BrowserHandle,
        handoff_id: String,
        config: ScreencastConfig,
    },
    ScreencastInput {
        handle: BrowserHandle,
        handoff_id: String,
        event: HumanInputEvent,
    },
    ScreencastStop {
        handle: BrowserHandle,
        handoff_id: String,
    },
    SubscribeHandoffs,
    CloseSessionTabs {
        owner_session: String,
    },
    ResolveHandoff {
        handle: BrowserHandle,
        handoff_id: String,
        resolution: HandoffResolution,
    },
    PasskeyList,
    PasskeyRevoke {
        credential_id: String,
    },
    PasskeyRegister {
        handle: BrowserHandle,
        approval: PasskeyApproval,
        label: String,
        trigger_ref_id: String,
    },
    PasskeyAssert {
        handle: BrowserHandle,
        approval: Option<PasskeyApproval>,
        trigger_ref_id: String,
    },
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum ControlEvent {
    HandoffStateChanged { handle: BrowserHandle, state: HandoffState },
    ScreencastFrame { frame: ScreenshotArtifact },
}

pub type ControlReply = Result<ControlOutput, BrowserError>;

pub enum ControlOutput {
    Reply(Value),
    Subscribe(Box<dyn ControlSubscription>),
}

impl std::fmt::Debug for ControlOutput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Reply(_) => "ControlReply",
            Self::Subscribe(_) => "ControlSubscription",
        })
    }
}

pub trait ControlSubscription: Send {
    fn next(&mut self) -> BoxFuture<'_, Option<ControlEvent>>;
}

pub trait ControlHandler: Send + Sync {
    fn execute(&self, request: ControlRequest) -> BoxFuture<'_, ControlReply>;
    fn shutdown(&self) -> BoxFuture<'_, ()>;
}
