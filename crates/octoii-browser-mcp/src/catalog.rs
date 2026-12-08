use octoii_browser_core::{BrowserAction, BrowserHandle, BrowserLocation, HandoffRequest, ObserveRequest, Viewport};
use schemars::{JsonSchema, schema_for};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};

use crate::{
    McpServer,
    idempotency::valid_key,
    observation::ObserveOutput,
    response::{Budget, success, tool_error},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ToolCall {
    name: String,
    #[serde(default = "empty_arguments")]
    arguments: Value,
}

fn empty_arguments() -> Value {
    json!({})
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct Open {
    pub(crate) url: String,
    pub(crate) location: Option<BrowserLocation>,
    pub(crate) viewport: Option<Viewport>,
    pub(crate) label: Option<String>,
    pub(crate) idle_ttl_secs: Option<u64>,
    pub(crate) owner_session: Option<String>,
    #[schemars(length(min = 1, max = 128), regex(pattern = r"^[A-Za-z0-9._:-]+$"))]
    pub(crate) idempotency_key: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct Observe {
    pub(crate) handle: BrowserHandle,
    #[serde(default)]
    pub(crate) request: ObserveRequest,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct Act {
    pub(crate) handle: BrowserHandle,
    pub(crate) action: BrowserAction,
    #[schemars(length(min = 1, max = 128), regex(pattern = r"^[A-Za-z0-9._:-]+$"))]
    pub(crate) idempotency_key: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Handoff {
    Begin { handle: BrowserHandle, request: HandoffRequest },
    Wait { handle: BrowserHandle, handoff_id: String },
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct Close {
    handle: BrowserHandle,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct List {
    owner_session: Option<String>,
}

#[derive(JsonSchema, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CloseOutput {
    pub(crate) closed: bool,
}

#[derive(JsonSchema, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ListOutput {
    pub(crate) handles: Vec<BrowserHandle>,
}

#[derive(Debug, Clone, Copy)]
enum Tool {
    Open,
    Observe,
    Act,
    Handoff,
    Close,
    List,
}

impl Tool {
    const ALL: [Self; 6] = [Self::Open, Self::Observe, Self::Act, Self::Handoff, Self::Close, Self::List];

    const fn name(self) -> &'static str {
        match self {
            Self::Open => "browser.open",
            Self::Observe => "browser.observe",
            Self::Act => "browser.act",
            Self::Handoff => "browser.handoff",
            Self::Close => "browser.close",
            Self::List => "browser.list",
        }
    }

    const fn summary(self) -> &'static str {
        match self {
            Self::Open => "Opened the tab.",
            Self::Observe => "Observed the page.",
            Self::Act => "Completed the browser action.",
            Self::Handoff => "Received the handoff state.",
            Self::Close => "Closed or returned the tab.",
            Self::List => "Listed visible tabs.",
        }
    }

    fn definition(self) -> Value {
        let (description, input, output) = match self {
            Self::Open => (
                "Open a permitted URL and return a browser handle.",
                schema_for!(Open),
                schema_for!(BrowserHandle),
            ),
            Self::Observe => (
                "Read a compact page view (default viewport tree, full_page, markdown, html, or minimal), diagnostics, and optional screenshot.",
                schema_for!(Observe),
                schema_for!(ObserveOutput),
            ),
            Self::Act => (
                "Apply a browser action or wait for a condition. Host Eval requires a script digest approved by the operator.",
                schema_for!(Act),
                schema_for!(octoii_browser_core::ActionResult),
            ),
            Self::Handoff => (
                "Pause for human login, verification, payment or other assistance, or wait for a pending handoff.",
                schema_for!(Handoff),
                schema_for!(octoii_browser_core::HandoffState),
            ),
            Self::Close => (
                "Close an agent-owned tab or return a borrowed tab.",
                schema_for!(Close),
                schema_for!(CloseOutput),
            ),
            Self::List => ("List the tabs visible to this backend.", schema_for!(List), schema_for!(ListOutput)),
        };
        let mut input = input.to_value();
        input["type"] = json!("object");
        let mut output = output.to_value();
        output["type"] = json!("object");
        json!({
            "name": self.name(), "description": description, "inputSchema": input, "outputSchema": output,
            "annotations": {
                "readOnlyHint": matches!(self, Self::Observe | Self::List),
                "destructiveHint": matches!(self, Self::Act | Self::Close),
                "idempotentHint": matches!(self, Self::Observe | Self::Close | Self::List),
                "openWorldHint": matches!(self, Self::Open | Self::Observe | Self::Act),
            }
        })
    }
}

pub(crate) fn catalog() -> Vec<Value> {
    Tool::ALL.into_iter().map(Tool::definition).collect()
}

pub(crate) async fn call(server: &McpServer, params: Value, budget: Budget) -> Result<Value, &'static str> {
    let ToolCall { name, arguments } = decode(params)?;
    let tool = Tool::ALL
        .into_iter()
        .find(|tool| tool.name() == name)
        .ok_or("Unknown browser tool")?;
    let summary = tool.summary();
    let output = match tool {
        Tool::Open => {
            let input: Open = decode(arguments)?;
            validate_key(input.idempotency_key.as_deref())?;
            server.open(input).await.and_then(|output| success(summary, output))
        }
        Tool::Observe => server.observe(decode(arguments)?, budget, summary).await,
        Tool::Act => {
            let input: Act = decode(arguments)?;
            validate_key(input.idempotency_key.as_deref())?;
            server.act(input).await.and_then(|output| success(summary, output))
        }
        Tool::Handoff => server.handoff(decode(arguments)?).await.and_then(|output| success(summary, output)),
        Tool::Close => {
            let Close { handle } = decode(arguments)?;
            server.close(&handle).await.and_then(|output| success(summary, output))
        }
        Tool::List => {
            let List { owner_session } = decode(arguments)?;
            server
                .list(owner_session.as_deref())
                .await
                .and_then(|output| success(summary, output))
        }
    };
    Ok(output.unwrap_or_else(|error| tool_error(&error)))
}

fn decode<T: DeserializeOwned>(value: Value) -> Result<T, &'static str> {
    serde_json::from_value(value).map_err(|_| "Invalid browser tool parameters")
}

fn validate_key(key: Option<&str>) -> Result<(), &'static str> {
    if key.is_none_or(valid_key) {
        Ok(())
    } else {
        Err("Invalid idempotency_key")
    }
}
