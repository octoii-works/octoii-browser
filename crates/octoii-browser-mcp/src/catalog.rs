use base64::{Engine as _, engine::general_purpose::STANDARD};
use octoii_browser_core::{
    BrowserAction, BrowserBackend, BrowserError, BrowserHandle, BrowserLocation, HandoffReason, HandoffRequest, ObserveRequest,
    OpenRequest, PageView, Sanitizer, Viewport,
};
use schemars::{JsonSchema, schema_for};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};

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
struct Open {
    url: String,
    location: Option<BrowserLocation>,
    viewport: Option<Viewport>,
    label: Option<String>,
    idle_ttl_secs: Option<u64>,
    owner_session: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct Observe {
    handle: BrowserHandle,
    #[serde(default)]
    request: ObserveRequest,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct Act {
    handle: BrowserHandle,
    action: BrowserAction,
}

#[derive(Deserialize, JsonSchema)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
enum Handoff {
    Begin { handle: BrowserHandle, request: HandoffRequest },
    Wait { handle: BrowserHandle, handoff_id: String },
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct Close {
    handle: BrowserHandle,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct List {
    owner_session: Option<String>,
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

    fn definition(self) -> Value {
        let (description, schema) = match self {
            Self::Open => ("Open a permitted URL and return a browser handle.", schema_for!(Open)),
            Self::Observe => (
                "Read page text, compressed accessibility, viewport and diagnostics. A PNG can include element reference labels.",
                schema_for!(Observe),
            ),
            Self::Act => (
                "Apply a browser action or wait for a condition. Host Eval requires a script digest approved by the operator.",
                schema_for!(Act),
            ),
            Self::Handoff => (
                "Pause for human login, verification, payment or other assistance, or wait for a pending handoff.",
                schema_for!(Handoff),
            ),
            Self::Close => ("Close an agent-owned tab or return a borrowed tab.", schema_for!(Close)),
            Self::List => ("List the tabs visible to this backend.", schema_for!(List)),
        };
        let mut schema = schema.to_value();
        schema["type"] = json!("object");
        json!({"name":self.name(),"description":description,"inputSchema":schema})
    }
}

pub(crate) fn catalog() -> Vec<Value> {
    Tool::ALL.into_iter().map(Tool::definition).collect()
}

pub(crate) async fn call(backend: &dyn BrowserBackend, params: Value) -> Result<Value, &'static str> {
    let ToolCall { name, arguments } = decode(params)?;
    let tool = Tool::ALL
        .into_iter()
        .find(|tool| tool.name() == name)
        .ok_or("Unknown browser tool")?;
    let output = match tool {
        Tool::Open => {
            let Open {
                url,
                location,
                viewport,
                label,
                idle_ttl_secs,
                owner_session,
            } = decode(arguments)?;
            let location = location.unwrap_or_else(|| backend.location());
            if location == backend.location() {
                backend
                    .open(OpenRequest {
                        url,
                        location,
                        viewport,
                        label,
                        idle_ttl_secs,
                        owner_session,
                    })
                    .await
                    .and_then(text)
            } else {
                Err(BrowserError::PolicyDenied(
                    "requested backend is not available in this MCP session".into(),
                ))
            }
        }
        Tool::Observe => {
            let Observe { handle, request } = decode(arguments)?;
            backend.observe(&handle, request.bounded()).await.and_then(observation)
        }
        Tool::Act => {
            let Act { handle, action } = decode(arguments)?;
            match action.validate() {
                Ok(()) => backend.act(&handle, action).await.and_then(text),
                Err(error) => Err(error),
            }
        }
        Tool::Handoff => match decode(arguments)? {
            Handoff::Begin { handle, request } => backend.request_handoff(&handle, request).await.and_then(text),
            Handoff::Wait { handle, handoff_id } => backend.wait_handoff(&handle, &handoff_id).await.and_then(text),
        },
        Tool::Close => {
            let Close { handle } = decode(arguments)?;
            backend.close(&handle).await.and_then(|()| text(json!({"closed":true})))
        }
        Tool::List => {
            let List { owner_session } = decode(arguments)?;
            backend
                .list(owner_session.as_deref())
                .await
                .and_then(|handles| text(json!({"handles":handles})))
        }
    };
    Ok(output.unwrap_or_else(|error| tool_error(&error)))
}

fn decode<T: DeserializeOwned>(value: Value) -> Result<T, &'static str> {
    serde_json::from_value(value).map_err(|_| "Invalid browser tool parameters")
}

fn text(value: impl Serialize) -> Result<Value, BrowserError> {
    let structured = serde_json::to_value(value).map_err(|_| format_error())?;
    Ok(text_value(structured))
}

fn text_value(structured: Value) -> Value {
    let mut response = json!({
        "content":[{"type":"text","text":structured.to_string()}],
        "isError":false,
    });
    response["structuredContent"] = structured;
    response
}

fn observation(mut page: PageView) -> Result<Value, BrowserError> {
    let screenshot = page.screenshot.take();
    let mut value = serde_json::to_value(page).map_err(|_| format_error())?;
    if let Some(screenshot) = screenshot {
        value["screenshot"] = json!({
            "mime_type":screenshot.mime_type,"width":screenshot.width,"height":screenshot.height,
            "blake3_hex":screenshot.blake3_hex,
        });
        let mut output = text_value(value);
        let content = output["content"].as_array_mut().ok_or_else(format_error)?;
        content.push(json!({"type":"image","data":STANDARD.encode(screenshot.image_bytes),"mimeType":screenshot.mime_type}));
        Ok(output)
    } else {
        Ok(text_value(value))
    }
}

fn tool_error(error: &BrowserError) -> Value {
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
    let mut response = text_value(payload);
    response["isError"] = json!(true);
    response
}

fn format_error() -> BrowserError {
    BrowserError::Protocol("could not format MCP tool response".into())
}
