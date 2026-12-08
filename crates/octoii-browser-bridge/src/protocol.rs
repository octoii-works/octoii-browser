use octoii_browser_core::{BrowserError, BrowserHandle, HandoffResolution, HandoffState};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const EXTENSION_MAX_FRAME: usize = 1_048_576;
pub const BRIDGE_MAX_FRAME: usize = 8_388_608;
pub const PROTOCOL_VERSION: u16 = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BridgeMethod {
    Open,
    Observe,
    Act,
    #[serde(rename = "handoff.begin")]
    HandoffBegin,
    #[serde(rename = "handoff.wait")]
    HandoffWait,
    Close,
    Release,
    List,
    #[serde(rename = "validate.url")]
    ValidateUrl,
    #[serde(rename = "cdp.call")]
    CdpCall,
    #[serde(rename = "handoff.remote_attach")]
    HandoffRemoteAttach,
    #[serde(rename = "handoff.remote_detach")]
    HandoffRemoteDetach,
    #[serde(rename = "handoff.remote_call")]
    HandoffRemoteCall,
    #[serde(rename = "handoff.resolve")]
    HandoffResolve,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum BridgeFrame {
    Request {
        id: u64,
        method: BridgeMethod,
        params: Value,
    },
    Response {
        id: u64,
        ok: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        result: Option<Value>,
        #[serde(skip_serializing_if = "Option::is_none")]
        error: Option<BrowserError>,
    },
    Event {
        event: BridgeEvent,
    },
}

impl BridgeFrame {
    pub(crate) fn reply(id: u64, outcome: Result<Value, BrowserError>) -> Self {
        match outcome {
            Ok(result) => Self::Response {
                id,
                ok: true,
                result: Some(result),
                error: None,
            },
            Err(error) => Self::Response {
                id,
                ok: false,
                result: None,
                error: Some(error),
            },
        }
    }

    pub(crate) fn into_result(self, expected: u64) -> Result<Value, BrowserError> {
        match self {
            Self::Response {
                id,
                ok: true,
                result,
                error: None,
            } if id == expected => Ok(result.unwrap_or_default()),
            Self::Response {
                id,
                ok: false,
                result: None,
                error: Some(error),
            } if id == expected => Err(error),
            _ => Err(BrowserError::Protocol("invalid bridge response".into())),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum BridgeEvent {
    ExtensionHello {
        version: u16,
        allowed_origins: Vec<String>,
    },
    PolicyChanged {
        allowed_origins: Vec<String>,
    },
    TabLent {
        tab_id: i64,
        url: String,
    },
    TabReclaimed {
        tab_id: i64,
    },
    TabClosed {
        tab_id: i64,
    },
    TabNavigated {
        tab_id: i64,
        url: String,
    },
    HandoffResolved {
        tab_id: i64,
        handoff_id: String,
        resolution: HandoffResolution,
        url: Option<String>,
    },
    CiteSelected {
        tab_id: i64,
        selection: Selection,
    },
    CdpEvent {
        tab_id: i64,
        method: String,
        params: Value,
    },
    TabAdopted {
        tab_id: i64,
        opener_id: i64,
        url: String,
        group_id: i64,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Selection {
    pub selector: String,
    pub tag_name: String,
    pub text: String,
    pub bounds: [f64; 4],
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HandleParams {
    pub(crate) handle: BrowserHandle,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HandleRequest<T> {
    pub(crate) handle: BrowserHandle,
    pub(crate) request: T,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WaitParams {
    pub(crate) handle: BrowserHandle,
    pub(crate) handoff_id: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TabParams {
    pub(crate) tab_id: i64,
}

#[derive(Debug, Serialize)]
pub(crate) struct NativeOpen {
    pub(crate) request: octoii_browser_core::OpenRequest,
    pub(crate) origin: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OpenedTab {
    pub(crate) tab_id: i64,
    pub(crate) url: String,
    pub(crate) group_id: i64,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BeginParams {
    pub(crate) tab_id: i64,
    pub(crate) state: HandoffState,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "scope", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum ValidateParams {
    Granted { url: String },
    Lending { url: String },
    Tab { tab_id: i64, url: String },
}

/// # Errors
/// Returns an error for a partial, invalid or oversized frame.
pub async fn read_frame(reader: &mut (impl AsyncRead + Unpin), max: usize) -> Result<Option<BridgeFrame>, BrowserError> {
    let mut prefix = [0; 4];
    if reader.read(&mut prefix[..1]).await.map_err(|error| io_error(&error))? == 0 {
        return Ok(None);
    }
    reader.read_exact(&mut prefix[1..]).await.map_err(|error| io_error(&error))?;
    let length = u32::from_le_bytes(prefix) as usize;
    if length > max {
        return Err(BrowserError::PayloadTooLarge);
    }
    let mut json = vec![0; length];
    reader.read_exact(&mut json).await.map_err(|error| io_error(&error))?;
    serde_json::from_slice(&json).map(Some).map_err(|_| bad_message())
}

/// # Errors
/// Returns an error if the frame is oversized or cannot be written.
pub async fn write_frame(writer: &mut (impl AsyncWrite + Unpin), frame: &BridgeFrame, max: usize) -> Result<(), BrowserError> {
    let body = serde_json::to_vec(frame).map_err(|_| bad_message())?;
    let length = u32::try_from(body.len()).map_err(|_| BrowserError::PayloadTooLarge)?;
    if body.len() > max {
        return Err(BrowserError::PayloadTooLarge);
    }
    writer.write_all(&length.to_le_bytes()).await.map_err(|error| io_error(&error))?;
    writer.write_all(&body).await.map_err(|error| io_error(&error))?;
    writer.flush().await.map_err(|error| io_error(&error))
}

pub(crate) fn encode(value: impl Serialize) -> Result<Value, BrowserError> {
    serde_json::to_value(value).map_err(|_| bad_message())
}

pub(crate) fn decode<T: DeserializeOwned>(value: Value) -> Result<T, BrowserError> {
    serde_json::from_value(value).map_err(|_| bad_message())
}

pub(crate) fn bad_message() -> BrowserError {
    BrowserError::Protocol("invalid bridge message".into())
}

pub(crate) fn io_error(error: &std::io::Error) -> BrowserError {
    BrowserError::Io(error.kind().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[tokio::test]
    async fn framing_uses_little_endian_and_rejects_oversize_before_reading_body() {
        let frame = BridgeFrame::Request {
            id: 1,
            method: BridgeMethod::List,
            params: json!({}),
        };
        let mut bytes = Vec::new();
        write_frame(&mut bytes, &frame, EXTENSION_MAX_FRAME).await.unwrap();
        assert_eq!(u32::from_le_bytes(bytes[..4].try_into().unwrap()) as usize, bytes.len() - 4);
        assert!(matches!(
            read_frame(&mut bytes.as_slice(), EXTENSION_MAX_FRAME).await.unwrap(),
            Some(BridgeFrame::Request { id: 1, .. })
        ));
        for limit in [EXTENSION_MAX_FRAME, BRIDGE_MAX_FRAME] {
            let over = u32::try_from(limit + 1).unwrap().to_le_bytes();
            assert!(matches!(
                read_frame(&mut over.as_slice(), limit).await,
                Err(BrowserError::PayloadTooLarge)
            ));
        }
        assert!(read_frame(&mut &[0_u8; 2][..], EXTENSION_MAX_FRAME).await.is_err());
    }
}
