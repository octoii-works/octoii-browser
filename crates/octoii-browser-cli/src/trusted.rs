use std::{
    io,
    path::PathBuf,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use octoii_browser_bridge::{ControlEvent, ControlHandler, ControlOutput, ControlReply, ControlRequest, ControlSubscription};
use octoii_browser_cdp::{HostBackend, webauthn::PasskeyVault};
use octoii_browser_core::{BoxFuture, BrowserError, BrowserHandle, HandoffState, ScreenshotArtifact};
use serde_json::json;
use tokio::{
    io::{AsyncRead, ReadBuf, Stdin},
    sync::{broadcast, oneshot},
};

pub(crate) struct ObservedStdin {
    input: Stdin,
    eof: Option<oneshot::Sender<()>>,
}

impl ObservedStdin {
    pub(crate) fn new() -> (Self, oneshot::Receiver<()>) {
        let (eof, closed) = oneshot::channel();
        (
            Self {
                input: tokio::io::stdin(),
                eof: Some(eof),
            },
            closed,
        )
    }
}

impl AsyncRead for ObservedStdin {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buffer: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let remaining = buffer.remaining();
        let result = Pin::new(&mut self.input).poll_read(cx, buffer);
        if matches!(result, Poll::Ready(Ok(())))
            && remaining != 0
            && buffer.remaining() == remaining
            && let Some(eof) = self.eof.take()
        {
            let _ = eof.send(());
        }
        result
    }
}

pub(crate) struct HostControl {
    pub(crate) host: Arc<HostBackend>,
    pub(crate) vault: Box<dyn PasskeyVault>,
}

impl HostControl {
    #[cfg(target_os = "macos")]
    pub(crate) fn new(host: Arc<HostBackend>) -> Self {
        Self {
            host,
            vault: Box::new(octoii_browser_cdp::webauthn::KeychainPasskeyVault::default()),
        }
    }

    #[cfg(not(target_os = "macos"))]
    pub(crate) fn new(host: Arc<HostBackend>) -> Self {
        Self {
            host,
            vault: Box::new(UnavailableVault),
        }
    }
}

#[cfg(not(target_os = "macos"))]
struct UnavailableVault;

#[cfg(not(target_os = "macos"))]
impl PasskeyVault for UnavailableVault {
    fn store_key(&self, _: octoii_browser_core::PasskeyRecordMeta, _: zeroize::Zeroizing<Vec<u8>>) -> Result<(), BrowserError> {
        Err(missing_vault())
    }
    fn load_key(&self, _: &str) -> Result<zeroize::Zeroizing<Vec<u8>>, BrowserError> {
        Err(missing_vault())
    }
    fn increment_sign_count(&self, _: &str, _: u32) -> Result<(), BrowserError> {
        Err(missing_vault())
    }
    fn list_meta(&self) -> Result<Vec<octoii_browser_core::PasskeyRecordMeta>, BrowserError> {
        Err(missing_vault())
    }
    fn revoke(&self, _: &str) -> Result<(), BrowserError> {
        Err(missing_vault())
    }
}

#[cfg(not(target_os = "macos"))]
fn missing_vault() -> BrowserError {
    BrowserError::BackendUnavailable("no platform passkey vault is configured".into())
}

enum Events {
    Handoffs(broadcast::Receiver<(BrowserHandle, HandoffState)>),
    Screen(broadcast::Receiver<ScreenshotArtifact>),
}

impl ControlSubscription for Events {
    fn next(&mut self) -> BoxFuture<'_, Option<ControlEvent>> {
        Box::pin(async move {
            match self {
                Self::Handoffs(receiver) => receive(receiver)
                    .await
                    .map(|(handle, state)| ControlEvent::HandoffStateChanged { handle, state }),
                Self::Screen(receiver) => receive(receiver).await.map(|frame| ControlEvent::ScreencastFrame { frame }),
            }
        })
    }
}

async fn receive<T: Clone>(receiver: &mut broadcast::Receiver<T>) -> Option<T> {
    loop {
        match receiver.recv().await {
            Ok(value) => return Some(value),
            Err(broadcast::error::RecvError::Lagged(_)) => {}
            Err(broadcast::error::RecvError::Closed) => return None,
        }
    }
}

impl ControlHandler for HostControl {
    fn execute(&self, request: ControlRequest) -> BoxFuture<'_, ControlReply> {
        Box::pin(async move {
            let host = &self.host;
            let result = match request {
                ControlRequest::SecretFill(request) => {
                    host.secret_fill(request).await?;
                    serde_json::Value::Null
                }
                ControlRequest::ScreencastStart {
                    handle,
                    handoff_id,
                    config,
                } => {
                    let receiver = host.start_screencast(&handle, &handoff_id, config).await?;
                    return Ok(ControlOutput::Subscribe(Box::new(Events::Screen(receiver))));
                }
                ControlRequest::ScreencastInput { handle, handoff_id, event } => {
                    host.screencast_input(&handle, &handoff_id, event).await?;
                    serde_json::Value::Null
                }
                ControlRequest::ScreencastStop { handle, handoff_id } => {
                    host.stop_screencast(&handle, &handoff_id).await?;
                    serde_json::Value::Null
                }
                ControlRequest::SubscribeHandoffs => {
                    return Ok(ControlOutput::Subscribe(Box::new(Events::Handoffs(host.subscribe_handoffs()))));
                }
                ControlRequest::ResolveHandoff {
                    handle,
                    handoff_id,
                    resolution,
                } => {
                    json!(host.resolve_handoff(&handle, &handoff_id, resolution).await?)
                }
                ControlRequest::PasskeyList => json!({"credentials":self.vault.list_meta()?}),
                ControlRequest::PasskeyRevoke { credential_id } => {
                    host.revoke_agent_passkey(self.vault.as_ref(), &credential_id).await?;
                    json!({"revoked":true})
                }
                ControlRequest::PasskeyRegister {
                    handle,
                    approval,
                    label,
                    trigger_ref_id,
                } => {
                    json!(
                        host.register_agent_passkey(self.vault.as_ref(), &handle, approval, &label, &trigger_ref_id)
                            .await?
                    )
                }
                ControlRequest::PasskeyAssert {
                    handle,
                    approval,
                    trigger_ref_id,
                } => {
                    json!(
                        host.assert_agent_passkey(self.vault.as_ref(), &handle, approval, &trigger_ref_id)
                            .await?
                    )
                }
                ControlRequest::CloseSessionTabs { owner_session } => json!({"closed":host.close_session_tabs(&owner_session).await?}),
            };
            Ok(ControlOutput::Reply(result))
        })
    }

    fn shutdown(&self) -> BoxFuture<'_, ()> {
        Box::pin(self.host.shutdown())
    }
}

pub(crate) async fn fill_from_stdin(socket: PathBuf) -> crate::CliResult<()> {
    use tokio::io::AsyncReadExt as _;
    const LIMIT: usize = octoii_browser_bridge::CONTROL_MAX_FRAME;
    let mut source = zeroize::Zeroizing::new(Vec::new());
    tokio::io::stdin().take(u64::try_from(LIMIT + 1)?).read_to_end(&mut source).await?;
    if source.len() > LIMIT {
        return Err(BrowserError::PayloadTooLarge.into());
    }
    let _: octoii_browser_core::SecretFillRequest =
        serde_json::from_slice(&source).map_err(|_| BrowserError::Protocol("stdin must contain a JSON secret fill request".into()))?;
    let mut request = zeroize::Zeroizing::new(b"{\"method\":\"secret_fill\",\"params\":".to_vec());
    request.extend_from_slice(&source);
    request.push(b'}');
    let response = octoii_browser_bridge::ControlClient::new(socket).request(&request).await?;
    if response["ok"] == true {
        crate::print(json!({"ok":true}), true)
    } else {
        let code = serde_json::from_value::<octoii_browser_core::AuditErrorCode>(response["error"]["code"].clone())
            .ok()
            .and_then(|code| serde_json::to_value(code).ok());
        let code = code.as_ref().and_then(serde_json::Value::as_str).unwrap_or("control_failed");
        Err(BrowserError::Protocol(format!("secret fill rejected ({code})")).into())
    }
}
