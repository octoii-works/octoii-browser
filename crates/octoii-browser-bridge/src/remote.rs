use std::{
    fmt,
    future::Future,
    time::{SystemTime, UNIX_EPOCH},
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use octoii_browser_cdp::{
    ApprovalLedger, CONFIRM_FOCUSED, INSPECT_FORMS, SELECT_FOCUSED, SELECT_TRUSTED, SUBMIT_TRUSTED, screencast_arguments,
};
use octoii_browser_core::{
    AuditActionKind, AuditEvent, AuditOrigin, AuditOutcome, HumanInputEvent, ScreencastConfig, ScreencastFormat, ScreenshotArtifact,
    ScreenshotFormat, SecretFillRequest,
};
use tokio::sync::broadcast;
use zeroize::Zeroizing;

use super::{
    Arc, AuditSink, BoxFuture, BridgeMethod, BrowserError, BrowserHandle, CdpMethodPolicy, ControlHandler, HandoffState, HashMap, JoinSet,
    Mutex, Ordering, Session, Value, WaitParams, Weak, json,
};
use crate::{AuditFanout, ControlEvent, ControlOutput, ControlReply, ControlRequest, ControlSubscription, protocol::encode};

pub(super) type Changes = broadcast::Sender<ControlEvent>;

pub(super) struct HandoffBridge {
    approvals: ApprovalLedger,
    screens: Mutex<HashMap<i64, Screen>>,
    changes: Changes,
    audit: AuditFanout,
}

impl fmt::Debug for HandoffBridge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HandoffBridge").finish_non_exhaustive()
    }
}

struct Screen {
    generation: u64,
    handoff_id: String,
    config: ScreencastConfig,
    frames: broadcast::Sender<ControlEvent>,
}

pub(super) struct RemoteControl(pub(super) Arc<Session>);

struct Subscription {
    receiver: broadcast::Receiver<ControlEvent>,
    cleanup: Option<ScreenCleanup>,
}

struct ScreenCleanup {
    session: Weak<Session>,
    tab: i64,
    id: String,
    generation: u64,
}

impl Drop for Subscription {
    fn drop(&mut self) {
        if let Some(cleanup) = self.cleanup.take()
            && let Some(session) = cleanup.session.upgrade()
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            runtime.spawn(async move {
                let Ok(page) = session.page(cleanup.tab) else { return };
                let Ok((_, _, _operation)) = session.operation(page.handle()).await else {
                    return;
                };
                if session.human.generation(cleanup.tab) == Some(cleanup.generation) {
                    let _ = session.stop_remote(cleanup.tab, &cleanup.id).await;
                }
            });
        }
    }
}

impl ControlSubscription for Subscription {
    fn next(&mut self) -> BoxFuture<'_, Option<ControlEvent>> {
        self.receiver.next()
    }
}

impl HandoffBridge {
    pub(super) fn new(audit: AuditFanout) -> Self {
        Self {
            approvals: ApprovalLedger::default(),
            screens: Mutex::default(),
            changes: broadcast::channel(32).0,
            audit,
        }
    }

    pub(super) fn notify(
        &self,
        handle: BrowserHandle,
        state: HandoffState,
        kind: AuditActionKind,
        id: Option<&str>,
        origin: Option<&str>,
        result: &Result<(), BrowserError>,
    ) {
        let origin = origin.or(match &state {
            HandoffState::WaitingForHuman { origin, .. } => Some(origin.as_str()),
            _ => None,
        });
        self.record(&handle, kind, id, origin, result, None);
        let _ = self.changes.send(ControlEvent::HandoffStateChanged { handle, state });
    }

    pub(super) fn record<T>(
        &self,
        handle: &BrowserHandle,
        action_kind: AuditActionKind,
        id: Option<&str>,
        origin: Option<&str>,
        result: &Result<T, BrowserError>,
        approval_source: Option<&str>,
    ) {
        self.audit.record(AuditEvent {
            timestamp_ms: now_ms(),
            location: handle.location,
            owner_session: handle.owner_session.clone(),
            handle_id: Some(handle.id.clone()),
            idempotency_key: None,
            handoff_id: id.map(str::to_owned),
            origin: origin.and_then(AuditOrigin::from_url),
            action_kind,
            outcome: AuditOutcome::from(result),
            approval_source: approval_source.map(str::to_owned),
            artifact_blake3: None,
        });
    }

    pub(super) fn drop_screen(&self, id: i64) -> bool {
        self.screens.lock().expect("handoff screens").remove(&id).is_some()
    }

    fn generation(&self, id: i64) -> Option<u64> {
        self.screens
            .lock()
            .expect("handoff screens")
            .get(&id)
            .map(|screen| screen.generation)
    }
}

pub(super) fn now_ms() -> u64 {
    u64::try_from(SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis()).unwrap_or(u64::MAX)
}

fn is_allowed_remote(method: &str, params: &Value) -> bool {
    if !CdpMethodPolicy::HANDOFF_METHODS.contains(&method) && !CdpMethodPolicy::HANDOFF_SCREENCAST_METHODS.contains(&method) {
        return false;
    }
    match method {
        "Runtime.evaluate" => params["expression"] == "location.href",
        "Runtime.callFunctionOn" => params["functionDeclaration"]
            .as_str()
            .is_some_and(|script| [CONFIRM_FOCUSED, SELECT_FOCUSED, INSPECT_FORMS, SELECT_TRUSTED, SUBMIT_TRUSTED].contains(&script)),
        "Runtime.getProperties" => params["ownProperties"] == true && params["objectId"].is_string(),
        "DOM.describeNode" => params["depth"] == 0 && params["objectId"].is_string(),
        "Runtime.releaseObjectGroup" => params["objectGroup"] == "octoii-forms",
        _ => true,
    }
}

async fn finish_remote_operation<T: Send + 'static>(
    operation: impl Future<Output = Result<T, BrowserError>> + Send + 'static,
) -> Result<T, BrowserError> {
    // Complete attachment cleanup even when the requesting socket closes.
    tokio::spawn(operation)
        .await
        .map_err(|_| BrowserError::Protocol("remote handoff operation did not complete".into()))?
}

impl ControlHandler for RemoteControl {
    fn execute(&self, request: ControlRequest) -> BoxFuture<'_, ControlReply> {
        Box::pin(async move {
            let session = &self.0;
            let value = match request {
                ControlRequest::InspectForms { handle, handoff_id } => {
                    let session = session.clone();
                    finish_remote_operation(async move { session.inspect_forms(&handle, &handoff_id).await }).await?
                }
                ControlRequest::SecretFill(request) => {
                    let session = session.clone();
                    finish_remote_operation(async move { session.secret_fill(request).await }).await?;
                    Value::Null
                }
                ControlRequest::ScreencastStart {
                    handle,
                    handoff_id,
                    config,
                } => {
                    return session.start_screencast(&handle, &handoff_id, config).await;
                }
                ControlRequest::ScreencastInput { handle, handoff_id, event } => {
                    session.screencast_input(&handle, &handoff_id, event).await?;
                    Value::Null
                }
                ControlRequest::ScreencastStop { handle, handoff_id } => {
                    let (id, _, _locked) = session.operation(&handle).await?;
                    session.waiting_origin(id, &handoff_id)?;
                    session.stop_remote(id, &handoff_id).await?;
                    Value::Null
                }
                ControlRequest::SubscribeHandoffs => {
                    return Ok(ControlOutput::Subscribe(Box::new(Subscription {
                        receiver: session.human.changes.subscribe(),
                        cleanup: None,
                    })));
                }
                ControlRequest::SubscribeAudit => return Ok(ControlOutput::Subscribe(session.human.audit.subscribe())),
                ControlRequest::ResolveHandoff {
                    handle,
                    handoff_id,
                    resolution,
                } => {
                    let (id, _, locked) = session.operation(&handle).await?;
                    session.waiting_origin(id, &handoff_id)?;
                    session.stop_remote(id, &handoff_id).await?;
                    session
                        .native(
                            BridgeMethod::HandoffResolve,
                            json!({"tab_id":id,"handoff_id":handoff_id,"resolution":resolution}),
                        )
                        .await?;
                    drop(locked);
                    return Ok(ControlOutput::Reply(session.wait(WaitParams { handle, handoff_id }).await?));
                }
                ControlRequest::PasskeyList
                | ControlRequest::PasskeyRevoke { .. }
                | ControlRequest::PasskeyRegister { .. }
                | ControlRequest::PasskeyAssert { .. } => {
                    return Err(BrowserError::PolicyDenied("agent passkeys require an isolated Host tab".into()));
                }
                ControlRequest::CloseSessionTabs { owner_session } => json!({"closed":session.close_session_tabs(&owner_session).await?}),
            };
            Ok(ControlOutput::Reply(value))
        })
    }

    fn shutdown(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            let tabs = self.0.leases.lock().expect("tab leases").remote_tabs();
            let mut cleanup = JoinSet::new();
            for (id, handoff_id) in tabs {
                let session = self.0.clone();
                cleanup.spawn(async move {
                    let _ = session.stop_remote(id, &handoff_id).await;
                });
            }
            while cleanup.join_next().await.is_some() {}
        })
    }
}

impl Session {
    fn waiting_origin(&self, id: i64, handoff_id: &str) -> Result<String, BrowserError> {
        self.leases.lock().expect("tab leases").tab(id)?.waiting_origin(handoff_id)
    }

    async fn attach_remote(&self, id: i64, handoff_id: &str) -> Result<(), BrowserError> {
        {
            let mut table = self.leases.lock().expect("tab leases");
            let lease = table.tab_mut(id)?;
            if lease.remote_id.is_some() {
                return Err(BrowserError::PolicyDenied("remote handoff is already attached".into()));
            }
            lease.remote_id = Some(handoff_id.into());
        }
        let result = self
            .native(BridgeMethod::HandoffRemoteAttach, json!({"tab_id":id,"handoff_id":handoff_id}))
            .await
            .and_then(|_| self.waiting_origin(id, handoff_id).map(|_| ()));
        if result.is_err() {
            let _ = self.stop_remote(id, handoff_id).await;
        }
        result
    }

    pub(super) async fn stop_remote(&self, id: i64, handoff_id: &str) -> Result<(), BrowserError> {
        let lease = self
            .leases
            .lock()
            .expect("tab leases")
            .tab(id)
            .ok()
            .map(|lease| (lease.remote_id.clone(), lease.page.clone()));
        let Some((Some(active), page)) = lease else { return Ok(()) };
        if active != handoff_id {
            return Err(BrowserError::HandoffNotActive);
        }
        if self.human.drop_screen(id) {
            let stop = self.remote_call(id, handoff_id, "Page.stopScreencast", json!({})).await;
            self.human.record(
                page.handle(),
                AuditActionKind::HandoffScreencastStop,
                Some(handoff_id),
                None,
                &stop,
                None,
            );
        }
        let detached = self
            .native(BridgeMethod::HandoffRemoteDetach, json!({"tab_id":id,"handoff_id":handoff_id}))
            .await;
        if matches!(
            detached,
            Ok(_) | Err(BrowserError::OriginOrRpMismatch | BrowserError::TabNotLeased | BrowserError::HandoffNotActive)
        ) && let Ok(lease) = self.leases.lock().expect("tab leases").tab_mut(id)
            && lease.remote_id.as_deref() == Some(handoff_id)
        {
            lease.remote_id = None;
        }
        detached.map(|_| ())
    }

    pub(super) async fn remote_call(&self, id: i64, handoff_id: &str, command: &str, params: Value) -> Result<Value, BrowserError> {
        if !is_allowed_remote(command, &params) {
            return Err(BrowserError::PolicyDenied("remote browser command is outside the allowlist".into()));
        }
        self.native(
            BridgeMethod::HandoffRemoteCall,
            json!({
                "tab_id":id,"handoff_id":handoff_id,"command":command,"params":params,
            }),
        )
        .await
    }

    async fn with_remote<T>(
        &self,
        id: i64,
        handoff_id: &str,
        action: impl Future<Output = Result<T, BrowserError>>,
    ) -> Result<T, BrowserError> {
        if self.human.generation(id).is_some() {
            return action.await;
        }
        self.attach_remote(id, handoff_id).await?;
        let outcome = action.await;
        let detached = self.stop_remote(id, handoff_id).await;
        match (outcome, detached) {
            (_, Err(BrowserError::OriginOrRpMismatch)) => Err(BrowserError::OriginOrRpMismatch),
            (Err(error), _) | (Ok(_), Err(error)) => Err(error),
            (Ok(value), Ok(())) => Ok(value),
        }
    }

    async fn inspect_forms(&self, handle: &BrowserHandle, handoff_id: &str) -> Result<Value, BrowserError> {
        let (id, page, _operation) = self.operation(handle).await?;
        let origin = self.waiting_origin(id, handoff_id)?;
        let result = self
            .with_remote(id, handoff_id, page.trusted_inspect_forms(&origin))
            .await
            .and_then(|(inspection, loader)| {
                let mut leases = self.leases.lock().expect("tab leases");
                let lease = leases.tab_mut(id)?;
                lease.waiting_origin(handoff_id)?;
                lease.handoff_loader = Some(loader);
                encode(inspection)
            });
        self.human.record(
            handle,
            AuditActionKind::InspectForms,
            Some(handoff_id),
            Some(&origin),
            &result,
            None,
        );
        result
    }

    async fn secret_fill(&self, request: SecretFillRequest) -> Result<(), BrowserError> {
        let (id, page, _operation) = self.operation(&request.handle).await?;
        let (origin, loader) = {
            let leases = self.leases.lock().expect("tab leases");
            let lease = leases.tab(id)?;
            (lease.waiting_origin(&request.handoff_id)?, lease.handoff_loader.clone())
        };
        self.human
            .approvals
            .consume(&request.approval_id, request.expires_at_ms, now_ms())?;
        let source = Zeroizing::new(format!("remote_approval:{}", request.approval_id));
        let approval_source = (!request.operation.contains_secret_in(&source)).then_some(source.as_str());
        let result = self
            .with_remote(
                id,
                &request.handoff_id,
                page.trusted_fill(&origin, loader.as_deref(), request.operation),
            )
            .await;
        self.human.record(
            &request.handle,
            AuditActionKind::SecretFill,
            Some(&request.handoff_id),
            Some(&origin),
            &result,
            approval_source,
        );
        result
    }

    async fn start_screencast(self: &Arc<Self>, handle: &BrowserHandle, handoff_id: &str, config: ScreencastConfig) -> ControlReply {
        config.validate()?;
        let (id, _, _operation) = self.operation(handle).await?;
        let origin = self.waiting_origin(id, handoff_id)?;
        self.attach_remote(id, handoff_id).await?;
        let (frames, receiver) = broadcast::channel(ScreencastConfig::FRAME_QUEUE_CAPACITY);
        let generation = self.serial.fetch_add(1, Ordering::Relaxed);
        self.human.screens.lock().expect("handoff screens").insert(
            id,
            Screen {
                generation,
                handoff_id: handoff_id.into(),
                config,
                frames,
            },
        );
        let result = self
            .remote_call(id, handoff_id, "Page.startScreencast", screencast_arguments(config))
            .await;
        self.human.record(
            handle,
            AuditActionKind::HandoffScreencastStart,
            Some(handoff_id),
            Some(&origin),
            &result,
            None,
        );
        if let Err(error) = result {
            let _ = self.stop_remote(id, handoff_id).await;
            return Err(error);
        }
        Ok(ControlOutput::Subscribe(Box::new(Subscription {
            receiver,
            cleanup: Some(ScreenCleanup {
                session: Arc::downgrade(self),
                tab: id,
                id: handoff_id.into(),
                generation,
            }),
        })))
    }

    async fn screencast_input(&self, handle: &BrowserHandle, handoff_id: &str, event: HumanInputEvent) -> Result<(), BrowserError> {
        let (id, page, _operation) = self.operation(handle).await?;
        let origin = self.waiting_origin(id, handoff_id)?;
        if self.human.generation(id).is_none() {
            return Err(BrowserError::HandoffNotActive);
        }
        page.trusted_input(&origin, event).await
    }

    pub(super) fn screencast_event(self: &Arc<Self>, id: i64, params: &Value) {
        let screen = self
            .human
            .screens
            .lock()
            .expect("handoff screens")
            .get(&id)
            .map(|screen| (screen.config, screen.frames.clone(), screen.handoff_id.clone()));
        if let Some((config, frames, handoff)) = screen
            && self.waiting_origin(id, &handoff).is_ok()
        {
            if let Some(session_id) = params["sessionId"].as_u64() {
                let session = self.clone();
                tokio::spawn(async move {
                    let _ = session
                        .remote_call(id, &handoff, "Page.screencastFrameAck", json!({"sessionId":session_id}))
                        .await;
                });
            }
            if let Some(frame) = decode_frame(params, config) {
                let _ = frames.send(ControlEvent::ScreencastFrame { frame });
            }
        }
    }
}

fn decode_frame(params: &Value, config: ScreencastConfig) -> Option<ScreenshotArtifact> {
    let format = match config.format {
        ScreencastFormat::Png => ScreenshotFormat::Png,
        ScreencastFormat::Jpeg { quality } => ScreenshotFormat::Jpeg { quality },
    };
    let data = params["data"].as_str()?;
    let max = ScreencastConfig::MAX_FRAME_BYTES;
    if data.len() > max.div_ceil(3) * 4 {
        return None;
    }
    let frame = ScreenshotArtifact::decode(format, STANDARD.decode(data).ok()?, max).ok()?;
    if frame.width > config.max_width || frame.height > config.max_height {
        return None;
    }
    Some(frame)
}
