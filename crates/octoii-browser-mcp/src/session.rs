use octoii_browser_core::{
    AuditActionKind, AuditEvent, AuditOrigin, BrowserAction, BrowserError, BrowserHandle, BrowserLocation, HandoffState, OpenRequest,
    SessionId,
};
use serde::Serialize;
use serde_json::Value;

use crate::{
    McpServer,
    catalog::{Act, CloseOutput, Handoff, ListOutput, Observe, Open},
    idempotency::{MutationTool, now_ms},
    response::{Budget, format_error},
};

impl McpServer {
    pub(crate) async fn open(&self, input: Open) -> Result<Value, BrowserError> {
        let origin = AuditOrigin::from_url(&input.url);
        let owner = self.resolve_owner(input.owner_session.as_deref());
        let result = match &owner {
            Ok(owner) => {
                let request = OpenRequest {
                    url: input.url,
                    location: input.location.unwrap_or_else(|| self.backend.location()),
                    viewport: input.viewport,
                    label: input.label,
                    idle_ttl_secs: input.idle_ttl_secs,
                    owner_session: owner.map(str::to_owned),
                };
                let server = self.clone();
                let operation = request.clone();
                self.mutate(MutationTool::Open, *owner, input.idempotency_key.as_deref(), request, async move {
                    if operation.location != server.backend.location() {
                        return Err(BrowserError::PolicyDenied(
                            "requested backend is not available in this MCP session".into(),
                        ));
                    }
                    let owner = operation.owner_session.clone();
                    let handle = server.backend.open(operation).await?;
                    server.check_returned_handle(&handle, owner.as_deref())?;
                    structured(handle)
                })
                .await
            }
            Err(error) => Err(error.clone()),
        };
        if let Some(key) = input.idempotency_key {
            let mut event = self.audit_event(AuditActionKind::Open, owner.ok().flatten(), &result);
            event.idempotency_key = Some(key);
            event.origin = origin;
            event.handle_id = result.as_ref().ok().and_then(|value| value["id"].as_str()).and_then(audit_id);
            self.audit.record(event);
        }
        result
    }

    pub(crate) async fn act(
        &self,
        Act {
            handle,
            action,
            idempotency_key,
        }: Act,
    ) -> Result<Value, BrowserError> {
        let kind = AuditActionKind::from(&action);
        let origin = match &action {
            BrowserAction::Navigate { url } => AuditOrigin::from_url(url),
            _ => None,
        };
        let owner = self.handle_owner(&handle);
        let result = match &owner {
            Ok(owner) => {
                let server = self.clone();
                let tab = handle.clone();
                let parameters = action.clone();
                self.mutate(
                    MutationTool::Act,
                    *owner,
                    idempotency_key.as_deref(),
                    (&handle, parameters),
                    async move {
                        server.check_lent(&tab).await?;
                        action.validate()?;
                        let output = server.backend.act(&tab, action).await?;
                        if let Some(spawned) = &output.spawned_handle {
                            server.check_returned_handle(spawned, tab.owner_session.as_deref())?;
                        }
                        structured(output)
                    },
                )
                .await
            }
            Err(error) => Err(error.clone()),
        };
        if let Some(key) = idempotency_key {
            let mut event = self.audit_event(kind, owner.as_ref().ok().copied().flatten(), &result);
            event.idempotency_key = Some(key);
            event.handle_id = owner.ok().and_then(|_| audit_id(&handle.id));
            event.origin = origin;
            self.audit.record(event);
        }
        result
    }

    pub(crate) async fn observe(
        &self,
        Observe { handle, mut request }: Observe,
        budget: Budget,
        summary: &str,
    ) -> Result<Value, BrowserError> {
        self.screenshots.prepare(&mut request)?;
        self.authorize(&handle).await?;
        let request = request.bounded();
        let page = self.backend.observe(&handle, request.clone()).await?;
        if page.handle != handle {
            return Err(BrowserError::Protocol("observation returned a different handle".into()));
        }
        self.screenshots.output(page, request, budget, summary).await
    }

    pub(crate) async fn handoff(&self, input: Handoff) -> Result<HandoffState, BrowserError> {
        let (kind, handle, requested_id) = match &input {
            Handoff::Begin { handle, .. } => (AuditActionKind::HandoffBegin, handle, None),
            Handoff::Wait { handle, handoff_id } => (AuditActionKind::HandoffResolve, handle, audit_id(handoff_id)),
        };
        let owner = self.handle_owner(handle);
        let handle_id = owner.as_ref().ok().and_then(|_| audit_id(&handle.id));
        let owner = owner.ok().flatten().map(str::to_owned);
        let outcome = match self.authorize(handle).await {
            Ok(()) => match input {
                Handoff::Begin { handle, request } => self.backend.request_handoff(&handle, request).await,
                Handoff::Wait { handle, handoff_id } => self.backend.wait_handoff(&handle, &handoff_id).await,
            },
            Err(error) => Err(error),
        };
        let mut event = self.audit_event(kind, owner.as_deref(), &outcome);
        event.handle_id = handle_id;
        event.handoff_id = requested_id;
        if let Ok(HandoffState::WaitingForHuman { handoff_id, origin, .. }) = &outcome {
            event.handoff_id = audit_id(handoff_id);
            event.origin = AuditOrigin::from_url(origin);
        }
        self.audit.record(event);
        outcome
    }

    pub(crate) async fn close(&self, handle: &BrowserHandle) -> Result<CloseOutput, BrowserError> {
        self.authorize(handle).await?;
        self.backend.close(handle).await?;
        Ok(CloseOutput { closed: true })
    }

    pub(crate) async fn list(&self, requested: Option<&str>) -> Result<ListOutput, BrowserError> {
        let owner = self.resolve_owner(requested)?;
        let location = self.backend.location();
        let mut handles = self.backend.list(owner).await?;
        handles.retain(|handle| {
            handle.location == location
                && owner.is_none_or(|owner| {
                    handle.owner_session.as_deref() == Some(owner)
                        || (location == BrowserLocation::UserBrowser && handle.owner_session.is_none())
                })
        });
        Ok(ListOutput { handles })
    }

    async fn mutate(
        &self,
        tool: MutationTool,
        owner: Option<&str>,
        key: Option<&str>,
        request: impl Serialize + Send,
        operation: impl Future<Output = Result<Value, BrowserError>> + Send + 'static,
    ) -> Result<Value, BrowserError> {
        if let Some(key) = key {
            self.idempotency
                .execute(tool, self.backend.location(), owner, key, request, operation)
                .await
        } else {
            operation.await
        }
    }

    fn resolve_owner<'a>(&'a self, requested: Option<&'a str>) -> Result<Option<&'a str>, BrowserError> {
        if let Some(owner) = requested {
            SessionId::validate(owner)?;
            if self.owner_session.as_deref().is_some_and(|bound| bound != owner) {
                return Err(session_denied());
            }
        }
        Ok(self.owner_session.as_deref().or(requested))
    }

    fn handle_owner<'a>(&'a self, handle: &'a BrowserHandle) -> Result<Option<&'a str>, BrowserError> {
        if handle.location != self.backend.location() {
            return Err(session_denied());
        }
        let owner = self.resolve_owner(handle.owner_session.as_deref())?;
        if self.owner_session.is_some() && handle.owner_session.is_none() && handle.location != BrowserLocation::UserBrowser {
            return Err(session_denied());
        }
        Ok(owner)
    }

    async fn authorize(&self, handle: &BrowserHandle) -> Result<(), BrowserError> {
        self.handle_owner(handle)?;
        self.check_lent(handle).await
    }

    async fn check_lent(&self, handle: &BrowserHandle) -> Result<(), BrowserError> {
        // Only the scoped backend listing identifies unowned UserBrowser tabs explicitly lent to a bound session.
        if let Some(owner) = self.owner_session.as_deref()
            && handle.owner_session.is_none()
            && !self.backend.list(Some(owner)).await?.contains(handle)
        {
            return Err(session_denied());
        }
        Ok(())
    }

    fn check_returned_handle(&self, handle: &BrowserHandle, owner: Option<&str>) -> Result<(), BrowserError> {
        if handle.location != self.backend.location() || handle.owner_session.as_deref() != owner {
            return Err(session_denied());
        }
        Ok(())
    }

    fn audit_event<T>(&self, action_kind: AuditActionKind, owner: Option<&str>, result: &Result<T, BrowserError>) -> AuditEvent {
        AuditEvent {
            timestamp_ms: now_ms(),
            location: self.backend.location(),
            owner_session: self.owner_session.clone().or_else(|| owner.map(str::to_owned)),
            handle_id: None,
            idempotency_key: None,
            handoff_id: None,
            origin: None,
            action_kind,
            outcome: result.into(),
            approval_source: None,
            artifact_blake3: None,
        }
    }
}

fn structured(value: impl Serialize) -> Result<Value, BrowserError> {
    serde_json::to_value(value).map_err(|_| format_error())
}

fn audit_id(id: &str) -> Option<String> {
    SessionId::validate(id).ok().map(|()| id.to_owned())
}

fn session_denied() -> BrowserError {
    BrowserError::PolicyDenied("tab belongs to another session".into())
}
