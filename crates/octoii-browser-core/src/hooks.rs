use std::{fmt, sync::Arc};

use crate::{
    ActionResult, AuditActionKind, AuditEvent, AuditOrigin, AuditSink, BoxFuture, BrowserAction, BrowserBackend, BrowserError,
    BrowserHandle, BrowserLocation, HandoffReason, HandoffRequest, HandoffState, ObserveRequest, OpenRequest, PageView, Sanitizer,
    SessionId, eval_digest,
};

#[derive(Debug, Clone)]
pub enum PreActDecision {
    Allow,
    Deny(String),
    RequireHandoff(HandoffReason),
}

/// In-process extension points for trusted hosts.
pub trait BrowserHook: Send + Sync {
    fn before_open<'a>(&'a self, _request: &'a OpenRequest) -> BoxFuture<'a, Result<(), BrowserError>> {
        Box::pin(async { Ok(()) })
    }

    fn before_act<'a>(&'a self, _handle: &'a BrowserHandle, _action: &'a BrowserAction) -> BoxFuture<'a, PreActDecision> {
        Box::pin(async { PreActDecision::Allow })
    }

    /// Apply host-specific redaction or trimming to an already sanitized view.
    fn after_observe<'a>(&'a self, _view: &'a mut PageView) -> BoxFuture<'a, ()> {
        Box::pin(async {})
    }
}

pub struct HookedBackend {
    backend: Arc<dyn BrowserBackend>,
    hooks: Vec<Arc<dyn BrowserHook>>,
    audit: Arc<dyn AuditSink>,
    now_ms: fn() -> u64,
}

impl fmt::Debug for HookedBackend {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HookedBackend")
            .field("hook_count", &self.hooks.len())
            .finish_non_exhaustive()
    }
}

impl HookedBackend {
    /// The host supplies the clock for Unix millisecond timestamps on audit events.
    #[must_use]
    pub fn new(backend: Arc<dyn BrowserBackend>, hooks: Vec<Arc<dyn BrowserHook>>, audit: Arc<dyn AuditSink>, now_ms: fn() -> u64) -> Self {
        Self {
            backend,
            hooks,
            audit,
            now_ms,
        }
    }

    async fn open_with_hooks(&self, request: OpenRequest) -> Result<BrowserHandle, BrowserError> {
        for hook in &self.hooks {
            hook.before_open(&request).await?;
        }
        self.backend.open(request).await
    }

    async fn act_with_hooks(&self, handle: &BrowserHandle, action: BrowserAction) -> Result<ActionResult, BrowserError> {
        for hook in &self.hooks {
            match hook.before_act(handle, &action).await {
                PreActDecision::Allow => {}
                PreActDecision::Deny(reason) => return Err(BrowserError::PolicyDenied(reason)),
                PreActDecision::RequireHandoff(reason) => return Err(BrowserError::HandoffRequired(reason)),
            }
        }
        self.backend.act(handle, action).await
    }

    fn event<T>(&self, action_kind: AuditActionKind, handle: Option<&BrowserHandle>, result: &Result<T, BrowserError>) -> AuditEvent {
        AuditEvent {
            timestamp_ms: (self.now_ms)(),
            location: self.location(),
            owner_session: handle.and_then(|handle| handle.owner_session.as_deref()).and_then(audit_identifier),
            handle_id: handle.and_then(|handle| audit_identifier(&handle.id)),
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

impl BrowserBackend for HookedBackend {
    fn location(&self) -> BrowserLocation {
        self.backend.location()
    }

    fn open(&self, request: OpenRequest) -> BoxFuture<'_, Result<BrowserHandle, BrowserError>> {
        Box::pin(async move {
            let origin = AuditOrigin::from_url(&request.url);
            let requested_owner = request.owner_session.as_deref().and_then(audit_identifier);
            let result = self.open_with_hooks(request).await;
            let mut event = self.event(AuditActionKind::Open, result.as_ref().ok(), &result);
            if result.is_err() {
                event.owner_session = requested_owner;
            }
            event.origin = origin;
            self.audit.record(event);
            result
        })
    }

    fn observe(&self, handle: &BrowserHandle, request: ObserveRequest) -> BoxFuture<'_, Result<PageView, BrowserError>> {
        let request = request.bounded();
        let max_content_bytes = request.max_content_bytes;
        let handle = handle.clone();
        Box::pin(async move {
            let mut result = self.backend.observe(&handle, request).await;
            let mut event = self.event(AuditActionKind::Observe, Some(&handle), &result);
            if let Ok(view) = &mut result {
                event.origin = AuditOrigin::from_url(&view.url);
                event.artifact_blake3 = view.screenshot.as_ref().and_then(|image| audit_digest(&image.blake3_hex));
                sanitize_view(view, max_content_bytes);
                for hook in &self.hooks {
                    hook.after_observe(view).await;
                }
                if !self.hooks.is_empty() {
                    sanitize_view(view, max_content_bytes);
                }
            }
            self.audit.record(event);
            result
        })
    }

    fn act(&self, handle: &BrowserHandle, action: BrowserAction) -> BoxFuture<'_, Result<ActionResult, BrowserError>> {
        let handle = handle.clone();
        Box::pin(async move {
            let action_kind = AuditActionKind::from(&action);
            let origin = match &action {
                BrowserAction::Navigate { url } => AuditOrigin::from_url(url),
                _ => None,
            };
            let script_digest = match &action {
                BrowserAction::Eval { script, .. } => Some(eval_digest(script)),
                _ => None,
            };
            let result = self.act_with_hooks(&handle, action).await;
            let mut event = self.event(action_kind, Some(&handle), &result);
            event.origin = origin;
            if let Ok(action_result) = &result {
                event.artifact_blake3 = script_digest.or_else(|| {
                    action_result
                        .download
                        .as_ref()
                        .and_then(|download| audit_digest(&download.blake3_hex))
                });
            }
            self.audit.record(event);
            result
        })
    }

    fn request_handoff(&self, handle: &BrowserHandle, request: HandoffRequest) -> BoxFuture<'_, Result<HandoffState, BrowserError>> {
        let handle = handle.clone();
        Box::pin(async move {
            let result = self.backend.request_handoff(&handle, request).await;
            let mut event = self.event(AuditActionKind::HandoffBegin, Some(&handle), &result);
            if let Ok(HandoffState::WaitingForHuman { handoff_id, origin, .. }) = &result {
                event.handoff_id = audit_identifier(handoff_id);
                event.origin = AuditOrigin::from_url(origin);
            }
            self.audit.record(event);
            result
        })
    }

    fn wait_handoff(&self, handle: &BrowserHandle, handoff_id: &str) -> BoxFuture<'_, Result<HandoffState, BrowserError>> {
        let handle = handle.clone();
        let handoff_id = handoff_id.to_owned();
        Box::pin(async move {
            let result = self.backend.wait_handoff(&handle, &handoff_id).await;
            let mut event = self.event(AuditActionKind::HandoffResolve, Some(&handle), &result);
            event.handoff_id = audit_identifier(&handoff_id);
            self.audit.record(event);
            result
        })
    }

    fn close(&self, handle: &BrowserHandle) -> BoxFuture<'_, Result<(), BrowserError>> {
        let handle = handle.clone();
        Box::pin(async move {
            let result = self.backend.close(&handle).await;
            self.audit.record(self.event(AuditActionKind::Close, Some(&handle), &result));
            result
        })
    }

    fn list<'a>(&'a self, owner_session: Option<&'a str>) -> BoxFuture<'a, Result<Vec<BrowserHandle>, BrowserError>> {
        self.backend.list(owner_session)
    }
}

fn audit_identifier(id: &str) -> Option<String> {
    // Apply the same restricted alphabet to all caller-provided correlation IDs.
    SessionId::validate(id).ok().map(|()| id.to_owned())
}

fn audit_digest(digest: &str) -> Option<String> {
    (digest.len() == 64 && digest.bytes().all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())).then(|| digest.to_owned())
}

fn sanitize_view(view: &mut PageView, max_content_bytes: usize) {
    view.url = Sanitizer::sanitize_url(&view.url);
    sanitize_text(&mut view.title);
    if let Some(content) = &mut view.content {
        let (clean, truncated) = Sanitizer::sanitize_text(content, max_content_bytes);
        *content = clean;
        view.content_truncated |= truncated;
    }
    for entry in &mut view.diagnostics.console {
        sanitize_text(&mut entry.text);
    }
    for error in &mut view.diagnostics.page_errors {
        sanitize_text(&mut error.message);
        sanitize_text(&mut error.source);
    }
    for request in &mut view.diagnostics.network {
        request.url = Sanitizer::sanitize_url(&request.url);
        if let Some(reason) = &mut request.failed_reason {
            sanitize_text(reason);
        }
    }
    if let Some(HandoffState::WaitingForHuman {
        origin,
        reason,
        instructions,
        ..
    }) = &mut view.handoff
    {
        *origin = AuditOrigin::from_url(origin).map_or_else(String::new, |origin| origin.as_str().to_owned());
        if let HandoffReason::Custom(reason) = reason {
            sanitize_text(reason);
        }
        sanitize_text(instructions);
    }
}

fn sanitize_text(text: &mut String) {
    *text = Sanitizer::sanitize_text(text, usize::MAX).0;
}

#[cfg(test)]
mod tests {
    use std::{
        future::Future,
        pin::pin,
        sync::Mutex,
        task::{Context, Poll, Waker},
    };

    use super::*;
    use crate::{AuditErrorCode, AuditOutcome, ConsoleEntry, DiagnosticsBatch, ObserveView, ViewportMetrics};

    const CANARY: &str = "canary-secret";
    const URL: &str = "https://person:canary-secret@example.test/path?token=canary-secret&sort=ok";

    type Trace = Arc<Mutex<Vec<(&'static str, &'static str)>>>;

    #[derive(Default)]
    struct RecordingAudit(Mutex<Vec<AuditEvent>>);

    impl AuditSink for RecordingAudit {
        fn record(&self, event: AuditEvent) {
            self.0.lock().unwrap().push(event);
        }
    }

    #[derive(Clone, Copy)]
    enum Behavior {
        Allow,
        RejectOpen,
        DenyAct,
        RequireHandoff,
    }

    struct TestHook {
        name: &'static str,
        behavior: Behavior,
        trace: Trace,
    }

    impl BrowserHook for TestHook {
        fn before_open<'a>(&'a self, _: &'a OpenRequest) -> BoxFuture<'a, Result<(), BrowserError>> {
            Box::pin(async {
                self.trace.lock().unwrap().push(("open", self.name));
                if matches!(self.behavior, Behavior::RejectOpen) {
                    Err(BrowserError::PolicyDenied(CANARY.into()))
                } else {
                    Ok(())
                }
            })
        }

        fn before_act<'a>(&'a self, _: &'a BrowserHandle, _: &'a BrowserAction) -> BoxFuture<'a, PreActDecision> {
            Box::pin(async {
                self.trace.lock().unwrap().push(("act", self.name));
                match self.behavior {
                    Behavior::DenyAct => PreActDecision::Deny(CANARY.into()),
                    Behavior::RequireHandoff => PreActDecision::RequireHandoff(HandoffReason::Custom(CANARY.into())),
                    Behavior::Allow | Behavior::RejectOpen => PreActDecision::Allow,
                }
            })
        }

        fn after_observe<'a>(&'a self, view: &'a mut PageView) -> BoxFuture<'a, ()> {
            Box::pin(async move {
                self.trace.lock().unwrap().push(("observe", self.name));
                assert!(!format!("{view:?}").contains(CANARY));
                view.title.push(' ');
                view.title.push_str(self.name);
            })
        }
    }

    struct TestBackend(Trace);

    impl BrowserBackend for TestBackend {
        fn location(&self) -> BrowserLocation {
            BrowserLocation::Host
        }

        fn open(&self, request: OpenRequest) -> BoxFuture<'_, Result<BrowserHandle, BrowserError>> {
            Box::pin(async move {
                self.0.lock().unwrap().push(("open", "backend"));
                Ok(handle(request.owner_session))
            })
        }

        fn observe(&self, handle: &BrowserHandle, request: ObserveRequest) -> BoxFuture<'_, Result<PageView, BrowserError>> {
            let handle = handle.clone();
            Box::pin(async move {
                self.0.lock().unwrap().push(("observe", "backend"));
                Ok(PageView {
                    handle,
                    url: URL.into(),
                    title: "Catalog".into(),
                    epoch: 1,
                    viewport: ViewportMetrics::default(),
                    view: request.view,
                    content: Some(format!("Visible\nCookie: {CANARY}")),
                    content_truncated: false,
                    diagnostics_truncated: false,
                    screenshot: None,
                    downloads: Vec::new(),
                    diagnostics: DiagnosticsBatch {
                        console: vec![ConsoleEntry {
                            seq: 1,
                            level: "log".into(),
                            text: format!("Authorization: {CANARY}"),
                            timestamp_ms: 0,
                        }],
                        ..DiagnosticsBatch::default()
                    },
                    next_diag_cursor: 1,
                    handoff: None,
                })
            })
        }

        fn act(&self, _: &BrowserHandle, action: BrowserAction) -> BoxFuture<'_, Result<ActionResult, BrowserError>> {
            Box::pin(async move {
                self.0.lock().unwrap().push(("act", "backend"));
                if let BrowserAction::Eval { .. } = action {
                    Err(BrowserError::Protocol(CANARY.into()))
                } else {
                    Ok(ActionResult::default())
                }
            })
        }

        fn request_handoff(&self, _: &BrowserHandle, _: HandoffRequest) -> BoxFuture<'_, Result<HandoffState, BrowserError>> {
            unreachable!("unexpected handoff setup in hook fixture")
        }

        fn wait_handoff(&self, _: &BrowserHandle, _: &str) -> BoxFuture<'_, Result<HandoffState, BrowserError>> {
            unreachable!("unexpected handoff wait in hook fixture")
        }

        fn close(&self, _: &BrowserHandle) -> BoxFuture<'_, Result<(), BrowserError>> {
            Box::pin(async { Ok(()) })
        }

        fn list<'a>(&'a self, owner_session: Option<&'a str>) -> BoxFuture<'a, Result<Vec<BrowserHandle>, BrowserError>> {
            Box::pin(async move { Ok(owner_session.map(|owner| handle(Some(owner.into()))).into_iter().collect()) })
        }
    }

    fn handle(owner_session: Option<String>) -> BrowserHandle {
        BrowserHandle {
            id: "tab-1".into(),
            location: BrowserLocation::Host,
            target_id: "target-1".into(),
            created_at_ms: 0,
            owner_session,
        }
    }

    fn open_request() -> OpenRequest {
        OpenRequest {
            url: URL.into(),
            location: BrowserLocation::Host,
            viewport: None,
            label: None,
            idle_ttl_secs: None,
            owner_session: Some("agent-1".into()),
        }
    }

    fn type_action() -> BrowserAction {
        BrowserAction::Type {
            ref_id: "e1-1".into(),
            text: CANARY.into(),
            clear_first: false,
            submit: false,
        }
    }

    fn fixture(behaviors: &[(&'static str, Behavior)]) -> (HookedBackend, Trace, Arc<RecordingAudit>) {
        let trace = Trace::default();
        let hooks = behaviors
            .iter()
            .map(|&(name, behavior)| {
                Arc::new(TestHook {
                    name,
                    behavior,
                    trace: trace.clone(),
                }) as Arc<dyn BrowserHook>
            })
            .collect();
        let audit = Arc::new(RecordingAudit::default());
        let backend = HookedBackend::new(Arc::new(TestBackend(trace.clone())), hooks, audit.clone(), || 42);
        (backend, trace, audit)
    }

    fn ready<T>(future: impl Future<Output = T>) -> T {
        let Poll::Ready(value) = pin!(future).poll(&mut Context::from_waker(Waker::noop())) else {
            panic!("fixture futures complete immediately");
        };
        value
    }

    #[test]
    fn pre_hooks_short_circuit_in_order() {
        let (backend, trace, audit) = fixture(&[
            ("first", Behavior::Allow),
            ("stop", Behavior::RejectOpen),
            ("later", Behavior::Allow),
        ]);
        assert!(matches!(ready(backend.open(open_request())), Err(BrowserError::PolicyDenied(reason)) if reason == CANARY));
        assert_eq!(*trace.lock().unwrap(), [("open", "first"), ("open", "stop")]);
        assert_eq!(
            audit.0.lock().unwrap()[0].outcome,
            AuditOutcome::Denied(AuditErrorCode::PolicyDenied)
        );

        for behavior in [Behavior::DenyAct, Behavior::RequireHandoff] {
            let (backend, trace, audit) = fixture(&[("first", Behavior::Allow), ("stop", behavior), ("later", Behavior::Allow)]);
            let error = ready(backend.act(&handle(None), type_action())).unwrap_err();
            let code = match error {
                BrowserError::PolicyDenied(reason) if matches!(behavior, Behavior::DenyAct) => {
                    assert_eq!(reason, CANARY);
                    AuditErrorCode::PolicyDenied
                }
                BrowserError::HandoffRequired(HandoffReason::Custom(reason)) if matches!(behavior, Behavior::RequireHandoff) => {
                    assert_eq!(reason, CANARY);
                    AuditErrorCode::HandoffRequired
                }
                other => panic!("unexpected error: {other}"),
            };
            assert_eq!(*trace.lock().unwrap(), [("act", "first"), ("act", "stop")]);
            let events = audit.0.lock().unwrap();
            assert_eq!(events[0].outcome, AuditOutcome::Denied(code));
            let json = serde_json::to_string(&*events).unwrap();
            assert!(!json.contains(CANARY));
        }
    }

    #[test]
    fn observe_hooks_receive_redacted_view_in_order_and_audit_contains_only_metadata() {
        let (backend, trace, audit) = fixture(&[("first", Behavior::Allow), ("second", Behavior::Allow)]);
        let handle = ready(backend.open(open_request())).unwrap();
        assert_eq!(ready(backend.list(Some("agent-1"))).unwrap(), std::slice::from_ref(&handle));
        assert!(ready(backend.act(&handle, type_action())).is_ok());
        let view = ready(backend.observe(
            &handle,
            ObserveRequest {
                view: ObserveView::Markdown,
                ..ObserveRequest::default()
            },
        ))
        .unwrap();
        assert_eq!(view.title, "Catalog first second");
        assert_eq!(view.content.as_deref(), Some("Visible\n[REDACTED]"));
        assert_eq!(view.diagnostics.console[0].text, "[REDACTED]");
        let eval = BrowserAction::Eval {
            script: CANARY.into(),
            approval_digest: "unused".into(),
        };
        assert!(matches!(ready(backend.act(&handle, eval)), Err(BrowserError::Protocol(_))));
        let invalid_handle = BrowserHandle { id: URL.into(), ..handle };
        assert!(ready(backend.close(&invalid_handle)).is_ok());
        assert_eq!(
            *trace.lock().unwrap(),
            [
                ("open", "first"),
                ("open", "second"),
                ("open", "backend"),
                ("act", "first"),
                ("act", "second"),
                ("act", "backend"),
                ("observe", "backend"),
                ("observe", "first"),
                ("observe", "second"),
                ("act", "first"),
                ("act", "second"),
                ("act", "backend"),
            ]
        );

        let events = audit.0.lock().unwrap();
        let json = serde_json::to_value(&*events).unwrap();
        assert_eq!(json[0]["origin"], "https://example.test");
        assert_eq!(json[0]["owner_session"], "agent-1");
        assert_eq!(json[0]["timestamp_ms"], 42);
        assert_eq!(json[1]["action_kind"]["act"], "type");
        assert_eq!(json[2]["origin"], "https://example.test");
        assert_eq!(json[3]["action_kind"]["act"], "eval");
        assert_eq!(json[3]["outcome"]["error"], "protocol");
        assert!(json[4]["handle_id"].is_null());
        let wire = json.to_string();
        for removed in [CANARY, "sort=ok", "person:"] {
            assert!(!wire.contains(removed));
        }
    }
}
