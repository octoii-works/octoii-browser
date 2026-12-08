use std::{
    collections::VecDeque,
    fmt,
    sync::{Arc, Mutex},
    time::Duration,
};

use octoii_browser_core::{
    AuditActionKind, AuditEvent, AuditOrigin, AuditOutcome, AuditSink, BrowserError, BrowserHandle, BrowserLocation, DiagnosticsBatch,
    FormInspection, HandoffReason, HandoffRequest, HandoffResolution, HandoffState, HumanInputEvent, NoopAuditSink, ObserveView, PageView,
    ScreencastConfig, ScreenshotArtifact, SecretFillRequest, ViewportMetrics,
};
use tokio::{
    sync::{broadcast, watch},
    time::Instant,
};

use crate::{ApprovalLedger, page::Document, process::now_ms};

use super::{
    HostBackend, HostProcess, HostTab, PipeTransport,
    screencast::{Screencast, wait_stopped},
};

const DEFAULT_TIMEOUT_SECS: u64 = 300;
const MAX_TIMEOUT_SECS: u64 = 3_600;
const STATE_HISTORY_CAPACITY: usize = 256;

#[derive(Debug)]
pub(super) struct Handoffs {
    events: broadcast::Sender<(BrowserHandle, HandoffState)>,
    history: Mutex<VecDeque<(BrowserHandle, HandoffState)>>,
    pub(super) approvals: ApprovalLedger,
    audit: Mutex<Audit>,
}

struct Audit(Arc<dyn AuditSink>);

impl fmt::Debug for Audit {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("Audit").finish_non_exhaustive()
    }
}

impl Default for Handoffs {
    fn default() -> Self {
        Self {
            events: broadcast::channel(STATE_HISTORY_CAPACITY).0,
            history: Mutex::default(),
            approvals: ApprovalLedger::default(),
            audit: Mutex::new(Audit(Arc::new(NoopAuditSink))),
        }
    }
}

#[derive(Debug)]
pub(super) struct Waiting {
    id: String,
    document: HandoffDocument,
    deadline: Instant,
    state: watch::Sender<HandoffState>,
    pub(super) cast: Option<Screencast>,
}

impl Waiting {
    fn metadata(&self) -> (String, AuditOrigin) {
        (self.id.clone(), self.document.origin.clone())
    }
}

#[derive(Debug, Clone)]
struct HandoffDocument {
    origin: AuditOrigin,
    loader: String,
}

impl HandoffDocument {
    async fn current(&self, tab: &HostTab) -> Result<Document, BrowserError> {
        let document = tab.page.trusted_document(self.origin.as_str()).await?;
        if document.loader != self.loader {
            return Err(BrowserError::StaleElementRef);
        }
        Ok(document)
    }
}

impl Handoffs {
    fn publish(&self, handle: &BrowserHandle, state: HandoffState) {
        let _ = self.events.send((handle.clone(), state));
    }

    pub(super) fn record(
        &self,
        handle: &BrowserHandle,
        handoff: Option<(String, AuditOrigin)>,
        action_kind: AuditActionKind,
        outcome: AuditOutcome,
        approval_source: Option<String>,
    ) {
        let (handoff_id, origin) = handoff.map_or((None, None), |(id, origin)| (Some(id), Some(origin)));
        self.record_event(AuditEvent {
            timestamp_ms: now_ms(),
            location: BrowserLocation::Host,
            owner_session: handle.owner_session.clone(),
            handle_id: Some(handle.id.clone()),
            idempotency_key: None,
            handoff_id,
            origin,
            action_kind,
            outcome,
            approval_source,
            artifact_blake3: None,
        });
    }

    pub(super) fn record_event(&self, event: AuditEvent) {
        let sink = self.audit.lock().expect("Host audit sink").0.clone();
        sink.record(event);
    }

    fn finish(&self, handle: &BrowserHandle, waiting: Waiting, resolution: HandoffResolution) -> HandoffState {
        let handoff_id = waiting.id;
        let resolved_at_ms = now_ms();
        let state = match resolution {
            HandoffResolution::Continue => HandoffState::Resumed {
                handoff_id,
                resolved_at_ms,
            },
            HandoffResolution::Reclaim => HandoffState::Reclaimed {
                handoff_id,
                resolved_at_ms,
            },
        };
        let mut history = self.history.lock().expect("Host handoff history");
        if history.len() >= STATE_HISTORY_CAPACITY {
            history.pop_front();
        }
        history.push_back((handle.clone(), state.clone()));
        waiting.state.send_replace(state.clone());
        self.publish(handle, state.clone());
        state
    }

    fn completed(&self, handle: &BrowserHandle, id: &str) -> Result<HandoffState, BrowserError> {
        self.history
            .lock()
            .expect("Host handoff history")
            .iter()
            .rev()
            .find(|(saved, state)| {
                saved == handle
                    && matches!(state,
                        HandoffState::Resumed { handoff_id, .. } | HandoffState::Reclaimed { handoff_id, .. } if handoff_id == id)
            })
            .map(|(_, state)| state.clone())
            .ok_or(BrowserError::HandoffNotActive)
    }
}

impl HostBackend {
    /// Set the metadata-only audit sink used for Host handoff operations.
    ///
    /// # Panics
    /// Panics if the internal audit sink lock has been poisoned.
    #[must_use]
    pub fn with_audit_sink(self, sink: Arc<dyn AuditSink>) -> Self {
        *self.handoffs.audit.lock().expect("Host audit sink") = Audit(sink);
        self
    }

    /// Subscribe to future handoff transitions on this backend.
    #[must_use]
    pub fn subscribe_handoffs(&self) -> broadcast::Receiver<(BrowserHandle, HandoffState)> {
        self.handoffs.events.subscribe()
    }

    pub(super) async fn begin(&self, handle: &BrowserHandle, request: HandoffRequest) -> Result<HandoffState, BrowserError> {
        let (process, tab) = self.tab(handle).await?;
        let _operation = tab.page.operation.lock().await;
        tab.check_agent()?;
        let document = tab.page.document().await?;
        let origin = AuditOrigin::from_url(&document.url).ok_or(BrowserError::OriginOrRpMismatch)?;
        let id = handoff_id()?;
        let seconds = request.timeout_secs.unwrap_or(DEFAULT_TIMEOUT_SECS).clamp(1, MAX_TIMEOUT_SECS);
        let deadline = Instant::now() + Duration::from_secs(seconds);
        let started_at_ms = now_ms();
        let reason = match request.reason {
            HandoffReason::Custom(text) => HandoffReason::Custom(tab.page.clean_text(&text, 256)),
            reason => reason,
        };
        let state = HandoffState::WaitingForHuman {
            handoff_id: id.clone(),
            handle_id: handle.id.clone(),
            origin: origin.as_str().into(),
            reason,
            instructions: tab.page.clean_text(&request.instructions, 2_048),
            started_at_ms,
            expires_at_ms: Some(started_at_ms.saturating_add(seconds * 1_000)),
        };
        let (changes, mut receiver) = watch::channel(state.clone());
        {
            let mut waiting = tab.waiting.lock().expect("Host handoff");
            if tab.page.closed() {
                return Err(BrowserError::HandleNotFound);
            }
            *waiting = Some(Waiting {
                id: id.clone(),
                document: HandoffDocument {
                    origin: origin.clone(),
                    loader: document.loader,
                },
                deadline,
                state: changes,
                cast: None,
            });
            self.handoffs.publish(handle, state.clone());
        }
        let process = Arc::downgrade(&process);
        let tab = Arc::downgrade(&tab);
        let expiry_id = id.clone();
        tokio::spawn(async move {
            if tokio::time::timeout_at(deadline, receiver.changed()).await.is_err()
                && let (Some(process), Some(tab)) = (process.upgrade(), tab.upgrade())
            {
                let _operation = tab.page.operation.lock().await;
                if tab
                    .waiting
                    .lock()
                    .expect("Host handoff")
                    .as_ref()
                    .is_some_and(|waiting| waiting.id == expiry_id)
                {
                    process.reclaim(&tab).await;
                }
            }
        });
        self.handoffs
            .record(handle, Some((id, origin)), AuditActionKind::HandoffBegin, AuditOutcome::Ok, None);
        Ok(state)
    }

    pub(super) async fn wait(&self, handle: &BrowserHandle, id: &str) -> Result<HandoffState, BrowserError> {
        if let Ok((_, tab)) = self.tab(handle).await {
            let state = tab
                .waiting
                .lock()
                .expect("Host handoff")
                .as_ref()
                .filter(|waiting| waiting.id == id)
                .map(|waiting| waiting.state.subscribe());
            if let Some(mut state) = state {
                return state
                    .wait_for(|state| !matches!(state, HandoffState::WaitingForHuman { .. }))
                    .await
                    .map(|state| state.clone())
                    .map_err(|_| BrowserError::HandoffNotActive);
            }
        }
        self.handoffs.completed(handle, id)
    }

    /// Resolve a currently waiting Host handoff. Reclaim closes its isolated tab.
    ///
    /// # Errors
    /// Rejects an inactive handoff or an invalid document when continuing.
    pub async fn resolve_handoff(
        &self,
        handle: &BrowserHandle,
        id: &str,
        resolution: HandoffResolution,
    ) -> Result<HandoffState, BrowserError> {
        let (process, tab) = self.tab(handle).await?;
        let _operation = tab.page.operation.lock().await;
        let metadata = tab.with_waiting(id, |waiting| Ok(waiting.metadata()))?;
        if let Err(error) = tab.stop_cast().await {
            process.reclaim(&tab).await;
            return Err(error);
        }
        if matches!(resolution, HandoffResolution::Reclaim) {
            process.reclaim(&tab).await;
            return self.handoffs.completed(handle, id);
        }
        let result = async {
            tab.page.document().await?;
            tab.with_waiting(id, |_| Ok(()))?;
            tab.page.invalidate_references();
            tab.finish_handoff(resolution).ok_or(BrowserError::HandoffNotActive)
        }
        .await;
        if let Err(error) = &result {
            self.handoffs
                .record(handle, Some(metadata), AuditActionKind::HandoffResolve, error.into(), None);
        }
        result
    }

    /// Refresh trusted form references within the current handoff origin.
    ///
    /// # Errors
    /// Rejects an inactive handoff, a different origin, or a document that changed during inspection.
    pub async fn inspect_forms(&self, handle: &BrowserHandle, handoff_id: &str) -> Result<FormInspection, BrowserError> {
        let (_, tab) = self.tab(handle).await?;
        let _operation = tab.page.operation.lock().await;
        let metadata = tab.with_waiting(handoff_id, |waiting| Ok(waiting.metadata()))?;
        let result = async {
            let document = tab.page.trusted_document(metadata.1.as_str()).await?;
            let inspection = tab.page.inspect_document(&document).await?;
            tab.with_waiting(handoff_id, |waiting| {
                waiting.document.loader = document.loader;
                Ok(inspection)
            })
        }
        .await;
        self.handoffs
            .record(handle, Some(metadata), AuditActionKind::InspectForms, (&result).into(), None);
        result
    }

    /// Apply a single-use, host-approved secret fill to a waiting document.
    ///
    /// # Errors
    /// Rejects an inactive or changed document, an expired or replayed approval, or failed input.
    pub async fn secret_fill(&self, request: SecretFillRequest) -> Result<(), BrowserError> {
        let (_, tab) = self.tab(&request.handle).await?;
        let _operation = tab.page.operation.lock().await;
        let (metadata, binding) = tab.with_waiting(&request.handoff_id, |waiting| Ok((waiting.metadata(), waiting.document.clone())))?;
        let mut approval_source = None;
        let result = async {
            self.handoffs
                .approvals
                .consume(&request.approval_id, request.expires_at_ms, now_ms())?;
            let source = format!("remote_approval:{}", request.approval_id);
            approval_source = (!request.operation.contains_secret_in(&source)).then(|| tab.page.redact_text(&source));
            let document = binding.current(&tab).await?;
            tab.with_waiting(&request.handoff_id, |_| Ok(()))?;
            tab.page.fill_document(&document, request.operation).await
        }
        .await;
        self.handoffs.record(
            &request.handle,
            Some(metadata),
            AuditActionKind::SecretFill,
            (&result).into(),
            approval_source,
        );
        result
    }

    /// Start an authenticated human frame stream for a waiting Host tab.
    ///
    /// # Errors
    /// Rejects an inactive handoff, invalid config, or a document that left the handoff origin.
    pub async fn start_screencast(
        &self,
        handle: &BrowserHandle,
        id: &str,
        config: ScreencastConfig,
    ) -> Result<broadcast::Receiver<ScreenshotArtifact>, BrowserError> {
        let (process, tab) = self.tab(handle).await?;
        let _operation = tab.page.operation.lock().await;
        let (metadata, binding, deadline) =
            tab.with_waiting(id, |waiting| Ok((waiting.metadata(), waiting.document.clone(), waiting.deadline)))?;
        let result = async {
            config.validate()?;
            if tab.cast_active() {
                return Err(BrowserError::PolicyDenied("a human screencast is already active".into()));
            }
            if let Err(error) = tab.stop_cast().await {
                process.reclaim(&tab).await;
                return Err(error);
            }
            binding.current(&tab).await?;
            let transport = PipeTransport {
                session: tab.session.clone(),
                pipe: process.pipe.clone(),
            };
            let handoffs = self.handoffs.clone();
            let handle = handle.clone();
            let stopped_metadata = metadata.clone();
            let (cast, receiver, started) = Screencast::start(transport, binding.loader, config, deadline, move |result| {
                handoffs.record(
                    &handle,
                    Some(stopped_metadata),
                    AuditActionKind::HandoffScreencastStop,
                    result.into(),
                    None,
                );
            });
            tab.with_waiting(id, |waiting| {
                waiting.cast = Some(cast);
                Ok(())
            })?;
            started
                .await
                .map_err(|_| BrowserError::BackendUnavailable("screencast start failed".into()))??;
            Ok(receiver)
        }
        .await;
        self.handoffs.record(
            handle,
            Some(metadata),
            AuditActionKind::HandoffScreencastStart,
            (&result).into(),
            None,
        );
        result
    }

    /// Deliver authenticated human input to an active Host screencast.
    /// Mouse coordinates are in CSS viewport pixels.
    ///
    /// # Errors
    /// Rejects inactive or changed documents and invalid input.
    pub async fn screencast_input(&self, handle: &BrowserHandle, id: &str, event: HumanInputEvent) -> Result<(), BrowserError> {
        let (_, tab) = self.tab(handle).await?;
        let _operation = tab.page.operation.lock().await;
        let binding = tab.with_waiting(id, |waiting| {
            if !waiting.cast.as_ref().is_some_and(Screencast::running) {
                return Err(BrowserError::HandoffNotActive);
            }
            Ok(waiting.document.clone())
        })?;
        let document = binding.current(&tab).await?;
        tab.with_waiting(id, |_| Ok(()))?;
        tab.page.input_document(&document, event).await
    }

    /// Stop a Host screencast while the handoff remains pending.
    ///
    /// # Errors
    /// Rejects an inactive handoff or failed stream cleanup.
    pub async fn stop_screencast(&self, handle: &BrowserHandle, id: &str) -> Result<(), BrowserError> {
        let (process, tab) = self.tab(handle).await?;
        let _operation = tab.page.operation.lock().await;
        tab.with_waiting(id, |_| Ok(()))?;
        let result = tab.stop_cast().await;
        if result.is_err() {
            process.reclaim(&tab).await;
        }
        result
    }
}

impl HostTab {
    fn with_waiting<T>(&self, id: &str, apply: impl FnOnce(&mut Waiting) -> Result<T, BrowserError>) -> Result<T, BrowserError> {
        let mut slot = self.waiting.lock().expect("Host handoff");
        let waiting = slot
            .as_mut()
            .filter(|waiting| waiting.id == id && Instant::now() < waiting.deadline && !self.page.closed())
            .ok_or(BrowserError::HandoffNotActive)?;
        apply(waiting)
    }

    pub(super) fn pending(&self) -> Option<HandoffState> {
        self.waiting
            .lock()
            .expect("Host handoff")
            .as_ref()
            .map(|waiting| waiting.state.borrow().clone())
    }

    pub(super) fn check_agent(&self) -> Result<(), BrowserError> {
        if self.pending().is_some() {
            return Err(BrowserError::HandoffPending);
        }
        if self.page.closed() {
            return Err(BrowserError::HandoffReclaimed);
        }
        Ok(())
    }

    pub(super) fn finish_handoff(&self, resolution: HandoffResolution) -> Option<HandoffState> {
        let handle = self.page.handle();
        let (state, metadata) = {
            let mut slot = self.waiting.lock().expect("Host handoff");
            let waiting = slot.take()?;
            let metadata = waiting.metadata();
            (self.handoffs.finish(handle, waiting, resolution), metadata)
        };
        self.handoffs
            .record(handle, Some(metadata), AuditActionKind::HandoffResolve, AuditOutcome::Ok, None);
        Some(state)
    }

    pub(super) fn cast_active(&self) -> bool {
        self.waiting
            .lock()
            .expect("Host handoff")
            .as_ref()
            .and_then(|waiting| waiting.cast.as_ref())
            .is_some_and(Screencast::running)
    }

    pub(super) async fn stop_cast(&self) -> Result<(), BrowserError> {
        let completed = self
            .waiting
            .lock()
            .expect("Host handoff")
            .as_mut()
            .and_then(|waiting| waiting.cast.as_mut())
            .map(Screencast::stopping);
        if let Some(completed) = completed {
            wait_stopped(completed).await?;
        }
        Ok(())
    }

    pub(super) fn cast_event(&self, method: &str, params: &serde_json::Value) {
        let mut slot = self.waiting.lock().expect("Host handoff");
        let Some(waiting) = slot.as_mut() else { return };
        let Some(cast) = waiting.cast.as_mut() else { return };
        match method {
            "Page.screencastFrame" if Instant::now() < waiting.deadline => cast.frame(params),
            "Page.frameNavigated"
                if params["frame"]["parentId"].is_null()
                    && params["frame"]["loaderId"].as_str() != Some(waiting.document.loader.as_str()) =>
            {
                cast.cancel();
            }
            _ => {}
        }
    }
}

impl HostProcess {
    async fn reclaim(&self, tab: &HostTab) {
        let _ = tab.stop_cast().await;
        tab.mark_closed();
        let _ = self.close_target(&tab.page.handle().id).await;
    }
}

pub(super) fn blank_view(handle: BrowserHandle, state: HandoffState) -> PageView {
    PageView {
        handle,
        url: String::new(),
        title: String::new(),
        epoch: 0,
        viewport: ViewportMetrics::default(),
        view: ObserveView::Minimal,
        content: None,
        content_truncated: false,
        diagnostics_truncated: false,
        screenshot: None,
        downloads: Vec::new(),
        diagnostics: DiagnosticsBatch::default(),
        next_diag_cursor: 0,
        handoff: Some(state),
    }
}

fn handoff_id() -> Result<String, BrowserError> {
    let mut random = [0; 16];
    getrandom::fill(&mut random).map_err(|_| BrowserError::Io("could not generate browser handoff ID".into()))?;
    Ok(format!("{:032x}", u128::from_ne_bytes(random)))
}
