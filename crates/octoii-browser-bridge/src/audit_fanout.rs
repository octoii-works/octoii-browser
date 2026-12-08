use std::{fmt, sync::Arc};

use octoii_browser_core::{AuditEvent, AuditSink};
use tokio::sync::broadcast;

use crate::{ControlEvent, ControlSubscription};

const AUDIT_CAPACITY: usize = 256;

/// Broadcasts live audit metadata and optionally records it in another sink.
pub struct AuditFanout {
    events: broadcast::Sender<ControlEvent>,
    sink: Option<Arc<dyn AuditSink>>,
}

impl AuditFanout {
    #[must_use]
    pub fn new(sink: Option<Arc<dyn AuditSink>>) -> Self {
        Self {
            events: broadcast::channel(AUDIT_CAPACITY).0,
            sink,
        }
    }

    /// Receives events published after subscription, skipping any overwritten by newer events.
    #[must_use]
    pub fn subscribe(&self) -> Box<dyn ControlSubscription> {
        Box::new(self.events.subscribe())
    }
}

impl Default for AuditFanout {
    fn default() -> Self {
        Self::new(None)
    }
}

impl fmt::Debug for AuditFanout {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuditFanout").finish_non_exhaustive()
    }
}

impl AuditSink for AuditFanout {
    fn record(&self, event: AuditEvent) {
        if let Some(sink) = &self.sink {
            sink.record(event.clone());
        }
        let _ = self.events.send(ControlEvent::Audit { event });
    }
}

#[cfg(test)]
mod tests {
    use octoii_browser_core::{AuditActionKind, AuditOutcome, BrowserLocation};

    use super::*;

    fn event(timestamp_ms: u64) -> AuditEvent {
        AuditEvent {
            timestamp_ms,
            location: BrowserLocation::Host,
            owner_session: None,
            handle_id: None,
            idempotency_key: None,
            handoff_id: None,
            origin: None,
            action_kind: AuditActionKind::Open,
            outcome: AuditOutcome::Ok,
            approval_source: None,
            artifact_blake3: None,
        }
    }

    #[tokio::test]
    async fn each_subscriber_skips_only_its_overwritten_events() {
        let audit = AuditFanout::default();
        audit.record(event(0));
        let mut fast = audit.subscribe();
        let mut slow = audit.subscribe();
        for sequence in 1..=300 {
            audit.record(event(sequence));
            let Some(ControlEvent::Audit { event }) = fast.next().await else {
                panic!("expected audit event");
            };
            assert_eq!(event.timestamp_ms, sequence);
        }
        drop(audit);
        assert!(fast.next().await.is_none());
        for sequence in 45..=300 {
            let Some(ControlEvent::Audit { event }) = slow.next().await else {
                panic!("expected audit event");
            };
            assert_eq!(event.timestamp_ms, sequence);
        }
        assert!(slow.next().await.is_none());
    }
}
