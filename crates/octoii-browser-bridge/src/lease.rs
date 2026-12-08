use std::{
    collections::{HashMap, VecDeque},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use crate::daemon::NativeTabTransport;
use octoii_browser_cdp::{CdpPage, PageScope, TabSlot, UploadPolicy};
use octoii_browser_core::{
    BrowserError, BrowserHandle, BrowserLocation, HandoffReason, HandoffRequest, HandoffResolution, HandoffState, Sanitizer,
};
use tokio::{
    sync::{Mutex, watch},
    time::Instant,
};
use url::Origin;

const DEFAULT_IDLE: Duration = Duration::from_mins(15);
const DEFAULT_HANDOFF: Duration = Duration::from_mins(5);
pub(crate) const MAX_HANDOFF_SECS: u64 = 3_600;

#[derive(Debug)]
pub(crate) enum TabLeaseKind {
    AgentOwned { idle_ttl: Duration },
    UserLent,
}

#[derive(Debug)]
pub(crate) struct TabLease {
    pub(crate) page: Arc<CdpPage<NativeTabTransport>>,
    pub(crate) remote_id: Option<String>,
    pub(crate) handoff_loader: Option<String>,
    pub(crate) ready: bool,
    pub(crate) children: VecDeque<BrowserHandle>,
    pub(crate) kind: TabLeaseKind,
    pub(crate) origin: Origin,
    pub(crate) operations: Arc<Mutex<()>>,
    state: watch::Sender<HandoffState>,
    deadline: Option<Instant>,
    last_used: Instant,
    _slot: TabSlot,
}

impl TabLease {
    pub(crate) fn handle(&self) -> &BrowserHandle {
        self.page.handle()
    }

    pub(crate) fn waiting(&self) -> bool {
        matches!(*self.state.borrow(), HandoffState::WaitingForHuman { .. })
    }

    pub(crate) fn check_active(&self) -> Result<(), BrowserError> {
        if self.waiting() {
            Err(BrowserError::HandoffPending)
        } else {
            Ok(())
        }
    }

    pub(crate) fn expired(&self, now: Instant) -> bool {
        if self.waiting() {
            self.deadline.is_some_and(|deadline| deadline <= now)
        } else {
            matches!(self.kind, TabLeaseKind::AgentOwned { idle_ttl } if now.duration_since(self.last_used) >= idle_ttl)
        }
    }

    pub(crate) fn state(&self) -> HandoffState {
        self.state.borrow().clone()
    }

    pub(crate) fn waiting_origin(&self, handoff_id: &str) -> Result<String, BrowserError> {
        match self.state() {
            HandoffState::WaitingForHuman {
                handoff_id: current,
                origin,
                ..
            } if current == handoff_id && self.deadline.is_some_and(|deadline| deadline > Instant::now()) => Ok(origin),
            _ => Err(BrowserError::HandoffNotActive),
        }
    }

    pub(crate) fn check_origin(&self, origin: &Origin) -> Result<(), BrowserError> {
        if origin != &self.origin {
            return Err(BrowserError::PolicyDenied("leased tab left its granted origin".into()));
        }
        Ok(())
    }

    fn touch(&mut self) {
        self.last_used = Instant::now();
    }
}

#[derive(Debug)]
struct Resolved {
    handle: BrowserHandle,
    state: watch::Receiver<HandoffState>,
}

#[derive(Debug, Default)]
pub(crate) struct TabLeaseTable {
    by_tab: HashMap<i64, TabLease>,
    revoked: VecDeque<Resolved>,
}

impl TabLeaseTable {
    pub(crate) fn insert_agent(
        &mut self,
        tab_id: i64,
        ttl: Option<u64>,
        slot: TabSlot,
        origin: Origin,
        transport: NativeTabTransport,
        uploads: UploadPolicy,
    ) -> Result<Arc<CdpPage<NativeTabTransport>>, BrowserError> {
        let idle_ttl = ttl.map_or(DEFAULT_IDLE, |ttl| Duration::from_secs(ttl.clamp(1, 86_400)));
        self.insert(tab_id, TabLeaseKind::AgentOwned { idle_ttl }, slot, origin, transport, uploads)
    }

    pub(crate) fn insert_lent(
        &mut self,
        tab_id: i64,
        slot: TabSlot,
        origin: Origin,
        transport: NativeTabTransport,
        uploads: UploadPolicy,
    ) -> Result<Arc<CdpPage<NativeTabTransport>>, BrowserError> {
        self.insert(tab_id, TabLeaseKind::UserLent, slot, origin, transport, uploads)
    }

    fn insert(
        &mut self,
        tab_id: i64,
        kind: TabLeaseKind,
        slot: TabSlot,
        origin: Origin,
        transport: NativeTabTransport,
        uploads: UploadPolicy,
    ) -> Result<Arc<CdpPage<NativeTabTransport>>, BrowserError> {
        if tab_id < 0 || self.by_tab.contains_key(&tab_id) {
            return Err(BrowserError::Protocol("invalid or already leased browser tab".into()));
        }
        let handle = BrowserHandle {
            id: nonce()?,
            location: BrowserLocation::UserBrowser,
            target_id: tab_id.to_string(),
            created_at_ms: now_ms(),
            owner_session: slot.owner_session().map(str::to_owned),
        };
        let page = Arc::new(CdpPage::new(handle, transport, PageScope::Leased(origin.clone()), uploads));
        self.by_tab.insert(
            tab_id,
            TabLease {
                page: page.clone(),
                remote_id: None,
                handoff_loader: None,
                ready: false,
                children: VecDeque::new(),
                kind,
                origin,
                operations: Arc::new(Mutex::new(())),
                state: watch::channel(HandoffState::Active).0,
                deadline: None,
                last_used: Instant::now(),
                _slot: slot,
            },
        );
        Ok(page)
    }

    pub(crate) fn get(&self, handle: &BrowserHandle) -> Result<(i64, &TabLease), BrowserError> {
        let id = handle.target_id.parse().map_err(|_| BrowserError::TabNotLeased)?;
        let lease = self.by_tab.get(&id).filter(|lease| lease.ready).ok_or(BrowserError::TabNotLeased)?;
        if lease.handle().owner_session != handle.owner_session {
            return Err(BrowserError::PolicyDenied("tab belongs to another session".into()));
        }
        if lease.handle() != handle {
            return Err(BrowserError::TabNotLeased);
        }
        Ok((id, lease))
    }

    pub(crate) fn tab(&self, tab_id: i64) -> Result<&TabLease, BrowserError> {
        self.by_tab.get(&tab_id).ok_or(BrowserError::TabNotLeased)
    }

    pub(crate) fn tab_mut(&mut self, id: i64) -> Result<&mut TabLease, BrowserError> {
        self.by_tab.get_mut(&id).ok_or(BrowserError::TabNotLeased)
    }

    pub(crate) fn remote_tabs(&self) -> Vec<(i64, String)> {
        self.by_tab
            .iter()
            .filter_map(|(id, lease)| lease.remote_id.as_ref().map(|remote| (*id, remote.clone())))
            .collect()
    }

    pub(crate) fn touch(&mut self, tab_id: i64) {
        if let Some(lease) = self.by_tab.get_mut(&tab_id) {
            lease.touch();
        }
    }

    pub(crate) fn list(&self, owner_session: Option<&str>) -> Vec<BrowserHandle> {
        let mut handles: Vec<_> = self
            .by_tab
            .values()
            .filter(|lease| lease.ready)
            .filter(|lease| {
                owner_session.is_none_or(|owner| {
                    lease.handle().owner_session.as_deref() == Some(owner)
                        || matches!(lease.kind, TabLeaseKind::UserLent) && lease.handle().owner_session.is_none()
                })
            })
            .map(|lease| lease.handle().clone())
            .collect();
        handles.sort_unstable_by(|left, right| left.id.cmp(&right.id));
        handles
    }

    pub(crate) fn session_handles(&self, owner_session: &str) -> Vec<BrowserHandle> {
        self.by_tab
            .values()
            .filter(|lease| lease.handle().owner_session.as_deref() == Some(owner_session))
            .map(|lease| lease.handle().clone())
            .collect()
    }

    pub(crate) fn begin(&mut self, tab_id: i64, request: HandoffRequest) -> Result<HandoffState, BrowserError> {
        let lease = self.by_tab.get_mut(&tab_id).ok_or(BrowserError::TabNotLeased)?;
        lease.check_active()?;
        let timeout = request
            .timeout_secs
            .map_or(DEFAULT_HANDOFF, |seconds| Duration::from_secs(seconds.clamp(1, MAX_HANDOFF_SECS)));
        let reason = match request.reason {
            HandoffReason::Custom(reason) => HandoffReason::Custom(Sanitizer::sanitize_text(&reason, 256).0),
            reason => reason,
        };
        let state = HandoffState::WaitingForHuman {
            handoff_id: nonce()?,
            handle_id: lease.handle().id.clone(),
            origin: lease.origin.ascii_serialization(),
            expires_at_ms: Some(now_ms().saturating_add(u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX))),
            reason,
            instructions: Sanitizer::sanitize_text(&request.instructions, 2_048).0,
            started_at_ms: now_ms(),
        };
        lease.deadline = Some(Instant::now() + timeout);
        lease.handoff_loader = None;
        lease.state.send_replace(state.clone());
        Ok(state)
    }

    pub(crate) fn wait(&self, handle: &BrowserHandle, handoff_id: &str) -> Result<watch::Receiver<HandoffState>, BrowserError> {
        let state = if let Ok((_, lease)) = self.get(handle) {
            lease.state.subscribe()
        } else {
            self.revoked
                .iter()
                .rev()
                .find(|record| record.handle == *handle)
                .ok_or(BrowserError::TabNotLeased)?
                .state
                .clone()
        };
        if state_id(&state.borrow()) != Some(handoff_id) {
            return Err(BrowserError::HandleNotFound);
        }
        Ok(state)
    }

    pub(crate) fn resolve(&mut self, tab_id: i64, id: &str, resolution: HandoffResolution) {
        if self
            .by_tab
            .get(&tab_id)
            .is_none_or(|lease| !lease.waiting() || state_id(&lease.state.borrow()) != Some(id))
        {
            return;
        }
        match resolution {
            HandoffResolution::Continue => {
                if let Some(lease) = self.by_tab.get_mut(&tab_id) {
                    lease.deadline = None;
                    lease.handoff_loader = None;
                    lease.touch();
                    lease.state.send_replace(HandoffState::Resumed {
                        handoff_id: id.into(),
                        resolved_at_ms: now_ms(),
                    });
                }
            }
            HandoffResolution::Reclaim => self.revoke(tab_id),
        }
    }

    pub(crate) fn revoke(&mut self, tab_id: i64) {
        let Some(lease) = self.by_tab.remove(&tab_id) else {
            return;
        };
        lease.page.mark_closed();
        if let Some(id) = state_id(&lease.state()).map(str::to_owned) {
            if lease.waiting() {
                lease.state.send_replace(HandoffState::Reclaimed {
                    handoff_id: id,
                    resolved_at_ms: now_ms(),
                });
            }
            if self.revoked.len() >= 256 {
                self.revoked.pop_front();
            }
            self.revoked.push_back(Resolved {
                handle: lease.handle().clone(),
                state: lease.state.subscribe(),
            });
        }
    }

    pub(crate) fn ready(&mut self, tab_id: i64) -> Result<(), BrowserError> {
        self.by_tab.get_mut(&tab_id).ok_or(BrowserError::TabNotLeased)?.ready = true;
        Ok(())
    }

    pub(crate) fn ready_child(&mut self, opener: i64, child_id: i64) -> Result<(), BrowserError> {
        let child = self.tab(child_id)?.handle().clone();
        let lease = self.by_tab.get_mut(&opener).ok_or(BrowserError::TabNotLeased)?;
        lease.check_active()?;
        if lease.children.len() >= 32 {
            lease.children.pop_front();
        }
        lease.children.push_back(child);
        self.ready(child_id)
    }

    pub(crate) fn take_child(&mut self, tab_id: i64) -> Option<BrowserHandle> {
        loop {
            let child = self.by_tab.get_mut(&tab_id)?.children.pop_front()?;
            if self.get(&child).is_ok() {
                return Some(child);
            }
        }
    }

    pub(crate) fn expired(&self) -> Vec<i64> {
        let now = Instant::now();
        self.by_tab
            .iter()
            .filter_map(|(tab, lease)| lease.expired(now).then_some(*tab))
            .collect()
    }
}

pub(crate) fn state_id(state: &HandoffState) -> Option<&str> {
    match state {
        HandoffState::WaitingForHuman { handoff_id, .. }
        | HandoffState::Resumed { handoff_id, .. }
        | HandoffState::Reclaimed { handoff_id, .. } => Some(handoff_id),
        HandoffState::Active => None,
    }
}

fn nonce() -> Result<String, BrowserError> {
    let mut random = [0_u8; 16];
    getrandom::fill(&mut random).map_err(|_| BrowserError::Io("could not generate browser lease ID".into()))?;
    Ok(format!("{:032x}", u128::from_ne_bytes(random)))
}

fn now_ms() -> u64 {
    u64::try_from(SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis()).unwrap_or(u64::MAX)
}
