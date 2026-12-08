use std::{
    collections::HashMap,
    sync::{Arc, Mutex, Weak},
};

use octoii_browser_core::BrowserError;
use tokio::sync::{OwnedRwLockReadGuard, OwnedRwLockWriteGuard, OwnedSemaphorePermit, RwLock, Semaphore};

/// Capacity and lifecycle coordination for tabs belonging to the same session.
#[derive(Debug)]
pub struct TabQuota {
    limit: usize,
    owners: Mutex<HashMap<Option<String>, Weak<Owner>>>,
}

#[derive(Debug)]
struct Owner {
    session: Option<String>,
    slots: Arc<Semaphore>,
    opening: Arc<RwLock<()>>,
}

/// A quota slot held until a tab is removed.
#[derive(Debug)]
pub struct TabSlot {
    _permit: Arc<OwnedSemaphorePermit>,
    owner: Arc<Owner>,
}

impl TabSlot {
    #[must_use]
    pub fn owner_session(&self) -> Option<&str> {
        self.owner.session.as_deref()
    }
}

/// Prevents session cleanup from overtaking tab creation or adoption.
#[derive(Debug)]
pub struct TabOpening {
    _permit: Arc<OwnedSemaphorePermit>,
    _guard: OwnedRwLockReadGuard<()>,
    _owner: Arc<Owner>,
}

/// Prevents new tabs from being admitted while a session is being closed.
#[derive(Debug)]
pub struct TabCascade {
    _guard: OwnedRwLockWriteGuard<()>,
    _owner: Arc<Owner>,
}

impl TabQuota {
    pub const DEFAULT_LIMIT: usize = 8;

    /// # Errors
    /// Returns an error if the tab limit is outside the supported range.
    pub fn new(limit: usize) -> Result<Self, BrowserError> {
        if !(1..=32).contains(&limit) {
            return Err(BrowserError::PolicyDenied("session tab limit must be between 1 and 32".into()));
        }
        Ok(Self {
            limit,
            owners: Mutex::default(),
        })
    }

    fn owner(&self, session: Option<&str>) -> Arc<Owner> {
        let session = session.map(str::to_owned);
        let mut owners = self.owners.lock().expect("tab quota owners");
        if let Some(owner) = owners.get(&session).and_then(Weak::upgrade) {
            return owner;
        }
        owners.retain(|_, owner| owner.strong_count() != 0);
        let owner = Arc::new(Owner {
            session: session.clone(),
            slots: Arc::new(Semaphore::new(self.limit)),
            opening: Arc::new(RwLock::new(())),
        });
        owners.insert(session, Arc::downgrade(&owner));
        owner
    }

    /// Reserve before creating a tab or starting popup initialization.
    ///
    /// # Errors
    /// Returns an error if the quota is exhausted or the session is being closed.
    pub fn reserve(&self, session: Option<&str>) -> Result<(TabSlot, TabOpening), BrowserError> {
        let owner = self.owner(session);
        let guard = owner
            .opening
            .clone()
            .try_read_owned()
            .map_err(|_| BrowserError::PolicyDenied("session tabs are being closed".into()))?;
        let permit = owner
            .slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| BrowserError::PolicyDenied("session tab quota exceeded".into()))?;
        let permit = Arc::new(permit);
        Ok((
            TabSlot {
                _permit: permit.clone(),
                owner: owner.clone(),
            },
            TabOpening {
                _permit: permit,
                _guard: guard,
                _owner: owner,
            },
        ))
    }

    pub async fn cascade(&self, session: &str) -> TabCascade {
        let owner = self.owner(Some(session));
        let guard = owner.opening.clone().write_owned().await;
        TabCascade {
            _guard: guard,
            _owner: owner,
        }
    }
}
