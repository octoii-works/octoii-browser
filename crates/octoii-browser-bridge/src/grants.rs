use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use octoii_browser_core::{BrowserError, OriginPolicy};
use url::Url;

/// In-process authority for a trusted host to approve an origin temporarily.
#[derive(Debug, Default, Clone)]
pub struct OriginGrants {
    approved: Arc<Mutex<HashMap<String, Instant>>>,
}

impl OriginGrants {
    /// Grant an exact HTTP(S) origin for new tabs, subject to the daemon's address policy.
    /// Existing leases keep their own expiry and can be reclaimed normally.
    ///
    /// # Errors
    /// Returns an error for an invalid origin or duration.
    pub fn grant(&self, origin: &str, duration: Duration) -> Result<(), BrowserError> {
        if duration.is_zero() || duration > Duration::from_hours(1) {
            return Err(BrowserError::PolicyDenied(
                "origin grant duration must be between zero and one hour".into(),
            ));
        }
        let origin = exact_origin(origin)?;
        let mut grants = self
            .approved
            .lock()
            .map_err(|_| BrowserError::BackendUnavailable("origin grants unavailable".into()))?;
        let now = Instant::now();
        grants.retain(|_, deadline| *deadline > now);
        if grants.len() >= 256 && !grants.contains_key(&origin) {
            return Err(BrowserError::PayloadTooLarge);
        }
        grants.insert(origin, now + duration);
        Ok(())
    }

    pub(crate) fn contains(&self, origin: &str) -> bool {
        self.approved
            .lock()
            .is_ok_and(|grants| grants.get(origin).is_some_and(|deadline| *deadline > Instant::now()))
    }
}

pub(crate) fn exact_origin(raw: &str) -> Result<String, BrowserError> {
    if raw.len() > 2048 || raw.contains('*') {
        return Err(BrowserError::InvalidUrl);
    }
    let url: Url = OriginPolicy::default().check_user_lent_url(raw)?;
    if url.path() != "/" || url.query().is_some() || url.fragment().is_some() {
        return Err(BrowserError::InvalidUrl);
    }
    Ok(url.origin().ascii_serialization())
}
