use std::{collections::HashSet, sync::Mutex};

use octoii_browser_core::BrowserError;

/// Approval IDs are single-use within the daemon. Hosts issue IDs outside the
/// agent tool surface and communicate through the authenticated control channel.
#[derive(Debug, Default)]
pub struct ApprovalLedger {
    spent: Mutex<HashSet<blake3::Hash>>,
}

impl ApprovalLedger {
    /// # Errors
    /// Rejects expired or malformed approvals.
    pub fn validate(id: &str, expires_at_ms: Option<u64>, now_ms: u64) -> Result<(), BrowserError> {
        if id.is_empty()
            || id.len() > 128
            || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
            || expires_at_ms.is_some_and(|deadline| deadline <= now_ms)
        {
            return Err(BrowserError::ApprovalExpiredOrReplayed);
        }
        Ok(())
    }

    /// # Errors
    /// Rejects expired, malformed or already-consumed approvals.
    pub fn consume(&self, id: &str, expires_at_ms: Option<u64>, now_ms: u64) -> Result<(), BrowserError> {
        Self::validate(id, expires_at_ms, now_ms)?;
        let mut spent = self
            .spent
            .lock()
            .map_err(|_| BrowserError::BackendUnavailable("approval state unavailable".into()))?;
        let digest = blake3::hash(id.as_bytes());
        if spent.contains(&digest) {
            return Err(BrowserError::ApprovalExpiredOrReplayed);
        }
        if spent.len() >= 65_536 {
            return Err(BrowserError::PolicyDenied("approval ledger is full".into()));
        }
        spent.insert(digest);
        Ok(())
    }
}
