use std::{collections::HashMap, sync::Mutex};

use octoii_browser_core::{BrowserError, PasskeyRecordMeta};
use zeroize::Zeroizing;

/// Storage for site credentials created specifically for this agent.
pub trait PasskeyVault: Send + Sync {
    /// # Errors
    /// Rejects duplicate credentials or a failed vault write.
    fn store_key(&self, meta: PasskeyRecordMeta, key: Zeroizing<Vec<u8>>) -> Result<(), BrowserError>;
    /// # Errors
    /// Rejects missing credentials or unavailable storage.
    fn load_key(&self, id: &str) -> Result<Zeroizing<Vec<u8>>, BrowserError>;
    /// # Errors
    /// Rejects missing credentials, regressing counters, or a failed vault write.
    fn increment_sign_count(&self, id: &str, count: u32) -> Result<(), BrowserError>;
    /// # Errors
    /// Returns a vault error when the inventory cannot be read safely.
    fn list_meta(&self) -> Result<Vec<PasskeyRecordMeta>, BrowserError>;
    /// # Errors
    /// Returns a vault error when the credential cannot be removed.
    fn revoke(&self, id: &str) -> Result<(), BrowserError>;
}

type CredentialMap = HashMap<String, (PasskeyRecordMeta, Zeroizing<Vec<u8>>)>;

#[derive(Default)]
pub struct MemoryPasskeyVault {
    entries: Mutex<CredentialMap>,
}

impl std::fmt::Debug for MemoryPasskeyVault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoryPasskeyVault").finish_non_exhaustive()
    }
}

impl PasskeyVault for MemoryPasskeyVault {
    fn store_key(&self, meta: PasskeyRecordMeta, key: Zeroizing<Vec<u8>>) -> Result<(), BrowserError> {
        let mut entries = self.entries.lock().map_err(|_| unavailable())?;
        if entries.contains_key(&meta.credential_id_b64url) {
            return Err(BrowserError::PolicyDenied("passkey already exists".into()));
        }
        entries.insert(meta.credential_id_b64url.clone(), (meta, key));
        Ok(())
    }

    fn load_key(&self, id: &str) -> Result<Zeroizing<Vec<u8>>, BrowserError> {
        self.entries
            .lock()
            .map_err(|_| unavailable())?
            .get(id)
            .map(|(_, key)| key.clone())
            .ok_or_else(no_credential)
    }

    fn increment_sign_count(&self, id: &str, count: u32) -> Result<(), BrowserError> {
        let mut entries = self.entries.lock().map_err(|_| unavailable())?;
        let (meta, _) = entries.get_mut(id).ok_or_else(no_credential)?;
        update_count(meta, count)
    }

    fn list_meta(&self) -> Result<Vec<PasskeyRecordMeta>, BrowserError> {
        let mut entries: Vec<_> = self
            .entries
            .lock()
            .map_err(|_| unavailable())?
            .values()
            .map(|(meta, _)| meta.clone())
            .collect();
        entries.sort_by(|left, right| left.credential_id_b64url.cmp(&right.credential_id_b64url));
        Ok(entries)
    }

    fn revoke(&self, id: &str) -> Result<(), BrowserError> {
        self.entries.lock().map_err(|_| unavailable())?.remove(id);
        Ok(())
    }
}

pub(super) fn update_count(meta: &mut PasskeyRecordMeta, count: u32) -> Result<(), BrowserError> {
    if count <= meta.sign_count {
        return Err(BrowserError::PolicyDenied("passkey signing counter did not advance".into()));
    }
    meta.sign_count = count;
    Ok(())
}

fn no_credential() -> BrowserError {
    BrowserError::PolicyDenied("passkey is not available".into())
}

fn unavailable() -> BrowserError {
    BrowserError::BackendUnavailable("passkey vault is unavailable".into())
}

#[cfg(target_os = "macos")]
mod macos {
    use super::{BrowserError, Mutex, PasskeyRecordMeta, PasskeyVault, Zeroizing, no_credential, unavailable, update_count};
    use security_framework::{
        item::{ItemClass, ItemSearchOptions, Limit, SearchResult},
        passwords::{PasswordOptions, delete_generic_password, generic_password, set_generic_password},
    };

    const SERVICE: &str = "io.octoii.browser.agent-passkey";
    const METADATA: &str = "io.octoii.browser.agent-passkey.metadata";
    const NOT_FOUND: i32 = -25_300;

    #[derive(Debug, Default)]
    pub struct KeychainPasskeyVault {
        operation: Mutex<()>,
    }

    impl PasskeyVault for KeychainPasskeyVault {
        fn store_key(&self, meta: PasskeyRecordMeta, key: Zeroizing<Vec<u8>>) -> Result<(), BrowserError> {
            let _access = self.operation.lock().map_err(|_| unavailable())?;
            let id = &meta.credential_id_b64url;
            match generic_password(PasswordOptions::new_generic_password(METADATA, id)) {
                Ok(_) => return Err(BrowserError::PolicyDenied("passkey already exists".into())),
                Err(error) if error.code() == NOT_FOUND => {}
                Err(_) => return Err(unavailable()),
            }
            set_generic_password(SERVICE, id, &key).map_err(|_| unavailable())?;
            if let Err(error) = store_meta(&meta) {
                let _ = delete_generic_password(SERVICE, id);
                return Err(error);
            }
            Ok(())
        }

        fn load_key(&self, id: &str) -> Result<Zeroizing<Vec<u8>>, BrowserError> {
            let _access = self.operation.lock().map_err(|_| unavailable())?;
            generic_password(PasswordOptions::new_generic_password(SERVICE, id))
                .map(Zeroizing::new)
                .map_err(|error| {
                    if error.code() == NOT_FOUND {
                        no_credential()
                    } else {
                        unavailable()
                    }
                })
        }

        fn increment_sign_count(&self, id: &str, count: u32) -> Result<(), BrowserError> {
            let _access = self.operation.lock().map_err(|_| unavailable())?;
            let data = generic_password(PasswordOptions::new_generic_password(METADATA, id)).map_err(|_| no_credential())?;
            let mut meta: PasskeyRecordMeta = serde_json::from_slice(&data).map_err(|_| unavailable())?;
            update_count(&mut meta, count)?;
            store_meta(&meta)
        }

        fn list_meta(&self) -> Result<Vec<PasskeyRecordMeta>, BrowserError> {
            let _access = self.operation.lock().map_err(|_| unavailable())?;
            let found = match ItemSearchOptions::new()
                .class(ItemClass::generic_password())
                .service(METADATA)
                .load_data(true)
                .limit(Limit::All)
                .search()
            {
                Ok(items) => items,
                Err(error) if error.code() == NOT_FOUND => return Ok(Vec::new()),
                Err(_) => return Err(unavailable()),
            };
            found
                .into_iter()
                .map(|item| match item {
                    SearchResult::Data(data) => serde_json::from_slice(&data).map_err(|_| unavailable()),
                    _ => Err(unavailable()),
                })
                .collect()
        }

        fn revoke(&self, id: &str) -> Result<(), BrowserError> {
            let _access = self.operation.lock().map_err(|_| unavailable())?;
            for service in [SERVICE, METADATA] {
                match delete_generic_password(service, id) {
                    Ok(()) => {}
                    Err(error) if error.code() == NOT_FOUND => {}
                    Err(_) => return Err(unavailable()),
                }
            }
            Ok(())
        }
    }

    fn store_meta(meta: &PasskeyRecordMeta) -> Result<(), BrowserError> {
        let bytes = serde_json::to_vec(meta).map_err(|_| unavailable())?;
        set_generic_password(METADATA, &meta.credential_id_b64url, &bytes).map_err(|_| unavailable())
    }
}

#[cfg(target_os = "macos")]
pub use macos::KeychainPasskeyVault;
