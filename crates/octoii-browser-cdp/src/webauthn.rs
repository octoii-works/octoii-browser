use std::sync::Arc;

use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use octoii_browser_core::{
    AuditActionKind, AuditEvent, AuditOrigin, AuditOutcome, BrowserAction, BrowserError, BrowserHandle, ExternalPasskeyMaterial,
    HandoffReason, MouseButton, PasskeyApproval, PasskeyRecordMeta, Sanitizer, SecretText,
};
use serde::Serialize;
use serde_json::{Value, json};
use tokio::sync::broadcast;
use zeroize::Zeroizing;

use super::{HostBackend, HostTab};
use crate::{pipe::Pipe, process::now_ms};

#[path = "webauthn/vault.rs"]
mod vault;
pub use vault::*;

const MAX_KEY_BASE64: usize = 4096;

#[derive(Debug, Clone)]
pub(crate) struct CredentialEvent {
    pub(crate) authenticator: String,
    pub(crate) credential: String,
    pub(crate) count: u32,
    pub(crate) added: bool,
}

impl CredentialEvent {
    pub(crate) fn from_event(method: &str, params: &Value) -> Option<Self> {
        let added = match method {
            "WebAuthn.credentialAdded" => true,
            "WebAuthn.credentialAsserted" => false,
            _ => return None,
        };
        Some(Self {
            authenticator: params["authenticatorId"].as_str()?.into(),
            credential: params["credential"]["credentialId"].as_str()?.into(),
            count: u32::try_from(params["credential"]["signCount"].as_u64()?).ok()?,
            added,
        })
    }
}

struct VirtualAuthenticator {
    tab: Arc<HostTab>,
    id: Option<String>,
    enabled: bool,
}

impl VirtualAuthenticator {
    async fn start(tab: Arc<HostTab>) -> Result<Self, BrowserError> {
        let mut guard = Self {
            tab,
            id: None,
            enabled: false,
        };
        guard.tab.page.call("WebAuthn.enable", json!({"enableUI":false})).await?;
        guard.enabled = true;
        let session = guard
            .tab
            .page
            .call(
                "WebAuthn.addVirtualAuthenticator",
                json!({"options":{
                    "protocol":"ctap2","transport":"internal","hasResidentKey":true,"hasUserVerification":true,
                    "isUserVerified":true,"automaticPresenceSimulation":true,
                }}),
            )
            .await?;
        guard.id = Some(session["authenticatorId"].as_str().ok_or_else(bad_authenticator)?.into());
        Ok(guard)
    }

    fn id(&self) -> Result<&str, BrowserError> {
        self.id.as_deref().ok_or_else(bad_authenticator)
    }

    async fn close(mut self) -> Result<(), BrowserError> {
        let removed = if let Some(id) = self.id.as_deref() {
            self.tab
                .page
                .call("WebAuthn.removeVirtualAuthenticator", json!({"authenticatorId":id}))
                .await
        } else {
            Ok(Value::Null)
        };
        if removed.is_ok() {
            self.id = None;
        }
        let disabled = self.tab.page.call("WebAuthn.disable", json!({})).await;
        if disabled.is_ok() {
            self.enabled = false;
        }
        removed.and(disabled).map(|_| ())
    }
}

impl Drop for VirtualAuthenticator {
    fn drop(&mut self) {
        let id = self.id.take();
        if self.enabled
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            let tab = self.tab.clone();
            runtime.spawn(async move {
                if let Some(id) = id {
                    let _ = tab
                        .page
                        .call("WebAuthn.removeVirtualAuthenticator", json!({"authenticatorId":id}))
                        .await;
                }
                let _ = tab.page.call("WebAuthn.disable", json!({})).await;
            });
        }
    }
}

struct GeneratedCredential {
    meta: PasskeyRecordMeta,
    key: Zeroizing<Vec<u8>>,
}

enum AssertionSource<'a> {
    Vault(&'a dyn PasskeyVault),
    External(ExternalPasskeyMaterial),
}

impl HostBackend {
    /// Provision a site-specific virtual credential under trusted operator approval.
    ///
    /// # Errors
    /// Rejects an invalid approval, unrelated origin, failure at the site, or unavailable vault.
    pub async fn register_agent_passkey(
        &self,
        vault: &dyn PasskeyVault,
        handle: &BrowserHandle,
        approval: PasskeyApproval,
        label: &str,
        trigger: &str,
    ) -> Result<PasskeyRecordMeta, BrowserError> {
        self.provision_passkey(handle, approval, label, trigger, |generated| {
            vault.store_key(generated.meta.clone(), generated.key)?;
            Ok(generated.meta)
        })
        .await
    }

    /// Provision a new credential for a trusted external vault.
    ///
    /// # Errors
    /// Rejects an invalid approval, unrelated origin or failure at the site.
    pub async fn register_external_passkey(
        &self,
        handle: &BrowserHandle,
        approval: PasskeyApproval,
        label: &str,
        trigger: &str,
    ) -> Result<ExternalPasskeyMaterial, BrowserError> {
        self.provision_passkey(handle, approval, label, trigger, |generated| {
            Ok(ExternalPasskeyMaterial {
                meta: generated.meta,
                private_key_pkcs8_b64: SecretText::new(STANDARD.encode(&*generated.key)),
            })
        })
        .await
    }

    async fn provision_passkey<T>(
        &self,
        handle: &BrowserHandle,
        approval: PasskeyApproval,
        label: &str,
        trigger: &str,
        deliver: impl FnOnce(GeneratedCredential) -> Result<T, BrowserError>,
    ) -> Result<T, BrowserError> {
        let _passkey = self.passkey_operation.lock().await;
        let (_, tab) = self.tab(handle).await?;
        let _operation = tab.page.operation.lock().await;
        tab.check_agent()?;
        let document = tab.page.document().await?;
        let url = url::Url::parse(&document.url).map_err(|_| BrowserError::InvalidUrl)?;
        let rp = url.host_str().ok_or(BrowserError::InvalidUrl)?;
        approval.validate(rp, now_ms())?;
        if !approval.credential_id_b64url.is_empty() {
            return Err(BrowserError::PolicyDenied(
                "registration approval must target a new credential".into(),
            ));
        }
        self.consume_passkey_approval(&approval)?;
        let generated = register(&tab, rp, Sanitizer::sanitize_text(label, 256).0, trigger).await;
        let credential_id = generated.as_ref().ok().map(|key| key.meta.credential_id_b64url.clone());
        let result = generated.and_then(deliver);
        self.record_passkey(
            handle,
            document.url.as_str(),
            AuditActionKind::PasskeyRegister,
            &approval,
            credential_id.as_deref(),
            &result,
        );
        result
    }

    /// Open one approval window using a stored credential.
    ///
    /// # Errors
    /// Rejects missing, expired or replayed approvals, an unrelated origin, or unavailable credentials.
    pub async fn assert_agent_passkey(
        &self,
        vault: &dyn PasskeyVault,
        handle: &BrowserHandle,
        approval: Option<PasskeyApproval>,
        trigger: &str,
    ) -> Result<PasskeyRecordMeta, BrowserError> {
        self.assert_passkey(AssertionSource::Vault(vault), handle, approval, trigger).await
    }

    /// Open one approval window using a transient credential from the trusted peer.
    ///
    /// # Errors
    /// Rejects missing, invalid or replayed approvals and credentials that do not match the approval and current RP.
    pub async fn assert_external_passkey(
        &self,
        credential: ExternalPasskeyMaterial,
        handle: &BrowserHandle,
        approval: Option<PasskeyApproval>,
        trigger: &str,
    ) -> Result<PasskeyRecordMeta, BrowserError> {
        self.assert_passkey(AssertionSource::External(credential), handle, approval, trigger)
            .await
    }

    async fn assert_passkey(
        &self,
        source: AssertionSource<'_>,
        handle: &BrowserHandle,
        approval: Option<PasskeyApproval>,
        trigger: &str,
    ) -> Result<PasskeyRecordMeta, BrowserError> {
        let approval = approval.ok_or(BrowserError::HandoffRequired(HandoffReason::Passkey))?;
        let _passkey = self.passkey_operation.lock().await;
        let (process, tab) = self.tab(handle).await?;
        let _operation = tab.page.operation.lock().await;
        tab.check_agent()?;
        let document = tab.page.document().await?;
        let url = url::Url::parse(&document.url).map_err(|_| BrowserError::InvalidUrl)?;
        let rp = url.host_str().ok_or(BrowserError::InvalidUrl)?;
        approval.validate(rp, now_ms())?;
        if approval.credential_id_b64url.is_empty() {
            return Err(BrowserError::PolicyDenied("assertion approval must identify a credential".into()));
        }
        let (mut meta, key, vault) = match source {
            AssertionSource::Vault(vault) => {
                let meta = vault
                    .list_meta()?
                    .into_iter()
                    .find(|meta| meta.credential_id_b64url == approval.credential_id_b64url)
                    .ok_or_else(|| BrowserError::PolicyDenied("passkey is not available".into()))?;
                if meta.rp_id != rp {
                    return Err(BrowserError::OriginOrRpMismatch);
                }
                (meta, vault.load_key(&approval.credential_id_b64url)?, Some(vault))
            }
            AssertionSource::External(credential) => {
                if credential.meta.rp_id != rp || credential.meta.credential_id_b64url != approval.credential_id_b64url {
                    return Err(BrowserError::OriginOrRpMismatch);
                }
                let key = decode_external_key(credential.private_key_pkcs8_b64.expose_secret())?;
                (credential.meta, key, None)
            }
        };
        self.consume_passkey_approval(&approval)?;
        let result = async {
            let count = assert_credential(&tab, &process.pipe, &meta, key, trigger).await?;
            vault::update_count(&mut meta, count)?;
            if let Some(vault) = vault {
                vault.increment_sign_count(&meta.credential_id_b64url, count)?;
            }
            Ok(meta)
        }
        .await;
        self.record_passkey(
            handle,
            document.url.as_str(),
            AuditActionKind::PasskeyAssert,
            &approval,
            Some(&approval.credential_id_b64url),
            &result,
        );
        result
    }

    fn consume_passkey_approval(&self, approval: &PasskeyApproval) -> Result<(), BrowserError> {
        self.handoffs
            .approvals
            .consume(&approval.approval_id, Some(approval.expires_at_ms), now_ms())
    }

    /// Remove a credential after any active approval window closes.
    ///
    /// # Errors
    /// Returns a vault error if the credential could not be removed.
    pub async fn revoke_agent_passkey(&self, vault: &dyn PasskeyVault, credential_id: &str) -> Result<(), BrowserError> {
        let _passkey = self.passkey_operation.lock().await;
        vault.revoke(credential_id)
    }

    fn record_passkey<T>(
        &self,
        handle: &BrowserHandle,
        url: &str,
        action_kind: AuditActionKind,
        approval: &PasskeyApproval,
        credential_id: Option<&str>,
        result: &Result<T, BrowserError>,
    ) {
        self.handoffs.record_event(AuditEvent {
            timestamp_ms: now_ms(),
            location: handle.location,
            owner_session: handle.owner_session.clone(),
            handle_id: Some(handle.id.clone()),
            idempotency_key: None,
            handoff_id: None,
            origin: AuditOrigin::from_url(url),
            action_kind,
            outcome: AuditOutcome::from(result),
            approval_source: Some(format!("remote_approval:{}", approval.approval_id)),
            artifact_blake3: credential_id.map(|id| blake3::hash(id.as_bytes()).to_hex().to_string()),
        });
    }
}

async fn register(tab: &Arc<HostTab>, rp: &str, label: String, trigger: &str) -> Result<GeneratedCredential, BrowserError> {
    let mut events = tab.passkey_events.subscribe();
    let guard = VirtualAuthenticator::start(tab.clone()).await?;
    let id = guard.id()?.to_owned();
    let result = async {
        let event = await_trigger(tab, trigger, &mut events, &id, None).await?;
        let mut response = tab
            .page
            .call(
                "WebAuthn.getCredential",
                json!({"authenticatorId":id,"credentialId":event.credential}),
            )
            .await?;
        let mut credential = response["credential"].take();
        let Value::String(raw) = credential["privateKey"].take() else {
            return Err(bad_authenticator());
        };
        let raw = Zeroizing::new(raw);
        if raw.is_empty() || raw.len() > MAX_KEY_BASE64 {
            return Err(bad_authenticator());
        }
        if credential["rpId"] != rp {
            return Err(BrowserError::OriginOrRpMismatch);
        }
        let id = URL_SAFE_NO_PAD.encode(STANDARD.decode(&event.credential).map_err(|_| bad_authenticator())?);
        let handle = STANDARD
            .decode(credential["userHandle"].as_str().unwrap_or_default())
            .map_err(|_| bad_authenticator())?;
        let key = Zeroizing::new(STANDARD.decode(raw.as_bytes()).map_err(|_| bad_authenticator())?);
        let meta = PasskeyRecordMeta {
            credential_id_b64url: id,
            rp_id: rp.into(),
            user_handle_b64url: URL_SAFE_NO_PAD.encode(handle),
            label,
            created_at_ms: now_ms(),
            sign_count: event.count,
        };
        Ok(GeneratedCredential { meta, key })
    }
    .await;
    let closed = guard.close().await;
    result.and_then(|record| closed.map(|()| record))
}

async fn assert_credential(
    tab: &Arc<HostTab>,
    pipe: &Pipe,
    meta: &PasskeyRecordMeta,
    key: Zeroizing<Vec<u8>>,
    trigger: &str,
) -> Result<u32, BrowserError> {
    if meta.credential_id_b64url.len() > 2048 || meta.user_handle_b64url.len() > 128 {
        return Err(invalid_external_key());
    }
    let credential = STANDARD.encode(
        URL_SAFE_NO_PAD
            .decode(&meta.credential_id_b64url)
            .map_err(|_| bad_authenticator())?,
    );
    let user_handle = STANDARD.encode(URL_SAFE_NO_PAD.decode(&meta.user_handle_b64url).map_err(|_| bad_authenticator())?);
    let mut events = tab.passkey_events.subscribe();
    let guard = VirtualAuthenticator::start(tab.clone()).await?;
    let authn = guard.id()?.to_owned();
    let result = async {
        let encoded_key = Zeroizing::new(STANDARD.encode(&*key));
        drop(key);
        let params = AddCredential {
            authenticator_id: &authn,
            credential: CdpCredential {
                credential_id: &credential,
                is_resident_credential: true,
                rp_id: &meta.rp_id,
                private_key: &encoded_key,
                user_handle: &user_handle,
                sign_count: meta.sign_count,
            },
        };
        let added = pipe.call(Some(&tab.session), "WebAuthn.addCredential", params).await;
        drop(encoded_key);
        added?;
        await_trigger(tab, trigger, &mut events, &authn, Some(&credential)).await
    }
    .await;
    let closed = guard.close().await;
    result.and_then(|event| closed.map(|()| event.count))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AddCredential<'a> {
    authenticator_id: &'a str,
    credential: CdpCredential<'a>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CdpCredential<'a> {
    credential_id: &'a str,
    is_resident_credential: bool,
    rp_id: &'a str,
    private_key: &'a str,
    user_handle: &'a str,
    sign_count: u32,
}

fn decode_external_key(raw: &str) -> Result<Zeroizing<Vec<u8>>, BrowserError> {
    if raw.is_empty() || raw.len() > MAX_KEY_BASE64 {
        return Err(invalid_external_key());
    }
    let mut key = Zeroizing::new(vec![0; base64::decoded_len_estimate(raw.len())]);
    let written = STANDARD.decode_slice(raw, &mut key).map_err(|_| invalid_external_key())?;
    if written == 0 {
        return Err(invalid_external_key());
    }
    key.truncate(written);
    Ok(key)
}

fn invalid_external_key() -> BrowserError {
    BrowserError::PolicyDenied("invalid external passkey material".into())
}

async fn credential_event(
    events: &mut broadcast::Receiver<CredentialEvent>,
    authenticator: &str,
    credential: Option<&str>,
) -> Result<CredentialEvent, BrowserError> {
    tokio::time::timeout(std::time::Duration::from_secs(8), async {
        loop {
            let event = events.recv().await.map_err(|_| bad_authenticator())?;
            if event.authenticator == authenticator
                && match credential {
                    None => event.added,
                    Some(expected) => !event.added && event.credential == expected,
                }
            {
                return Ok(event);
            }
        }
    })
    .await
    .map_err(|_| BrowserError::PasskeyHardwareRequired)?
}

async fn await_trigger(
    tab: &HostTab,
    reference: &str,
    events: &mut broadcast::Receiver<CredentialEvent>,
    authenticator: &str,
    credential: Option<&str>,
) -> Result<CredentialEvent, BrowserError> {
    let incoming = credential_event(events, authenticator, credential);
    tokio::pin!(incoming);
    let action = BrowserAction::Click {
        ref_id: reference.into(),
        button: MouseButton::Left,
        click_count: 1,
    };
    tokio::select! {
        biased;
        event=&mut incoming=>event,
        triggered=tab.page.act_locked(action)=>{
            triggered?;
            incoming.await
        }
    }
}

fn bad_authenticator() -> BrowserError {
    BrowserError::Protocol("virtual authenticator response invalid".into())
}
