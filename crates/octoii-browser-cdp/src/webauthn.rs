use std::sync::Arc;

use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use octoii_browser_core::{
    AuditActionKind, AuditEvent, AuditOrigin, AuditOutcome, BrowserAction, BrowserError, BrowserHandle, HandoffReason, MouseButton,
    PasskeyApproval, PasskeyRecordMeta, Sanitizer,
};
use serde_json::{Value, json};
use tokio::sync::broadcast;
use zeroize::Zeroizing;

use super::{HostBackend, HostTab};
use crate::process::now_ms;

#[path = "webauthn/vault.rs"]
mod vault;
pub use vault::*;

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
        self.handoffs
            .approvals
            .consume(&approval.approval_id, Some(approval.expires_at_ms), now_ms())?;
        let result = register(tab.clone(), vault, rp, Sanitizer::sanitize_text(label, 256).0, trigger).await;
        self.record_passkey(handle, document.url.as_str(), AuditActionKind::PasskeyRegister, &approval, &result);
        result
    }

    /// Open a single approval window, withdrawing the virtual authenticator on the first assertion event.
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
        let approval = approval.ok_or(BrowserError::HandoffRequired(HandoffReason::Passkey))?;
        let _passkey = self.passkey_operation.lock().await;
        let (_, tab) = self.tab(handle).await?;
        let _operation = tab.page.operation.lock().await;
        tab.check_agent()?;
        let document = tab.page.document().await?;
        let url = url::Url::parse(&document.url).map_err(|_| BrowserError::InvalidUrl)?;
        let rp = url.host_str().ok_or(BrowserError::InvalidUrl)?;
        approval.validate(rp, now_ms())?;
        let meta = vault
            .list_meta()?
            .into_iter()
            .find(|meta| meta.credential_id_b64url == approval.credential_id_b64url)
            .ok_or_else(|| BrowserError::PolicyDenied("passkey is not available".into()))?;
        if meta.rp_id != rp {
            return Err(BrowserError::OriginOrRpMismatch);
        }
        self.handoffs
            .approvals
            .consume(&approval.approval_id, Some(approval.expires_at_ms), now_ms())?;
        let result = assert_credential(tab.clone(), vault, meta, trigger).await;
        self.record_passkey(handle, document.url.as_str(), AuditActionKind::PasskeyAssert, &approval, &result);
        result
    }

    /// Remove a credential after any active approval window closes.
    ///
    /// # Errors
    /// Returns a vault error if the credential could not be removed.
    pub async fn revoke_agent_passkey(&self, vault: &dyn PasskeyVault, credential_id: &str) -> Result<(), BrowserError> {
        let _passkey = self.passkey_operation.lock().await;
        vault.revoke(credential_id)
    }

    fn record_passkey(
        &self,
        handle: &BrowserHandle,
        url: &str,
        action_kind: AuditActionKind,
        approval: &PasskeyApproval,
        result: &Result<PasskeyRecordMeta, BrowserError>,
    ) {
        let credential_id = result
            .as_ref()
            .map_or(approval.credential_id_b64url.as_str(), |meta| &meta.credential_id_b64url);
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
            artifact_blake3: (!credential_id.is_empty()).then(|| blake3::hash(credential_id.as_bytes()).to_hex().to_string()),
        });
    }
}

async fn register(
    tab: Arc<HostTab>,
    vault: &dyn PasskeyVault,
    rp: &str,
    label: String,
    trigger: &str,
) -> Result<PasskeyRecordMeta, BrowserError> {
    let mut events = tab.passkey_events.subscribe();
    let guard = VirtualAuthenticator::start(tab.clone()).await?;
    let id = guard.id()?.to_owned();
    let result = async {
        let event = await_trigger(&tab, trigger, &mut events, &id, None).await?;
        let mut response = tab
            .page
            .call(
                "WebAuthn.getCredential",
                json!({"authenticatorId":id,"credentialId":event.credential}),
            )
            .await?;
        let mut credential = response["credential"].take();
        if credential["rpId"] != rp {
            return Err(BrowserError::OriginOrRpMismatch);
        }
        let id = URL_SAFE_NO_PAD.encode(STANDARD.decode(&event.credential).map_err(|_| bad_authenticator())?);
        let handle = STANDARD
            .decode(credential["userHandle"].as_str().unwrap_or_default())
            .map_err(|_| bad_authenticator())?;
        let Value::String(raw) = credential["privateKey"].take() else {
            return Err(bad_authenticator());
        };
        let raw = Zeroizing::new(raw);
        let key = Zeroizing::new(STANDARD.decode(raw.as_bytes()).map_err(|_| bad_authenticator())?);
        let meta = PasskeyRecordMeta {
            credential_id_b64url: id,
            rp_id: rp.into(),
            user_handle_b64url: URL_SAFE_NO_PAD.encode(handle),
            label,
            created_at_ms: now_ms(),
            sign_count: event.count,
        };
        Ok((meta, key))
    }
    .await;
    let closed = guard.close().await;
    let (meta, key) = result?;
    closed?;
    vault.store_key(meta.clone(), key)?;
    Ok(meta)
}

async fn assert_credential(
    tab: Arc<HostTab>,
    vault: &dyn PasskeyVault,
    mut meta: PasskeyRecordMeta,
    trigger: &str,
) -> Result<PasskeyRecordMeta, BrowserError> {
    let key = vault.load_key(&meta.credential_id_b64url)?;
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
        tab.page
            .call(
                "WebAuthn.addCredential",
                json!({"authenticatorId":authn,"credential":{
                    "credentialId":credential,"isResidentCredential":true,"rpId":meta.rp_id,
                    "privateKey":STANDARD.encode(&*key),"userHandle":user_handle,"signCount":meta.sign_count,
                }}),
            )
            .await?;
        drop(key);
        await_trigger(&tab, trigger, &mut events, &authn, Some(&credential)).await
    }
    .await;
    let closed = guard.close().await;
    let event = result?;
    closed?;
    vault.increment_sign_count(&meta.credential_id_b64url, event.count)?;
    meta.sign_count = event.count;
    Ok(meta)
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
