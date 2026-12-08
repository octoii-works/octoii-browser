use std::{
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

use octoii_browser_cdp::{
    HostBackend, HostOptions, discover_chromium,
    webauthn::{MemoryPasskeyVault, PasskeyVault},
};
use octoii_browser_core::{
    AuditActionKind, AuditEvent, AuditSink, BrowserAction, BrowserBackend, BrowserError, BrowserHandle, BrowserLocation, HandoffReason,
    MouseButton, ObserveRequest, OpenRequest, OriginPolicy, PasskeyApproval, WaitCondition,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

const HTML: &str = include_str!("fixtures/passkey.html");

#[derive(Debug, Default)]
struct Audit(Mutex<Vec<AuditEvent>>);

impl AuditSink for Audit {
    fn record(&self, event: AuditEvent) {
        self.0.lock().unwrap().push(event);
    }
}

#[tokio::test]
async fn chromium_provisions_asserts_and_revokes_a_dedicated_passkey() {
    let Some(binary) = discover_chromium() else {
        eprintln!("SKIP WebAuthn integration: Chromium unavailable");
        return;
    };
    let root = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(serve(listener));
    let mut policy = OriginPolicy::default();
    policy.allowed_loopback_ports.insert(port);
    let audit = Arc::new(Audit::default());
    let host = HostBackend::with_binary(
        &binary,
        policy,
        HostOptions {
            data_directory: Some(root.path().join("data")),
            ..HostOptions::default()
        },
    )
    .unwrap()
    .with_audit_sink(audit.clone());
    let tab = host
        .open(OpenRequest {
            url: format!("http://localhost:{port}/"),
            location: BrowserLocation::Host,
            viewport: None,
            label: None,
            idle_ttl_secs: None,
            owner_session: Some("fixture".into()),
        })
        .await
        .unwrap();
    let vault = MemoryPasskeyVault::default();
    let tree = host.observe(&tab, ObserveRequest::default()).await.unwrap().content.unwrap();
    let register = reference(&tree, "Register fixture passkey");
    let signin = reference(&tree, "Use fixture passkey");
    let created = host
        .register_agent_passkey(&vault, &tab, approval("register:1", "localhost", ""), "fixture", &register)
        .await
        .unwrap();
    assert_eq!(vault.list_meta().unwrap(), vec![created.clone()]);
    wait_for_text(&host, &tab, "Registration completed").await;
    verify_lifecycle(&host, &tab, &vault, &signin, &created).await;
    let events = audit.0.lock().unwrap().clone();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].action_kind, AuditActionKind::PasskeyRegister);
    assert_eq!(events[1].action_kind, AuditActionKind::PasskeyAssert);
    assert_eq!(events[1].origin.as_ref().unwrap().as_str(), format!("http://localhost:{port}"));
    assert!(events.iter().all(|event| event.handle_id.as_deref() == Some(&tab.id)));
    assert_eq!(events[1].approval_source.as_deref(), Some("remote_approval:signin:1"));
    let credential_digest = blake3::hash(created.credential_id_b64url.as_bytes()).to_hex().to_string();
    assert_eq!(events[1].artifact_blake3.as_deref(), Some(credential_digest.as_str()));
    let audit_json = serde_json::to_string(&*events).unwrap();
    assert!(!audit_json.contains("privateKey"));
    assert!(!audit_json.contains("fixture@example.test"));
    assert!(!audit_json.contains(&created.credential_id_b64url));
    host.shutdown().await;
    server.abort();
}

async fn verify_lifecycle(
    host: &HostBackend,
    tab: &BrowserHandle,
    vault: &MemoryPasskeyVault,
    signin: &str,
    meta: &octoii_browser_core::PasskeyRecordMeta,
) {
    let requested = |id, rp| Some(approval(id, rp, &meta.credential_id_b64url));
    assert!(matches!(
        host.assert_agent_passkey(vault, tab, None, signin).await,
        Err(BrowserError::HandoffRequired(HandoffReason::Passkey))
    ));
    assert!(matches!(
        host.assert_agent_passkey(vault, tab, requested("wrong:1", "127.0.0.1"), signin)
            .await,
        Err(BrowserError::OriginOrRpMismatch)
    ));
    let proof = host
        .assert_agent_passkey(vault, tab, requested("signin:1", "localhost"), signin)
        .await
        .unwrap();
    assert_eq!(proof.sign_count, meta.sign_count + 1);
    assert_eq!(vault.list_meta().unwrap(), vec![proof]);
    wait_for_text(host, tab, "Assertion verified").await;
    assert!(matches!(
        host.assert_agent_passkey(vault, tab, requested("signin:1", "localhost"), signin)
            .await,
        Err(BrowserError::ApprovalExpiredOrReplayed)
    ));
    host.act(
        tab,
        BrowserAction::Click {
            ref_id: signin.into(),
            button: MouseButton::Left,
            click_count: 1,
        },
    )
    .await
    .unwrap();
    // The disabled authenticator cannot silently produce a new proof. The
    // website times out on the next get() in this isolated fixture.
    wait_for_text(host, tab, "Assertion declined").await;
    host.revoke_agent_passkey(vault, &meta.credential_id_b64url).await.unwrap();
    assert_eq!(vault.list_meta().unwrap(), Vec::new());
    assert!(matches!(
        host.assert_agent_passkey(vault, tab, requested("signin:2", "localhost"), signin)
            .await,
        Err(BrowserError::PolicyDenied(_))
    ));
}

async fn wait_for_text(host: &HostBackend, tab: &BrowserHandle, text: &str) {
    host.act(
        tab,
        BrowserAction::Wait {
            condition: WaitCondition::Text { text: text.into() },
            timeout_ms: Some(5000),
        },
    )
    .await
    .unwrap();
}

fn approval(id: &str, rp_id: &str, credential: &str) -> PasskeyApproval {
    let now = u64::try_from(SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis()).unwrap();
    PasskeyApproval {
        approval_id: id.into(),
        rp_id: rp_id.into(),
        credential_id_b64url: credential.into(),
        expires_at_ms: now + 60_000,
    }
}

fn reference(tree: &str, label: &str) -> String {
    tree.lines()
        .find_map(|line| {
            let (id, name) = line.trim_start().strip_prefix('[')?.split_once(']')?;
            name.contains(label).then(|| id.to_owned())
        })
        .unwrap()
}

async fn serve(listener: TcpListener) {
    while let Ok((mut stream, _)) = listener.accept().await {
        tokio::spawn(async move {
            let mut request = vec![];
            while request.len() < 65536 && !request.ends_with(b"\r\n\r\n") {
                let Ok(byte) = stream.read_u8().await else { return };
                request.push(byte);
            }
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{HTML}",
                HTML.len()
            );
            let _ = stream.write_all(response.as_bytes()).await;
        });
    }
}
