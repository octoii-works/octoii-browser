use std::{
    os::unix::fs::PermissionsExt,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use octoii_browser_cdp::{HostBackend, HostOptions, discover_chromium};
use octoii_browser_core::{
    AuditActionKind, AuditEvent, AuditSink, BrowserAction, BrowserBackend, BrowserError, BrowserHandle, BrowserLocation, HandoffReason,
    HandoffRequest, HandoffResolution, HandoffState, HumanInputEvent, ObserveRequest, ObserveView, OpenRequest, OriginPolicy,
    ScreencastConfig, ScreencastFormat, ScreenshotArtifact, ScreenshotRequest, SecretField, SecretFillOperation, SecretFillRequest,
    SecretText, eval_digest,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
    sync::broadcast,
    time::{sleep, timeout},
};

const CANARY: &str = "octoii-canary-W93mHRx8au";
const READ_ECHO: &str = "document.querySelector('output').textContent";
const CONFIG: ScreencastConfig = ScreencastConfig {
    format: ScreencastFormat::Jpeg { quality: 55 },
    max_width: 640,
    max_height: 400,
    every_nth_frame: 1,
};

#[derive(Default)]
struct Audit(Mutex<Vec<AuditEvent>>);

impl AuditSink for Audit {
    fn record(&self, event: AuditEvent) {
        self.0.lock().unwrap().push(event);
    }
}

#[tokio::test]
async fn real_chromium_handoff_isolates_agents_and_keeps_approved_secret_out_of_views() {
    let Some(binary) = discover_chromium() else {
        eprintln!("SKIP real Chromium handoff: no browser executable found");
        return;
    };
    let site = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = site.local_addr().unwrap();
    let server = tokio::spawn(fixture(site));
    let origin = format!("http://{address}");
    let directory = tempfile::tempdir().unwrap();
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let mut policy = OriginPolicy::default();
    policy.allowed_loopback_ports.insert(address.port());
    let audit = Arc::new(Audit::default());
    let host = HostBackend::with_binary(
        &binary,
        policy,
        HostOptions {
            data_directory: Some(directory.path().into()),
            approved_eval_digests: [eval_digest(READ_ECHO)].into(),
            ..HostOptions::default()
        },
    )
    .unwrap()
    .with_audit_sink(audit.clone());
    let mut events = host.subscribe_handoffs();
    let tab = host
        .open(OpenRequest {
            url: format!("{origin}/login?private=not-audited"),
            location: BrowserLocation::Host,
            viewport: None,
            label: None,
            idle_ttl_secs: None,
            owner_session: Some("handoff-test".into()),
        })
        .await
        .unwrap();
    assert!(matches!(
        host.start_screencast(&tab, "inactive", CONFIG).await,
        Err(BrowserError::HandoffNotActive)
    ));

    let (password, submit) = observed_refs(&host, &tab).await;
    let id = begin(&host, &tab, 20).await;
    let (observed_tab, state) = events.recv().await.unwrap();
    assert_eq!(observed_tab, tab);
    assert!(matches!(state, HandoffState::WaitingForHuman { origin: bound, handoff_id, .. } if bound == origin && handoff_id == id));
    verify_agent_lock_and_screencast(&host, &tab, &id).await;
    apply_approval(&host, &tab, &id, &password, &submit).await;
    let mut continuing = host.start_screencast(&tab, &id, CONFIG).await.unwrap();
    let (waited, resolved) = tokio::join!(
        host.wait_handoff(&tab, &id),
        host.resolve_handoff(&tab, &id, HandoffResolution::Continue)
    );
    assert!(matches!(waited.unwrap(), HandoffState::Resumed { .. }));
    assert!(matches!(resolved.unwrap(), HandoffState::Resumed { .. }));
    assert!(matches!(events.recv().await.unwrap().1, HandoffState::Resumed { .. }));

    stream_closed(&mut continuing).await;
    verify_redactions(&host, &tab).await;
    verify_cleanup(&host, &tab, &origin, &mut events).await;
    verify_audit(&audit);
    server.abort();
}

async fn observed_refs(host: &HostBackend, tab: &BrowserHandle) -> (String, String) {
    let view = host.observe(tab, ObserveRequest::default()).await.unwrap();
    let tree = view.content.as_deref().unwrap();
    let reference = |name: &str| {
        tree.lines()
            .find_map(|line| {
                let (id, label) = line.trim_start().strip_prefix('[')?.split_once(']')?;
                label.contains(name).then(|| id.to_owned())
            })
            .expect("expected fixture reference")
    };
    (reference("Password"), reference("Submit"))
}

async fn verify_agent_lock_and_screencast(host: &HostBackend, tab: &BrowserHandle, id: &str) {
    let blank = host
        .observe(
            tab,
            ObserveRequest {
                screenshot: Some(ScreenshotRequest::default()),
                ..ObserveRequest::default()
            },
        )
        .await
        .unwrap();
    assert!(blank.title.is_empty() && blank.url.is_empty() && blank.content.is_none() && blank.screenshot.is_none());
    assert!(blank.diagnostics.console.is_empty() && blank.diagnostics.network.is_empty());
    assert!(matches!(blank.handoff, Some(HandoffState::WaitingForHuman { .. })));
    assert!(matches!(
        host.act(tab, BrowserAction::Back).await,
        Err(BrowserError::HandoffPending)
    ));
    assert!(matches!(host.close(tab).await, Err(BrowserError::HandoffPending)));

    let mut frames = host.start_screencast(tab, id, CONFIG).await.unwrap();
    let image = timeout(Duration::from_secs(5), frames.recv()).await.unwrap().unwrap();
    assert!(image.width <= CONFIG.max_width && image.height <= CONFIG.max_height);
    host.screencast_input(tab, id, HumanInputEvent::MouseMove { x: 40.0, y: 40.0 })
        .await
        .unwrap();
    assert!(matches!(
        host.act(tab, BrowserAction::Back).await,
        Err(BrowserError::HandoffPending)
    ));
    host.stop_screencast(tab, id).await.unwrap();
    stream_closed(&mut frames).await;
    assert!(matches!(
        host.screencast_input(tab, id, HumanInputEvent::MouseMove { x: 40.0, y: 40.0 })
            .await,
        Err(BrowserError::HandoffNotActive)
    ));

    let detached = host.start_screencast(tab, id, CONFIG).await.unwrap();
    drop(detached);
    assert!(matches!(
        host.screencast_input(tab, id, HumanInputEvent::MouseMove { x: 40.0, y: 40.0 })
            .await,
        Err(BrowserError::HandoffNotActive)
    ));
    let mut restarted = host.start_screencast(tab, id, CONFIG).await.unwrap();
    timeout(Duration::from_secs(5), restarted.recv()).await.unwrap().unwrap();
    host.stop_screencast(tab, id).await.unwrap();
    stream_closed(&mut restarted).await;
}

async fn apply_approval(host: &HostBackend, tab: &BrowserHandle, id: &str, password: &str, submit: &str) {
    let fill = |approval_id: &str, expires_at_ms| SecretFillRequest {
        handle: tab.clone(),
        handoff_id: id.to_owned(),
        approval_id: approval_id.into(),
        expires_at_ms,
        operation: SecretFillOperation::InjectAndSubmit {
            fields: vec![SecretField::Text {
                ref_id: password.to_owned(),
                value: SecretText::new(CANARY.into()),
                clear_first: true,
            }],
            submit_ref_id: Some(submit.to_owned()),
        },
    };
    let past = u64::try_from(SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis()).unwrap() - 500;
    assert!(matches!(
        host.secret_fill(fill("expired", Some(past))).await,
        Err(BrowserError::ApprovalExpiredOrReplayed)
    ));
    host.secret_fill(fill("approve-fixture", None)).await.unwrap();
    let replay = host.secret_fill(fill("approve-fixture", None)).await.unwrap_err();
    assert!(matches!(replay, BrowserError::ApprovalExpiredOrReplayed));
    assert!(!replay.to_string().contains(CANARY));
}

async fn verify_redactions(host: &HostBackend, tab: &BrowserHandle) {
    sleep(Duration::from_millis(200)).await;
    for view in [ObserveView::Viewport, ObserveView::Html, ObserveView::Markdown] {
        let observation = host
            .observe(
                tab,
                ObserveRequest {
                    view,
                    ..ObserveRequest::default()
                },
            )
            .await
            .unwrap();
        let wire = serde_json::to_string(&observation).unwrap();
        assert!(!wire.contains(CANARY), "credential leaked in {view:?}");
        assert!(observation.content.unwrap().contains("Submitted"));
        assert!(
            observation
                .diagnostics
                .console
                .iter()
                .any(|entry| entry.text.contains("logged [REDACTED]"))
        );
        assert!(
            observation
                .diagnostics
                .page_errors
                .iter()
                .any(|entry| entry.message.contains("exception [REDACTED]"))
        );
        assert!(
            observation
                .diagnostics
                .network
                .iter()
                .any(|entry| entry.url.ends_with("/echo/[REDACTED]"))
        );
    }
    let screenshot = host
        .observe(
            tab,
            ObserveRequest {
                screenshot: Some(ScreenshotRequest::default()),
                ..ObserveRequest::default()
            },
        )
        .await;
    assert!(matches!(screenshot, Err(BrowserError::PolicyDenied(_))));
    let echo = host
        .act(
            tab,
            BrowserAction::Eval {
                script: READ_ECHO.into(),
                approval_digest: eval_digest(READ_ECHO),
            },
        )
        .await
        .unwrap();
    assert_eq!(echo.value.unwrap(), "Submitted [REDACTED]");
}

async fn verify_cleanup(
    host: &HostBackend,
    tab: &BrowserHandle,
    origin: &str,
    events: &mut broadcast::Receiver<(BrowserHandle, HandoffState)>,
) {
    let expiring_id = begin(host, tab, 1).await;
    assert!(matches!(events.recv().await.unwrap().1, HandoffState::WaitingForHuman { .. }));
    let mut expiring = host.start_screencast(tab, &expiring_id, CONFIG).await.unwrap();
    assert!(matches!(
        timeout(Duration::from_secs(5), host.wait_handoff(tab, &expiring_id))
            .await
            .unwrap()
            .unwrap(),
        HandoffState::Reclaimed { .. }
    ));
    stream_closed(&mut expiring).await;
    assert!(matches!(events.recv().await.unwrap().1, HandoffState::Reclaimed { .. }));
    assert_eq!(host.list(None).await.unwrap(), Vec::<BrowserHandle>::new());

    let other = host
        .open(OpenRequest {
            url: format!("{origin}/login"),
            location: BrowserLocation::Host,
            viewport: None,
            label: None,
            idle_ttl_secs: None,
            owner_session: None,
        })
        .await
        .unwrap();
    let pending = begin(host, &other, 20).await;
    let mut shutdown = host.start_screencast(&other, &pending, CONFIG).await.unwrap();
    host.shutdown().await;
    stream_closed(&mut shutdown).await;
    assert!(matches!(
        host.wait_handoff(&other, &pending).await.unwrap(),
        HandoffState::Reclaimed { .. }
    ));
}

fn verify_audit(audit: &Audit) {
    let audit = audit.0.lock().unwrap();
    for action in [
        AuditActionKind::HandoffBegin,
        AuditActionKind::SecretFill,
        AuditActionKind::HandoffScreencastStart,
        AuditActionKind::HandoffScreencastStop,
        AuditActionKind::HandoffResolve,
    ] {
        assert!(audit.iter().any(|event| event.action_kind == action));
    }
    assert!(
        audit
            .iter()
            .any(|event| event.approval_source.as_deref() == Some("remote_approval:approve-fixture"))
    );
    let wire = serde_json::to_string(&*audit).unwrap();
    assert!(!wire.contains(CANARY) && !wire.contains("not-audited") && !wire.contains("fixture instructions"));
}

async fn begin(host: &HostBackend, tab: &BrowserHandle, seconds: u64) -> String {
    let HandoffState::WaitingForHuman { handoff_id, .. } = host
        .request_handoff(
            tab,
            HandoffRequest {
                reason: HandoffReason::Login,
                instructions: "fixture instructions".into(),
                timeout_secs: Some(seconds),
            },
        )
        .await
        .unwrap()
    else {
        panic!("handoff should be waiting");
    };
    handoff_id
}

async fn stream_closed(frames: &mut broadcast::Receiver<ScreenshotArtifact>) {
    timeout(Duration::from_secs(3), async {
        while !matches!(frames.recv().await, Err(broadcast::error::RecvError::Closed)) {}
    })
    .await
    .unwrap();
}

async fn fixture(site: TcpListener) {
    const PAGE: &str = r#"<!doctype html><title>Login fixture</title>
      <form>
        <label for="password">Password</label><input id="password" type="password" value="replace-me">
        <button type="submit">Submit</button>
      </form><output>Waiting</output>
      <script>
        const password = document.querySelector('#password')
        document.querySelector('form').addEventListener('submit', event => {
          event.preventDefault()
          const text = password.value
          document.querySelector('output').textContent = 'Submitted ' + text
          console.log('logged ' + text)
          fetch('/echo/' + text)
          setTimeout(() => { throw new Error('exception ' + text) }, 0)
        })
      </script>"#;
    while let Ok((stream, _)) = site.accept().await {
        tokio::spawn(async move {
            let mut stream = BufReader::new(stream);
            let mut line = String::new();
            if stream.read_line(&mut line).await.is_err() {
                return;
            }
            let page = if line.starts_with("GET /login") { PAGE } else { "" };
            loop {
                line.clear();
                match stream.read_line(&mut line).await {
                    Ok(0) | Err(_) => return,
                    Ok(_) if line == "\r\n" => break,
                    Ok(_) => {}
                }
            }
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{page}",
                page.len(),
            );
            let _ = stream.get_mut().write_all(response.as_bytes()).await;
        });
    }
}
