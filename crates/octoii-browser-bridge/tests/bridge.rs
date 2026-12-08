use std::{
    collections::{BTreeSet, HashMap},
    fs,
    os::unix::fs::PermissionsExt,
    time::Duration,
};

use octoii_browser_bridge::{
    BRIDGE_MAX_FRAME, BridgeClient, BridgeDaemon, BridgeEvent, BridgeFrame, BridgeMethod, CONTROL_MAX_FRAME, ControlClient,
    EXTENSION_MAX_FRAME, PROTOCOL_VERSION, read_frame, write_frame,
};
use octoii_browser_cdp::UploadPolicy;
use octoii_browser_core::{
    AuditOrigin, BrowserAction, BrowserBackend, BrowserError, BrowserHandle, BrowserLocation, CdpMethodPolicy, HandoffReason,
    HandoffRequest, HandoffResolution, HandoffState, MouseButton, ObserveRequest, ObserveView, OpenRequest, OriginPolicy, ScreenshotFormat,
    ScreenshotRequest, Viewport, WaitCondition, eval_digest,
};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex, split},
    sync::mpsc,
    time::{sleep, timeout},
};

const LENT: &str = "http://192.168.0.5:8080";
const REMOTE: &str = "https://8.8.8.8";
const LOOPBACK: &str = "http://127.0.0.1:5173";
const INTRANET: &str = "http://10.0.0.5:8080";
const PNG: &str = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAIAAACQd1PeAAAADElEQVR4nGP4//8/AAX+Av4N70a4AAAAAElFTkSuQmCC";
const SECRET_OPTION: &str = "RemoteCanary-Select";

#[tokio::test]
async fn native_endpoint_enforces_tab_cdp_handoff_and_socket_permissions() {
    let root = tempfile::Builder::new().prefix("ob-").tempdir_in("/tmp").unwrap();
    let socket = root.path().join("bridge.sock");
    fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let file = root.path().join("fixture.txt");
    fs::write(&file, "upload integration fixture").unwrap();
    let uploads = UploadPolicy::new(&[root.path().to_owned()]).unwrap();
    let daemon = BridgeDaemon::bind(&socket, OriginPolicy::default(), uploads, 8).unwrap();
    assert!(BridgeDaemon::bind(&socket, OriginPolicy::default(), UploadPolicy::default(), 8).is_err());
    assert_eq!(fs::metadata(&socket).unwrap().permissions().mode() & 0o777, 0o600);
    let grants = daemon.origin_grants();
    let (native, browser) = duplex(65_536);
    let (reader, writer) = split(native);
    let daemon = tokio::spawn(daemon.serve(reader, writer));
    let (events, outgoing) = mpsc::channel(64);
    let (seen, mut notifications) = mpsc::channel(8);
    let extension = tokio::spawn(mock_extension(browser, outgoing, seen));
    let agent = BridgeClient::new(socket.clone());

    timeout(Duration::from_secs(2), async {
        while agent.ready().await.is_err() {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(agent.list(None).await.unwrap(), Vec::new());
    reject_raw_cdp(&socket).await;
    grants.grant(INTRANET, Duration::from_secs(3)).unwrap();
    exercise_origin_approvals(&agent, &mut notifications).await;
    let request = OpenRequest {
        url: REMOTE.into(),
        location: BrowserLocation::UserBrowser,
        viewport: None,
        label: None,
        idle_ttl_secs: Some(1),
        owner_session: None,
    };
    assert!(agent.open(request.clone()).await.is_err());
    grants.grant(REMOTE, Duration::from_secs(3)).unwrap();
    let owned = agent.open(request).await.unwrap();
    assert_eq!(agent.list(None).await.unwrap(), vec![owned]);
    assert_eq!(timeout(Duration::from_secs(3), notifications.recv()).await.unwrap(), Some(41));

    let forged = BrowserHandle {
        id: "forged".into(),
        target_id: "9".into(),
        location: BrowserLocation::UserBrowser,
        created_at_ms: 0,
        owner_session: None,
    };
    assert!(matches!(
        agent.act(&forged, BrowserAction::Back).await,
        Err(BrowserError::TabNotLeased)
    ));
    events.send(FixtureEvent::Lend).await.unwrap();
    let lent = wait_for_lease(&agent, 9).await;
    exercise_cdp(&agent, &lent, &events, &file).await;
    exercise_handoff(&agent, &events, &lent, &mut notifications).await;
    events.send(FixtureEvent::Lend).await.unwrap();
    let lent = wait_for_lease(&agent, 9).await;
    events.send(FixtureEvent::Cross).await.unwrap();
    timeout(Duration::from_secs(2), async {
        while agent.list(None).await.unwrap().contains(&lent) {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();

    extension.abort();
    daemon.await.unwrap().unwrap();
    assert!(!socket.exists());
}

#[tokio::test]
async fn privileged_native_handoff_detaches_after_fill_and_streams_only_while_waiting() {
    let root = tempfile::Builder::new().prefix("ob-").tempdir_in("/tmp").unwrap();
    let path = root.path().join("bridge.sock");
    let log = root.path().join("audit.jsonl");
    let audit = std::sync::Arc::new(octoii_browser_bridge::JsonlAuditSink::open(log.clone()).unwrap());
    let daemon = BridgeDaemon::bind(&path, OriginPolicy::default(), UploadPolicy::default(), 8)
        .unwrap()
        .with_audit_sink(audit);
    let (native, browser) = duplex(65_536);
    let (read, write) = split(native);
    let daemon = tokio::spawn(daemon.serve(read, write));
    let (send, events) = mpsc::channel(8);
    let (notices, mut seen) = mpsc::channel(16);
    let extension = tokio::spawn(mock_extension(browser, events, notices));
    let agent = BridgeClient::new(path.clone());
    let control = ControlClient::new(path.clone());
    wait_ready(&agent).await;
    send.send(FixtureEvent::Lend).await.unwrap();
    let handle = wait_for_lease(&agent, 9).await;
    let before = agent.observe(&handle, ObserveRequest::default()).await.unwrap();
    let content = before.content.unwrap();
    let reference = content.trim_start().strip_prefix('[').unwrap().split_once(']').unwrap().0;
    let mut subscription = tokio::net::UnixStream::connect(&path).await.unwrap();
    send_control_request(&mut subscription, json!({"method":"subscribe_audit"})).await;
    assert_eq!(
        next_control_frame(&mut subscription).await,
        json!({"type":"control_reply","id":1,"ok":true,"result":{"subscribed":true}})
    );
    let waiting = agent
        .request_handoff(
            &handle,
            HandoffRequest {
                reason: HandoffReason::Login,
                instructions: "human step".into(),
                timeout_secs: Some(10),
            },
        )
        .await
        .unwrap();
    let HandoffState::WaitingForHuman { handoff_id, .. } = waiting else {
        panic!("handoff missing");
    };
    let handoff_audit = next_control_frame(&mut subscription).await;
    assert_eq!(handoff_audit["event"], "audit");
    assert_eq!(handoff_audit["audit"]["action_kind"], "handoff_begin");
    assert_eq!(handoff_audit["audit"]["handoff_id"], handoff_id);
    assert_eq!(seen.recv().await, Some(-9));
    let secret = "RemoteCanary-9B";
    let fill = json!({"method":"secret_fill","params":{"handle":handle,"handoff_id":handoff_id,
        "approval_id":"approved:one","operation":{"kind":"inject_and_submit","fields":[{"kind":"text","ref_id":reference,"value":secret}]}
    }});
    let fill_bytes = serde_json::to_vec(&fill).unwrap();
    let reply = control.request(&fill_bytes).await.unwrap();
    assert_eq!(reply["ok"], true, "{reply}");
    let fill_audit = next_control_frame(&mut subscription).await;
    assert_eq!(fill_audit["event"], "audit");
    assert_eq!(fill_audit["audit"]["action_kind"], "secret_fill");
    assert!(!fill_audit.to_string().contains(secret));
    assert_eq!(seen.recv().await, Some(9));
    assert_eq!(seen.recv().await, Some(-9));
    assert_eq!(
        control.request(&fill_bytes).await.unwrap()["error"]["code"],
        "approval_expired_or_replayed"
    );
    exercise_remote_forms(&control, &handle, &handoff_id, &mut seen).await;
    exercise_remote_stream(&path, &handle, &handoff_id, &send, &agent, &mut seen).await;
    let stopped = serde_json::to_vec(&json!({"method":"screencast_stop","params":{"handle":handle,"handoff_id":handoff_id}})).unwrap();
    assert_eq!(control.request(&stopped).await.unwrap()["ok"], true);
    assert_eq!(seen.recv().await, Some(-9));
    exercise_remote_origin(&control, &handle, &handoff_id, &send, &mut seen).await;
    let audit = fs::read_to_string(log).unwrap();
    assert!(!audit.contains(secret));
    assert!(!audit.contains(SECRET_OPTION));
    assert!(!audit.contains("Expiration month"));
    assert!(audit.lines().any(|line| {
        let event = serde_json::from_str::<Value>(line).unwrap();
        event["action_kind"] == "inspect_forms" && event["outcome"] == "ok" && event["origin"] == LENT && event["handoff_id"] == handoff_id
    }));
    assert!(
        audit
            .lines()
            .any(|line| serde_json::from_str::<Value>(line).unwrap() == fill_audit["audit"])
    );
    extension.abort();
    daemon.await.unwrap().unwrap();
}

async fn control_request(control: &ControlClient, request: Value) -> Value {
    control.request(&serde_json::to_vec(&request).unwrap()).await.unwrap()
}

fn inspect_request(handle: &BrowserHandle, handoff_id: &str) -> Value {
    json!({"method":"inspect_forms","params":{"handle":handle,"handoff_id":handoff_id}})
}

async fn exercise_remote_forms(control: &ControlClient, handle: &BrowserHandle, handoff_id: &str, seen: &mut mpsc::Receiver<i64>) {
    let rejected = control_request(control, inspect_request(handle, "another-handoff")).await;
    assert_eq!(rejected["error"]["code"], "handoff_not_active");
    assert!(seen.try_recv().is_err());

    let inspected = control_request(control, inspect_request(handle, handoff_id)).await;
    assert_eq!(inspected["ok"], true, "{inspected}");
    assert_eq!(inspected["result"]["origin"], LENT);
    let form = &inspected["result"]["forms"][0];
    let field = &form["fields"][0];
    assert_eq!(field["control"], "select");
    assert_eq!(field["label"], "Expiration month");
    assert_eq!(field["has_value"], true);
    assert!(!form.to_string().contains(SECRET_OPTION));
    assert_eq!(seen.recv().await, Some(9));
    assert_eq!(seen.recv().await, Some(-9));

    let mut fill = json!({"method":"secret_fill","params":{"handle":handle,"handoff_id":handoff_id,
        "approval_id":SECRET_OPTION,"operation":{"kind":"inject_and_submit","fields":[
            {"kind":"select","ref_id":field["ref_id"],"values":[SECRET_OPTION]}
        ],"submit_ref_id":form["submit_ref_id"]}
    }});
    let selected = control_request(control, fill.clone()).await;
    assert_eq!(selected["ok"], true, "{selected}");
    assert_eq!(seen.recv().await, Some(9));
    assert_eq!(seen.recv().await, Some(-9));

    fill["params"]["approval_id"] = json!("approved:stale");
    let stale = control_request(control, fill).await;
    assert_eq!(stale["error"]["code"], "stale_element_ref", "{stale}");
    assert_eq!(seen.recv().await, Some(9));
    assert_eq!(seen.recv().await, Some(-9));
}

async fn exercise_remote_origin(
    control: &ControlClient,
    handle: &BrowserHandle,
    handoff_id: &str,
    events: &mpsc::Sender<FixtureEvent>,
    seen: &mut mpsc::Receiver<i64>,
) {
    for (url, outcome) in [(REMOTE, Some("origin_or_rp_mismatch")), (LENT, None)] {
        let (moved, ready) = tokio::sync::oneshot::channel();
        events.send(FixtureEvent::NavigateDetached(url, moved)).await.unwrap();
        ready.await.unwrap();
        let inspection = control_request(control, inspect_request(handle, handoff_id)).await;
        if let Some(code) = outcome {
            assert_eq!(inspection["error"]["code"], code, "{inspection}");
            assert!(seen.try_recv().is_err());
        } else {
            assert_eq!(inspection["ok"], true, "{inspection}");
            assert_eq!(seen.recv().await, Some(9));
            assert_eq!(seen.recv().await, Some(-9));
        }
    }
}

async fn exercise_remote_stream(
    path: &std::path::Path,
    handle: &BrowserHandle,
    handoff_id: &str,
    events: &mpsc::Sender<FixtureEvent>,
    agent: &BridgeClient,
    seen: &mut mpsc::Receiver<i64>,
) {
    let mut socket = tokio::net::UnixStream::connect(path).await.unwrap();
    send_control_request(&mut socket, json!({
        "method":"screencast_start","params":{
            "handle":handle,"handoff_id":handoff_id,"config":{"format":{"format":"png"},"max_width":640,"max_height":480,"every_nth_frame":1}
        },
    })).await;
    assert_eq!(next_control_frame(&mut socket).await["ok"], true);
    assert_eq!(seen.recv().await, Some(9));
    let control = ControlClient::new(path.to_owned());
    let inspection = control_request(&control, inspect_request(handle, handoff_id)).await;
    assert_eq!(inspection["ok"], true, "{inspection}");
    let second_step = control_request(
        &control,
        json!({"method":"secret_fill","params":{"handle":handle,"handoff_id":handoff_id,
            "approval_id":"approved:second-step","operation":{"kind":"inject_and_submit","fields":[
                {"kind":"select","ref_id":inspection["result"]["forms"][0]["fields"][0]["ref_id"],"values":[SECRET_OPTION]}
            ]}
        }}),
    )
    .await;
    assert_eq!(second_step["ok"], true, "{second_step}");
    assert!(seen.try_recv().is_err());
    assert!(matches!(
        agent.act(handle, BrowserAction::Back).await,
        Err(BrowserError::HandoffPending)
    ));
    events.send(FixtureEvent::ScreenFrame).await.unwrap();
    let image = next_control_frame(&mut socket).await;
    assert_eq!(image["event"], "screencast_frame");
    assert_eq!(image["frame"]["width"], 1);
}

async fn send_control_request(socket: &mut tokio::net::UnixStream, request: Value) {
    let payload = serde_json::to_vec(&json!({"type":"control","id":1,"request":request})).unwrap();
    socket.write_u32_le(u32::try_from(payload.len()).unwrap()).await.unwrap();
    socket.write_all(&payload).await.unwrap();
}

async fn next_control_frame(socket: &mut tokio::net::UnixStream) -> Value {
    timeout(Duration::from_secs(2), async {
        let bytes = socket.read_u32_le().await.unwrap() as usize;
        assert!(bytes <= CONTROL_MAX_FRAME);
        let mut body = vec![0; bytes];
        socket.read_exact(&mut body).await.unwrap();
        serde_json::from_slice(&body).unwrap()
    })
    .await
    .unwrap()
}

async fn wait_ready(client: &BridgeClient) {
    timeout(Duration::from_secs(2), async {
        while client.ready().await.is_err() {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn bridge_quotas_isolate_owners_count_popups_and_recover_reclaimed_slots() {
    let root = tempfile::Builder::new().prefix("ob-").tempdir_in("/tmp").unwrap();
    fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let path = root.path().join("bridge.sock");
    assert!(BridgeDaemon::bind(&path, OriginPolicy::default(), UploadPolicy::default(), 33).is_err());
    let daemon = BridgeDaemon::bind(&path, OriginPolicy::default(), UploadPolicy::default(), 2).unwrap();
    let (native, browser) = duplex(8192);
    let (input, output) = split(native);
    let service = tokio::spawn(daemon.serve(input, output));
    let (events, incoming) = mpsc::channel(8);
    let (notices, mut seen) = mpsc::channel(8);
    let extension = tokio::spawn(mock_extension(browser, incoming, notices));
    let agent = BridgeClient::new(path);
    timeout(Duration::from_secs(2), async {
        while agent.ready().await.is_err() {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();

    let request = |owner: Option<&str>| OpenRequest {
        url: LOOPBACK.into(),
        location: BrowserLocation::UserBrowser,
        viewport: None,
        label: None,
        idle_ttl_secs: None,
        owner_session: owner.map(str::to_owned),
    };
    let alpha = Some("alpha");
    let (a, b, c) = tokio::join!(agent.open(request(alpha)), agent.open(request(alpha)), agent.open(request(alpha)));
    let tabs: Vec<_> = [a, b, c]
        .into_iter()
        .filter_map(|result| match result {
            Ok(tab) => Some(tab),
            Err(BrowserError::PolicyDenied(reason)) => {
                assert_eq!(reason, "session tab quota exceeded");
                None
            }
            Err(error) => panic!("{error}"),
        })
        .collect();
    let [parent, spare] = tabs.as_slice() else {
        panic!("expected two tabs")
    };
    let beta = agent.open(request(Some("beta"))).await.unwrap();
    let mut forged = parent.clone();
    forged.owner_session = None;
    assert!(matches!(
        agent.observe(&forged, ObserveRequest::default()).await,
        Err(BrowserError::PolicyDenied(reason)) if reason == "tab belongs to another session"
    ));
    assert_eq!(agent.list(Some("beta")).await.unwrap(), vec![beta]);
    let opener = parent.target_id.parse().unwrap();
    events.send(FixtureEvent::Adopt { id: 70, opener }).await.unwrap();
    assert_eq!(timeout(Duration::from_secs(2), seen.recv()).await.unwrap(), Some(70));
    assert_eq!(agent.list(alpha).await.unwrap().len(), 2);

    agent.close(spare).await.unwrap();
    assert_eq!(seen.recv().await, spare.target_id.parse().ok());
    events.send(FixtureEvent::Adopt { id: 71, opener }).await.unwrap();
    let popup = wait_for_lease(&agent, 71).await;
    assert_eq!(popup.owner_session.as_deref(), alpha);
    assert!(agent.list(alpha).await.unwrap().contains(&popup));

    events.send(FixtureEvent::ReclaimTab(71)).await.unwrap();
    timeout(Duration::from_secs(2), async {
        while agent.list(alpha).await.unwrap().contains(&popup) {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert!(
        agent
            .act(
                parent,
                BrowserAction::Resize {
                    viewport: Viewport::default(),
                },
            )
            .await
            .unwrap()
            .spawned_handle
            .is_none()
    );
    agent.open(request(alpha)).await.unwrap();
    agent.open(request(None)).await.unwrap();
    agent.open(request(None)).await.unwrap();
    assert!(matches!(agent.open(request(None)).await, Err(BrowserError::PolicyDenied(_))));

    extension.abort();
    service.await.unwrap().unwrap();
}

#[tokio::test]
async fn site_approval_cannot_override_an_explicit_admin_policy() {
    let root = tempfile::Builder::new().prefix("ob-").tempdir_in("/tmp").unwrap();
    fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let path = root.path().join("bridge.sock");
    let mut policy = OriginPolicy::default();
    policy.allowed_origins.push(REMOTE.parse().unwrap());
    let daemon = BridgeDaemon::bind(&path, policy, UploadPolicy::default(), 8).unwrap();
    daemon.origin_grants().grant(INTRANET, Duration::from_secs(5)).unwrap();
    let (native, browser) = duplex(8192);
    let (input, output) = split(native);
    let service = tokio::spawn(daemon.serve(input, output));
    let (_event_send, events) = mpsc::channel(8);
    let (notices, _notice_recv) = mpsc::channel(8);
    let extension = tokio::spawn(mock_extension(browser, events, notices));
    let agent = BridgeClient::new(path);
    timeout(Duration::from_secs(2), async {
        while agent.ready().await.is_err() {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    for url in [LOOPBACK, INTRANET] {
        let request = OpenRequest {
            url: url.into(),
            location: BrowserLocation::UserBrowser,
            viewport: None,
            label: None,
            idle_ttl_secs: None,
            owner_session: None,
        };
        assert!(matches!(agent.open(request).await, Err(BrowserError::PolicyDenied(_))), "{url}");
    }
    extension.abort();
    service.await.unwrap().unwrap();
}

async fn exercise_origin_approvals(agent: &BridgeClient, notices: &mut mpsc::Receiver<i64>) {
    let request = |url: &str| OpenRequest {
        url: url.into(),
        location: BrowserLocation::UserBrowser,
        viewport: None,
        label: None,
        idle_ttl_secs: None,
        owner_session: None,
    };
    for url in [LOOPBACK, INTRANET] {
        let tab = agent.open(request(url)).await.unwrap();
        let view = agent.observe(&tab, ObserveRequest::default()).await.unwrap();
        assert_eq!(view.url, format!("{url}/"));
        agent.close(&tab).await.unwrap();
        assert_eq!(notices.recv().await, Some(41));
    }
    for url in [
        "http://127.0.0.1:5174",
        "http://169.254.169.254",
        "http://[fe80::1]",
        "http://[fd00:ec2::254]",
    ] {
        assert!(
            matches!(agent.open(request(url)).await, Err(BrowserError::PolicyDenied(_))),
            "{url}"
        );
    }
}

async fn reject_raw_cdp(path: &std::path::Path) {
    let mut socket = tokio::net::UnixStream::connect(path).await.unwrap();
    let frame = BridgeFrame::Request {
        id: 1,
        method: BridgeMethod::CdpCall,
        params: json!({"tab_id":9,"command":"Runtime.evaluate","params":{"expression":"1"}}),
    };
    write_frame(&mut socket, &frame, BRIDGE_MAX_FRAME).await.unwrap();
    let response = read_frame(&mut socket, BRIDGE_MAX_FRAME).await.unwrap().unwrap();
    assert!(matches!(
        response,
        BridgeFrame::Response {
            ok: false,
            error: Some(BrowserError::Protocol(_)),
            ..
        }
    ));
}

async fn wait_for_lease(agent: &BridgeClient, id: i64) -> BrowserHandle {
    timeout(Duration::from_secs(3), async {
        loop {
            if let Some(handle) = agent
                .list(None)
                .await
                .unwrap()
                .into_iter()
                .find(|handle| handle.target_id == id.to_string())
            {
                break handle;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap()
}

async fn exercise_cdp(agent: &BridgeClient, lent: &BrowserHandle, events: &mpsc::Sender<FixtureEvent>, file: &std::path::Path) {
    events.send(FixtureEvent::Diagnostics).await.unwrap();
    sleep(Duration::from_millis(30)).await;
    let view = agent
        .observe(
            lent,
            ObserveRequest {
                screenshot: Some(ScreenshotRequest {
                    format: ScreenshotFormat::Png,
                    ..ScreenshotRequest::default()
                }),
                ..ObserveRequest::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(view.screenshot.unwrap().width, 1);
    assert_eq!(view.viewport.width, 640);
    let content = view.content.as_deref().unwrap();
    assert!(content.contains("value=\"ordinary\""));
    assert_eq!(view.diagnostics.console[0].text, "[REDACTED]");
    assert!(!serde_json::to_string(&view.diagnostics).unwrap().contains("hidden"));
    assert!(
        agent
            .observe(
                lent,
                ObserveRequest {
                    diag_cursor: Some(view.next_diag_cursor),
                    view: ObserveView::Minimal,
                    ..ObserveRequest::default()
                }
            )
            .await
            .unwrap()
            .diagnostics
            .console
            .is_empty()
    );
    let reference = content.trim_start().strip_prefix('[').unwrap().split_once(']').unwrap().0;
    let actions = element_actions(reference.into(), file.display().to_string());
    for action in actions {
        agent.act(lent, action).await.unwrap();
    }
    events.send(FixtureEvent::Popup).await.unwrap();
    let popup = wait_for_lease(agent, 10).await;
    let result = agent
        .act(
            lent,
            BrowserAction::Press {
                key: "Enter".into(),
                modifiers: BTreeSet::new(),
            },
        )
        .await
        .unwrap();
    assert_eq!(result.spawned_handle, Some(popup.clone()));
    agent.close(&popup).await.unwrap();
    for action in [
        BrowserAction::Navigate {
            url: format!("{LENT}/same"),
        },
        BrowserAction::Back,
        BrowserAction::Forward,
        BrowserAction::Reload { ignore_cache: false },
        BrowserAction::Resize {
            viewport: Viewport::default(),
        },
        BrowserAction::Dialog {
            accept: true,
            prompt_text: None,
        },
        BrowserAction::Wait {
            condition: WaitCondition::Load,
            timeout_ms: Some(500),
        },
    ] {
        agent.act(lent, action).await.unwrap();
    }
    assert!(matches!(
        agent.act(lent, BrowserAction::Navigate { url: REMOTE.into() }).await,
        Err(BrowserError::PolicyDenied(_))
    ));
    assert!(matches!(
        agent
            .act(
                lent,
                BrowserAction::Eval {
                    script: "1".into(),
                    approval_digest: eval_digest("1")
                }
            )
            .await,
        Err(BrowserError::PolicyDenied(_))
    ));
}

fn element_actions(reference: String, upload: String) -> [BrowserAction; 6] {
    [
        BrowserAction::Click {
            ref_id: reference.clone(),
            button: MouseButton::Left,
            click_count: 1,
        },
        BrowserAction::Type {
            ref_id: reference.clone(),
            text: "sample".into(),
            clear_first: false,
            submit: false,
        },
        BrowserAction::Select {
            ref_id: reference.clone(),
            values: vec!["option".into()],
        },
        BrowserAction::Hover { ref_id: reference.clone() },
        BrowserAction::Scroll {
            delta_x: 0,
            delta_y: 20,
            ref_id: Some(reference.clone()),
        },
        BrowserAction::Upload {
            ref_id: reference,
            paths: vec![upload],
        },
    ]
}

async fn exercise_handoff(
    agent: &BridgeClient,
    events: &mpsc::Sender<FixtureEvent>,
    lent: &BrowserHandle,
    notices: &mut mpsc::Receiver<i64>,
) {
    let request = || HandoffRequest {
        reason: HandoffReason::Login,
        instructions: "Sign in".into(),
        timeout_secs: Some(3),
    };
    let id = |state| match state {
        HandoffState::WaitingForHuman { handoff_id, .. } => handoff_id,
        _ => panic!("handoff did not start"),
    };
    let first = id(agent.request_handoff(lent, request()).await.unwrap());
    assert_eq!(notices.recv().await, Some(10));
    assert_eq!(notices.recv().await, Some(-9));
    assert!(matches!(
        agent.act(lent, BrowserAction::Back).await,
        Err(BrowserError::HandoffPending)
    ));
    assert!(agent.observe(lent, ObserveRequest::default()).await.unwrap().content.is_none());
    events.send(FixtureEvent::Continue(first.clone())).await.unwrap();
    assert!(matches!(
        agent.wait_handoff(lent, &first).await.unwrap(),
        HandoffState::Resumed { .. }
    ));
    agent.act(lent, BrowserAction::Back).await.unwrap();
    let second = id(agent.request_handoff(lent, request()).await.unwrap());
    assert_eq!(notices.recv().await, Some(-9));
    events.send(FixtureEvent::Reclaim(second.clone())).await.unwrap();
    assert!(matches!(
        agent.wait_handoff(lent, &second).await.unwrap(),
        HandoffState::Reclaimed { .. }
    ));
    assert_eq!(agent.list(None).await.unwrap(), Vec::new());
}

enum FixtureEvent {
    ScreenFrame,
    Lend,
    Diagnostics,
    Popup,
    Adopt { id: i64, opener: i64 },
    ReclaimTab(i64),
    Cross,
    NavigateDetached(&'static str, tokio::sync::oneshot::Sender<()>),
    Continue(String),
    Reclaim(String),
}

struct FixtureTab {
    url: String,
    loader: u32,
    attached: bool,
    handoff_origin: Option<String>,
    selection_applied: bool,
}

impl FixtureTab {
    fn new(url: &str) -> Self {
        Self {
            url: url.trim_end_matches('/').to_owned() + "/",
            loader: 1,
            attached: true,
            handoff_origin: None,
            selection_applied: false,
        }
    }

    fn check_handoff_origin(&self) -> Result<(), BrowserError> {
        let origin = AuditOrigin::from_url(&self.url);
        if self.handoff_origin.as_deref() == origin.as_ref().map(AuditOrigin::as_str) && origin.is_some() {
            Ok(())
        } else {
            Err(BrowserError::OriginOrRpMismatch)
        }
    }
}

async fn mock_extension(browser: DuplexStream, mut events: mpsc::Receiver<FixtureEvent>, seen: mpsc::Sender<i64>) {
    let (mut reader, mut writer) = split(browser);
    let hello = BridgeFrame::Event {
        event: BridgeEvent::ExtensionHello {
            version: PROTOCOL_VERSION,
            allowed_origins: vec![LOOPBACK.into()],
        },
    };
    write_frame(&mut writer, &hello, BRIDGE_MAX_FRAME).await.unwrap();
    let mut tabs = HashMap::new();
    let (requests, mut incoming) = mpsc::channel(64);
    let read = async {
        while let Some(frame) = read_frame(&mut reader, EXTENSION_MAX_FRAME).await.unwrap() {
            requests.send(frame).await.unwrap();
        }
    };
    let run = async {
        loop {
            tokio::select! {
                Some(BridgeFrame::Request {id,method,params})=incoming.recv()=>{
                    let reply=match fixture_request(&mut tabs,method,&params,&seen).await {
                        Ok(result) => BridgeFrame::Response {id,ok:true,result:Some(result),error:None},
                        Err(error) => BridgeFrame::Response {id,ok:false,result:None,error:Some(error)},
                    };
                    write_frame(&mut writer,&reply,BRIDGE_MAX_FRAME).await.unwrap();
                }
                Some(event)=events.recv()=>{
                    for event in fixture_event(&mut tabs,event) {
                        write_frame(&mut writer,&BridgeFrame::Event {event},BRIDGE_MAX_FRAME).await.unwrap();
                    }
                }
                else=>break,
            }
        }
    };
    tokio::select! {()=read=>{},()=run=>{}}
}

async fn fixture_request(
    tabs: &mut HashMap<i64, FixtureTab>,
    method: BridgeMethod,
    params: &Value,
    seen: &mpsc::Sender<i64>,
) -> Result<Value, BrowserError> {
    let tab = params["tab_id"].as_i64().unwrap_or_default();
    Ok(match method {
        BridgeMethod::Open => {
            let origin = params["origin"].as_str().unwrap();
            assert!([REMOTE, LOOPBACK, INTRANET].contains(&origin), "{origin}");
            let id = (41..70).find(|id| !tabs.contains_key(id)).unwrap();
            tabs.insert(id, FixtureTab::new(origin));
            json!({"tab_id":id,"url":origin,"group_id":3})
        }
        BridgeMethod::CdpCall => {
            let state = tabs.get_mut(&tab).unwrap();
            assert!(state.attached);
            let method = params["command"].as_str().unwrap();
            assert!(CdpMethodPolicy::is_allowed_method(method), "{method}");
            cdp_reply(state, method, &params["params"])
        }
        BridgeMethod::HandoffRemoteAttach => {
            let state = tabs.get_mut(&tab).unwrap();
            assert!(!state.attached);
            state.check_handoff_origin()?;
            state.attached = true;
            seen.send(tab).await.unwrap();
            Value::Null
        }
        BridgeMethod::HandoffRemoteDetach => {
            let state = tabs.get_mut(&tab).unwrap();
            if std::mem::take(&mut state.attached) {
                seen.send(-tab).await.unwrap();
            }
            state.check_handoff_origin()?;
            Value::Null
        }
        BridgeMethod::HandoffBegin => {
            let state = tabs.get_mut(&tab).unwrap();
            state.attached = false;
            state.handoff_origin = params["state"]["origin"].as_str().map(str::to_owned);
            seen.send(-tab).await.unwrap();
            Value::Null
        }
        BridgeMethod::HandoffRemoteCall => {
            let state = tabs.get_mut(&tab).unwrap();
            assert!(state.attached);
            state.check_handoff_origin()?;
            let method = params["command"].as_str().unwrap();
            cdp_reply(state, method, &params["params"])
        }
        BridgeMethod::Close => {
            tabs.remove(&tab);
            seen.send(tab).await.unwrap();
            Value::Null
        }
        BridgeMethod::Release => {
            tabs.remove(&tab);
            Value::Null
        }
        other => panic!("unexpected native request {other:?}"),
    })
}

fn fixture_event(tabs: &mut HashMap<i64, FixtureTab>, event: FixtureEvent) -> Vec<BridgeEvent> {
    let diagnostics = |method: &str, params| BridgeEvent::CdpEvent {
        tab_id: 9,
        method: method.into(),
        params,
    };
    match event {
        FixtureEvent::ScreenFrame => vec![diagnostics("Page.screencastFrame", json!({"data":PNG,"sessionId":4}))],
        FixtureEvent::Lend => {
            tabs.insert(9, FixtureTab::new(LENT));
            vec![BridgeEvent::TabLent {
                tab_id: 9,
                url: LENT.into(),
            }]
        }
        FixtureEvent::Diagnostics => vec![
            diagnostics(
                "Runtime.consoleAPICalled",
                json!({"type":"log","args":[{"value":"Authorization: hidden"}]}),
            ),
            diagnostics("Network.requestWillBeSentExtraInfo", json!({"headers":{"Cookie":"hidden"}})),
        ],
        FixtureEvent::Popup => {
            tabs.insert(10, FixtureTab::new(LENT));
            vec![BridgeEvent::TabAdopted {
                tab_id: 10,
                opener_id: 9,
                url: LENT.into(),
                group_id: 3,
            }]
        }
        FixtureEvent::Adopt { id, opener } => {
            let url = tabs[&opener].url.clone();
            tabs.insert(id, FixtureTab::new(&url));
            vec![BridgeEvent::TabAdopted {
                tab_id: id,
                opener_id: opener,
                url,
                group_id: 3,
            }]
        }
        FixtureEvent::ReclaimTab(tab_id) => {
            tabs.remove(&tab_id);
            vec![BridgeEvent::TabReclaimed { tab_id }]
        }
        FixtureEvent::Cross => vec![BridgeEvent::TabNavigated {
            tab_id: 9,
            url: REMOTE.into(),
        }],
        FixtureEvent::NavigateDetached(url, moved) => {
            let state = tabs.get_mut(&9).unwrap();
            assert!(!state.attached);
            state.url = url.into();
            state.loader += 1;
            moved.send(()).unwrap();
            Vec::new()
        }
        FixtureEvent::Continue(handoff_id) => {
            let state = tabs.get_mut(&9).unwrap();
            state.attached = true;
            state.handoff_origin = None;
            vec![BridgeEvent::HandoffResolved {
                tab_id: 9,
                handoff_id,
                resolution: HandoffResolution::Continue,
                url: Some(state.url.clone()),
            }]
        }
        FixtureEvent::Reclaim(handoff_id) => {
            tabs.remove(&9);
            vec![BridgeEvent::HandoffResolved {
                tab_id: 9,
                handoff_id,
                resolution: HandoffResolution::Reclaim,
                url: None,
            }]
        }
    }
}

fn cdp_reply(tab: &mut FixtureTab, method: &str, params: &Value) -> Value {
    match method {
        "Page.getFrameTree" => json!({"frameTree":{"frame":{"id":"main","url":tab.url,"loaderId":tab.loader.to_string()}}}),
        "Page.createIsolatedWorld" => json!({"executionContextId":1}),
        "Runtime.evaluate" => runtime_eval(tab, params["expression"].as_str().unwrap()),
        "Page.captureScreenshot" => json!({"data":PNG}),
        "Accessibility.getFullAXTree" => json!({"nodes":[{
            "nodeId":"one","backendDOMNodeId":7,"role":{"value":"textbox"},"name":{"value":"Normal input"},
            "value":{"value":"ordinary"},"properties":[{"name":"focusable","value":{"value":true}}],
        }]}),
        "DOM.resolveNode" => json!({"object":{"objectId":"node"}}),
        "DOM.describeNode" if tab.handoff_origin.is_some() => {
            assert_eq!(params["depth"], 0);
            match params["objectId"].as_str().unwrap() {
                "select" => json!({"node":{"backendNodeId":8}}),
                "submit" => json!({"node":{"backendNodeId":9}}),
                _ => panic!("unexpected form object"),
            }
        }
        "Runtime.getProperties" => {
            assert_eq!(params, &json!({"objectId":"inspection","ownProperties":true}));
            fixture_form_properties()
        }
        "DOM.getNodeForLocation" => json!({"backendNodeId":7}),
        "Runtime.callFunctionOn" if params["functionDeclaration"] == octoii_browser_cdp::INSPECT_FORMS => {
            assert_eq!(params["arguments"], json!([{"value":tab.url}]));
            assert_eq!(params["objectGroup"], "octoii-forms");
            assert_eq!(params["returnByValue"], false);
            json!({"result":{"objectId":"inspection"}})
        }
        "Runtime.callFunctionOn" if params["functionDeclaration"] == octoii_browser_cdp::SELECT_TRUSTED => {
            assert_eq!(params["arguments"], json!([{"value":tab.url},{"value":[SECRET_OPTION]}]));
            tab.selection_applied = true;
            json!({"result":{"value":true}})
        }
        "Runtime.callFunctionOn" if params["functionDeclaration"] == octoii_browser_cdp::SUBMIT_TRUSTED => {
            assert_eq!(params["arguments"], json!([{"value":tab.url},{"value":"injected"}]));
            assert!(std::mem::take(&mut tab.selection_applied));
            tab.loader += 1;
            tab.url = format!("{LENT}/step-two");
            json!({"result":{"value":true}})
        }
        "Runtime.callFunctionOn" if params["functionDeclaration"] == octoii_browser_cdp::CONFIRM_FOCUSED => {
            json!({"result":{"value":true}})
        }
        "Runtime.callFunctionOn" if params["executionContextId"].is_number() => {
            let values: Vec<_> = params["arguments"]
                .as_array()
                .unwrap()
                .iter()
                .map(|_| json!({"visible":true,"sensitive":false,"x":4,"y":4,"left":0,"top":0}))
                .collect();
            json!({"result":{"value":values}})
        }
        "Runtime.callFunctionOn" => json!({"result":{"value":{"visible":true,"sensitive":false,"x":4,"y":4,"left":0,"top":0}}}),
        "Page.getNavigationHistory" => json!({"currentIndex":1,"entries":[
            {"id":1,"url":LENT},{"id":2,"url":tab.url},{"id":3,"url":LENT},
        ]}),
        "Page.navigate" => {
            tab.url = params["url"].as_str().unwrap().into();
            json!({})
        }
        "Page.reload" | "Page.navigateToHistoryEntry" => {
            tab.loader += 1;
            json!({})
        }
        _ => json!({}),
    }
}

fn fixture_form_properties() -> Value {
    let metadata = json!({"origin":LENT,"forms":[{
        "kind":"payment","action_origin":LENT,
        "fields":[{
            "ref_id":"n0","control":"select","input_type":"select-one","autocomplete":["cc-exp-month"],
            "name_hint":"month","label":"Expiration month","has_value":true,"autofilled":false,"sensitive":true,
            "options":{"labels":["January"],"count":1}
        }],
        "submit_ref_id":"n1","webauthn_trigger_ref_id":null
    }]});
    json!({"result":[
        {"name":"metadata","value":{"value":metadata.to_string()}},
        {"name":"n0","value":{"objectId":"select"}},
        {"name":"n1","value":{"objectId":"submit"}}
    ]})
}

fn runtime_eval(tab: &FixtureTab, expression: &str) -> Value {
    let value = if expression == "location.href" {
        json!(tab.url)
    } else if expression == "document.readyState" {
        json!("complete")
    } else if expression.contains("viewport:") {
        json!({"title":"test","text":"ordinary content","viewport":{
            "width":640,"height":480,"scroll_x":0,"scroll_y":0,"scroll_width":640,"scroll_height":480,
        }})
    } else {
        Value::Null
    };
    json!({"result":{"value":value}})
}
