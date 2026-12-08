use std::{fs, os::unix::fs::PermissionsExt, time::Duration};

use octoii_browser_bridge::{
    BRIDGE_MAX_FRAME, BridgeClient, BridgeDaemon, BridgeEvent, BridgeFrame, BridgeMethod, EXTENSION_MAX_FRAME, PROTOCOL_VERSION,
    read_frame, write_frame,
};
use octoii_browser_core::{
    BrowserAction, BrowserBackend, BrowserError, BrowserHandle, BrowserLocation, HandoffReason, HandoffRequest, HandoffResolution,
    HandoffState, ObserveRequest, OpenRequest, OriginPolicy,
};
use serde_json::{Value, json};
use tokio::{
    io::{DuplexStream, duplex, split},
    sync::mpsc,
    time::{sleep, timeout},
};

#[tokio::test]
async fn native_endpoint_enforces_tab_leases_handoff_and_socket_permissions() {
    let root = tempfile::Builder::new().prefix("ob-").tempdir_in("/tmp").unwrap();
    let socket = root.path().join("bridge.sock");
    let policy = OriginPolicy::default();
    fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let daemon = BridgeDaemon::bind(&socket, policy.clone()).unwrap();
    assert!(BridgeDaemon::bind(&socket, policy).is_err());
    assert_eq!(fs::metadata(&socket).unwrap().permissions().mode() & 0o777, 0o600);
    let (native, browser) = duplex(32_768);
    let (reader, writer) = split(native);
    let daemon = tokio::spawn(daemon.serve(reader, writer));
    let (events, outgoing_events) = mpsc::channel(8);
    let (closed, mut notifications) = mpsc::channel(8);
    let url = "https://8.8.8.8";
    let extension = tokio::spawn(mock_extension(browser, outgoing_events, closed, url));
    let client = BridgeClient::new(socket.clone());

    timeout(Duration::from_secs(2), async {
        while client.ready().await.is_err() {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(client.list().await.unwrap(), Vec::new());

    let owned = client
        .open(OpenRequest {
            url: url.into(),
            location: BrowserLocation::UserBrowser,
            viewport: None,
            label: None,
            idle_ttl_secs: Some(1),
        })
        .await
        .unwrap();
    assert_eq!(client.list().await.unwrap(), vec![owned]);
    assert_eq!(timeout(Duration::from_secs(3), notifications.recv()).await.unwrap(), Some(41));

    let forged = BrowserHandle {
        id: "forged".into(),
        target_id: "9".into(),
        location: BrowserLocation::UserBrowser,
        created_at_ms: 0,
    };
    assert!(matches!(
        client.act(&forged, BrowserAction::Back).await,
        Err(BrowserError::TabNotLeased)
    ));

    events
        .send(BridgeEvent::TabLent {
            tab_id: 9,
            url: url.into(),
        })
        .await
        .unwrap();
    let lent = timeout(Duration::from_secs(2), async {
        loop {
            let mut visible = client.list().await.unwrap();
            if let Some(handle) = visible.pop() {
                break handle;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(lent.target_id, "9");
    assert!(matches!(
        client
            .act(
                &lent,
                BrowserAction::Navigate {
                    url: "https://1.1.1.1".into()
                }
            )
            .await,
        Err(BrowserError::PolicyDenied(_))
    ));

    exercise_handoff(&client, &events, &lent, url).await;
    extension.abort();
    daemon.await.unwrap().unwrap();
    assert!(!socket.exists());
}

async fn exercise_handoff(client: &BridgeClient, events: &mpsc::Sender<BridgeEvent>, lent: &BrowserHandle, url: &str) {
    let request = || HandoffRequest {
        reason: HandoffReason::Login,
        instructions: "Sign in".into(),
        timeout_secs: Some(5),
    };
    let first = client.request_handoff(lent, request()).await.unwrap();
    let HandoffState::WaitingForHuman { handoff_id, .. } = first else {
        panic!("handoff should be pending")
    };
    assert!(matches!(
        client.act(lent, BrowserAction::Back).await,
        Err(BrowserError::HandoffPending)
    ));
    let view = client.observe(lent, ObserveRequest::default()).await.unwrap();
    assert!(matches!(view.handoff, Some(HandoffState::WaitingForHuman { .. })));
    assert!(view.text.is_none());

    let continue_action = async {
        sleep(Duration::from_millis(20)).await;
        events
            .send(BridgeEvent::HandoffResolved {
                tab_id: 9,
                handoff_id: handoff_id.clone(),
                resolution: HandoffResolution::Continue,
                url: Some(url.into()),
            })
            .await
            .unwrap();
    };
    let (resolved, ()) = tokio::join!(client.wait_handoff(lent, &handoff_id), continue_action);
    assert!(matches!(resolved.unwrap(), HandoffState::Resumed { .. }));
    client.act(lent, BrowserAction::Back).await.unwrap();

    let second = client.request_handoff(lent, request()).await.unwrap();
    let HandoffState::WaitingForHuman { handoff_id, .. } = second else {
        panic!("handoff should be pending")
    };
    let reclaim_action = async {
        sleep(Duration::from_millis(20)).await;
        events
            .send(BridgeEvent::HandoffResolved {
                tab_id: 9,
                handoff_id: handoff_id.clone(),
                resolution: HandoffResolution::Reclaim,
                url: None,
            })
            .await
            .unwrap();
    };
    let (resolved, ()) = tokio::join!(client.wait_handoff(lent, &handoff_id), reclaim_action);
    assert!(matches!(resolved.unwrap(), HandoffState::Reclaimed { .. }));
    assert!(matches!(
        client.act(lent, BrowserAction::Back).await,
        Err(BrowserError::TabNotLeased)
    ));
    assert_eq!(client.list().await.unwrap(), Vec::new());
}

async fn mock_extension(browser: DuplexStream, mut events: mpsc::Receiver<BridgeEvent>, closed: mpsc::Sender<i64>, url: &str) {
    let (mut reader, mut writer) = split(browser);
    let hello = BridgeFrame::Event {
        event: BridgeEvent::ExtensionHello {
            version: PROTOCOL_VERSION,
            allowed_origins: vec![url.into()],
        },
    };
    write_frame(&mut writer, &hello, BRIDGE_MAX_FRAME).await.unwrap();
    let (replies, mut outbound) = mpsc::channel(8);
    let messages = async {
        while let Some(BridgeFrame::Request { id, method, params }) = read_frame(&mut reader, EXTENSION_MAX_FRAME).await.unwrap() {
            let result = match method {
                BridgeMethod::Open => json!({"tab_id":41,"url":url,"group_id":3}),
                BridgeMethod::HandoffBegin => Value::Null,
                BridgeMethod::Act => json!({"value":null,"spawned_handle":null,"download":null}),
                BridgeMethod::Close => {
                    closed.send(params["tab_id"].as_i64().unwrap()).await.unwrap();
                    Value::Null
                }
                other => panic!("unexpected native method {other:?}"),
            };
            replies
                .send(BridgeFrame::Response {
                    id,
                    ok: true,
                    result: Some(result),
                    error: None,
                })
                .await
                .unwrap();
        }
    };
    let output = async {
        loop {
            let message = tokio::select! {
                Some(reply) = outbound.recv() => reply,
                Some(event) = events.recv() => BridgeFrame::Event {event},
                else => break,
            };
            write_frame(&mut writer, &message, BRIDGE_MAX_FRAME).await.unwrap();
        }
    };
    tokio::select! { () = messages => {}, () = output => {} }
}
