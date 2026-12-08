use std::{
    collections::{BTreeSet, HashMap},
    fs,
    os::unix::fs::PermissionsExt,
    time::Duration,
};

use octoii_browser_bridge::{
    BRIDGE_MAX_FRAME, BridgeClient, BridgeDaemon, BridgeEvent, BridgeFrame, BridgeMethod, EXTENSION_MAX_FRAME, PROTOCOL_VERSION,
    read_frame, write_frame,
};
use octoii_browser_core::{
    BrowserAction, BrowserBackend, BrowserError, BrowserHandle, BrowserLocation, CdpMethodPolicy, HandoffReason, HandoffRequest,
    HandoffResolution, HandoffState, MouseButton, ObserveRequest, OpenRequest, OriginPolicy, Viewport, WaitCondition, eval_digest,
};
use serde_json::{Value, json};
use tokio::{
    io::{DuplexStream, duplex, split},
    sync::mpsc,
    time::{sleep, timeout},
};

const LENT: &str = "http://192.168.0.5:8080";
const REMOTE: &str = "https://8.8.8.8";
const PNG: &str = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAIAAACQd1PeAAAADElEQVR4nGP4//8/AAX+Av4N70a4AAAAAElFTkSuQmCC";

#[tokio::test]
async fn native_endpoint_enforces_tab_cdp_handoff_and_socket_permissions() {
    let root = tempfile::Builder::new().prefix("ob-").tempdir_in("/tmp").unwrap();
    let socket = root.path().join("bridge.sock");
    fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let daemon = BridgeDaemon::bind(&socket, OriginPolicy::default()).unwrap();
    assert!(BridgeDaemon::bind(&socket, OriginPolicy::default()).is_err());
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
    assert_eq!(agent.list().await.unwrap(), Vec::new());
    reject_raw_cdp(&socket).await;
    let request = OpenRequest {
        url: REMOTE.into(),
        location: BrowserLocation::UserBrowser,
        viewport: None,
        label: None,
        idle_ttl_secs: Some(1),
    };
    assert!(agent.open(request.clone()).await.is_err());
    grants.grant(REMOTE, Duration::from_secs(3)).unwrap();
    let owned = agent.open(request).await.unwrap();
    assert_eq!(agent.list().await.unwrap(), vec![owned]);
    assert_eq!(timeout(Duration::from_secs(3), notifications.recv()).await.unwrap(), Some(41));

    let forged = BrowserHandle {
        id: "forged".into(),
        target_id: "9".into(),
        location: BrowserLocation::UserBrowser,
        created_at_ms: 0,
    };
    assert!(matches!(
        agent.act(&forged, BrowserAction::Back).await,
        Err(BrowserError::TabNotLeased)
    ));
    events.send(FixtureEvent::Lend).await.unwrap();
    let lent = wait_for_lease(&agent, 9).await;
    exercise_cdp(&agent, &lent, &events).await;
    exercise_handoff(&agent, &events, &lent, &mut notifications).await;
    events.send(FixtureEvent::Lend).await.unwrap();
    let lent = wait_for_lease(&agent, 9).await;
    events.send(FixtureEvent::Cross).await.unwrap();
    timeout(Duration::from_secs(2), async {
        while agent.list().await.unwrap().contains(&lent) {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();

    extension.abort();
    daemon.await.unwrap().unwrap();
    assert!(!socket.exists());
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
                .list()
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

async fn exercise_cdp(agent: &BridgeClient, lent: &BrowserHandle, events: &mpsc::Sender<FixtureEvent>) {
    events.send(FixtureEvent::Diagnostics).await.unwrap();
    sleep(Duration::from_millis(30)).await;
    let view = agent
        .observe(
            lent,
            ObserveRequest {
                include_screenshot: true,
                ..ObserveRequest::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(view.screenshot.unwrap().width, 1);
    assert_eq!(view.viewport.width, 640);
    assert_eq!(view.a11y[0].value.as_deref(), Some("ordinary"));
    assert_eq!(view.diagnostics.console[0].text, "[REDACTED]");
    assert!(!serde_json::to_string(&view.diagnostics).unwrap().contains("hidden"));
    assert!(
        agent
            .observe(
                lent,
                ObserveRequest {
                    diag_cursor: Some(view.next_diag_cursor),
                    include_a11y: false,
                    ..ObserveRequest::default()
                }
            )
            .await
            .unwrap()
            .diagnostics
            .console
            .is_empty()
    );
    let actions = element_actions(view.a11y[0].ref_id.clone());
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

fn element_actions(reference: String) -> [BrowserAction; 6] {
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
            paths: vec!["/tmp/fixture.txt".into()],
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
    assert!(agent.observe(lent, ObserveRequest::default()).await.unwrap().text.is_none());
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
    assert_eq!(agent.list().await.unwrap(), Vec::new());
}

enum FixtureEvent {
    Lend,
    Diagnostics,
    Popup,
    Cross,
    Continue(String),
    Reclaim(String),
}

struct FixtureTab {
    url: String,
    loader: u32,
    attached: bool,
}

impl FixtureTab {
    fn new(url: &str) -> Self {
        Self {
            url: url.trim_end_matches('/').to_owned() + "/",
            loader: 1,
            attached: true,
        }
    }
}

async fn mock_extension(browser: DuplexStream, mut events: mpsc::Receiver<FixtureEvent>, seen: mpsc::Sender<i64>) {
    let (mut reader, mut writer) = split(browser);
    let hello = BridgeFrame::Event {
        event: BridgeEvent::ExtensionHello {
            version: PROTOCOL_VERSION,
            allowed_origins: Vec::new(),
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
                    let result=fixture_request(&mut tabs,method,&params,&seen).await;
                    let reply=BridgeFrame::Response {id,ok:true,result:Some(result),error:None};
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

async fn fixture_request(tabs: &mut HashMap<i64, FixtureTab>, method: BridgeMethod, params: &Value, seen: &mpsc::Sender<i64>) -> Value {
    let tab = params["tab_id"].as_i64().unwrap_or_default();
    match method {
        BridgeMethod::Open => {
            assert_eq!(params["origin"], REMOTE);
            tabs.insert(41, FixtureTab::new(REMOTE));
            json!({"tab_id":41,"url":REMOTE,"group_id":3})
        }
        BridgeMethod::CdpCall => {
            let state = tabs.get_mut(&tab).unwrap();
            assert!(state.attached);
            let method = params["command"].as_str().unwrap();
            assert!(CdpMethodPolicy::is_allowed_method(method), "{method}");
            cdp_reply(state, method, &params["params"])
        }
        BridgeMethod::HandoffBegin => {
            tabs.get_mut(&tab).unwrap().attached = false;
            seen.send(-tab).await.unwrap();
            Value::Null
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
    }
}

fn fixture_event(tabs: &mut HashMap<i64, FixtureTab>, event: FixtureEvent) -> Vec<BridgeEvent> {
    let diagnostics = |method: &str, params| BridgeEvent::CdpEvent {
        tab_id: 9,
        method: method.into(),
        params,
    };
    match event {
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
        FixtureEvent::Cross => vec![BridgeEvent::TabNavigated {
            tab_id: 9,
            url: REMOTE.into(),
        }],
        FixtureEvent::Continue(handoff_id) => {
            let state = tabs.get_mut(&9).unwrap();
            state.attached = true;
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
        "DOM.getNodeForLocation" => json!({"backendNodeId":7}),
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
