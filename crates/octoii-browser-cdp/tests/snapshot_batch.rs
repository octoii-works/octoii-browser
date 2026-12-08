use std::sync::Mutex;

use octoii_browser_cdp::{CdpPage, CdpTransport, PageScope, UploadPolicy};
use octoii_browser_core::{BoxFuture, BrowserAction, BrowserError, BrowserHandle, BrowserLocation, MouseButton, ObserveRequest};
use serde_json::{Value, json};

const NODES: usize = 96;
const URL: &str = "https://example.com/";

#[derive(Debug, Default)]
struct Transport(Mutex<Vec<&'static str>>);

impl CdpTransport for &Transport {
    fn call(&self, method: &'static str, params: Value) -> BoxFuture<'_, Result<Value, BrowserError>> {
        Box::pin(async move {
            self.0.lock().unwrap().push(method);
            Ok(reply(method, &params))
        })
    }
}

fn reply(method: &str, params: &Value) -> Value {
    match method {
        "Page.getFrameTree" => json!({"frameTree":{"frame":{"id":"main","url":URL,"loaderId":"loader"}}}),
        "Page.createIsolatedWorld" => json!({"executionContextId":1}),
        "Runtime.evaluate" if params["expression"] == "location.href" => json!({"result":{"value":URL}}),
        "Runtime.evaluate" => json!({"result":{"value":{"title":"fixture","viewport":{
            "width":800,"height":600,"scroll_x":0,"scroll_y":0,"scroll_width":800,"scroll_height":600
        }}}}),
        "Accessibility.getFullAXTree" => json!({"nodes":(1..=NODES).map(|index|json!({
            "nodeId":index.to_string(),"backendDOMNodeId":index,"role":{"value":"textbox"},
            "value":{"value":"sample value"},
        })).collect::<Vec<_>>() }),
        "DOM.resolveNode" if params["backendNodeId"] == 8000 => json!({}),
        "DOM.resolveNode" => json!({"object":{"objectId":params["backendNodeId"].to_string()}}),
        "DOM.getNodeForLocation" => json!({"frameId":"main","backendNodeId":8000}),
        "Runtime.callFunctionOn" if params["objectId"].is_string() => {
            if params["functionDeclaration"].as_str().unwrap().contains("getBoundingClientRect") {
                json!({"result":{"value":{"visible":true,"x":12,"y":12}}})
            } else {
                json!({"result":{"value":null}})
            }
        }
        "Runtime.callFunctionOn" => {
            assert_eq!(params["executionContextId"], 1);
            let elements = params["arguments"].as_array().unwrap();
            assert_eq!(elements.len(), NODES);
            json!({"result":{"value":elements.iter().map(|node|json!({
                "visible":true,"sensitive":node["objectId"]=="1",
            })).collect::<Vec<_>>()}})
        }
        "Runtime.releaseObject" | "Runtime.releaseObjectGroup" | "DOM.getDocument" | "DOM.scrollIntoViewIfNeeded" => json!({}),
        other => panic!("unexpected CDP command {other}"),
    }
}

#[tokio::test]
async fn many_nodes_use_one_geometry_call_and_one_cleanup_per_document() {
    let transport = Transport::default();
    let page = fixture(&transport);
    let view = page.observe(ObserveRequest::default()).await.unwrap();
    let content = view.content.as_deref().unwrap();
    assert_eq!(content.lines().count(), NODES);
    assert_eq!(content.lines().filter(|line| line.contains("sample value")).count(), NODES - 1);
    let calls = transport.0.lock().unwrap();
    for (command, count) in [
        ("DOM.resolveNode", NODES),
        ("Runtime.callFunctionOn", 1),
        ("Runtime.releaseObjectGroup", 1),
        ("Page.getFrameTree", 2),
    ] {
        assert_eq!(calls.iter().filter(|entry| **entry == command).count(), count, "{command}");
    }
}

fn fixture(transport: &Transport) -> CdpPage<&Transport> {
    let handle = BrowserHandle {
        id: "tab".into(),
        location: BrowserLocation::UserBrowser,
        target_id: "tab".into(),
        created_at_ms: 0,
        owner_session: None,
    };
    let scope = PageScope::Leased(url::Url::parse(URL).unwrap().origin());
    CdpPage::new(handle, transport, scope, UploadPolicy::default())
}

#[tokio::test]
async fn unresolved_hit_node_is_reported_as_an_obstruction() {
    let transport = Transport::default();
    let page = fixture(&transport);
    let view = page.observe(ObserveRequest::default()).await.unwrap();
    let reference = view
        .content
        .as_deref()
        .unwrap()
        .lines()
        .next()
        .unwrap()
        .split_once(']')
        .unwrap()
        .0
        .trim_start_matches('[')
        .to_owned();
    let result = page
        .act(BrowserAction::Click {
            ref_id: reference.clone(),
            button: MouseButton::Left,
            click_count: 1,
        })
        .await;
    assert!(matches!(result,Err(BrowserError::ElementObscured(ref_id)) if ref_id==reference));
}

#[tokio::test]
async fn an_unconfigured_upload_does_not_reach_cdp() {
    let transport = Transport::default();
    let page = fixture(&transport);
    let result = page
        .act(BrowserAction::Upload {
            ref_id: "test".into(),
            paths: vec!["fixture.txt".into()],
        })
        .await;
    assert!(matches!(result, Err(BrowserError::PolicyDenied(_))));
    assert_eq!(*transport.0.lock().unwrap(), Vec::<&str>::new());
}
