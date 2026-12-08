use std::{collections::BTreeSet, fs, path::Path};

use octoii_browser_bridge::{
    BRIDGE_MAX_FRAME, BridgeEvent, BridgeFrame, BridgeMethod, EXTENSION_MAX_FRAME, PROTOCOL_VERSION, Selection, read_frame, write_frame,
};
use octoii_browser_core::{BrowserError, HandoffResolution};
use serde_json::{Value, json};

fn extension_file(path: &str) -> String {
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    fs::read_to_string(workspace.join("extension").join(path)).unwrap()
}

#[test]
fn manifest_requests_exactly_the_reviewed_permissions() {
    let manifest: Value = serde_json::from_str(&extension_file("manifest.json")).unwrap();
    assert_eq!(manifest["manifest_version"], 3);
    let permissions = manifest["permissions"].as_array().unwrap();
    let actual: BTreeSet<_> = permissions.iter().map(|permission| permission.as_str().unwrap()).collect();
    assert_eq!(
        actual,
        BTreeSet::from(["debugger", "nativeMessaging", "scripting", "storage", "tabGroups", "tabs"])
    );
    assert_eq!(permissions.len(), actual.len());
    assert_eq!(manifest["optional_host_permissions"], json!(["http://*/*", "https://*/*"]));
    for key in [
        "host_permissions",
        "optional_permissions",
        "content_scripts",
        "externally_connectable",
        "web_accessible_resources",
        "content_security_policy",
    ] {
        assert!(manifest.get(key).is_none(), "unexpected manifest key {key}");
    }
    assert_eq!(
        manifest["background"],
        json!({"service_worker":"dist/background.js","type":"module"})
    );
    assert_eq!(manifest["action"]["default_popup"], "popup.html");
}

#[tokio::test]
async fn extension_and_rust_share_protocol_constants_and_wire_names() {
    let source = extension_file("src/protocol.ts");
    let literal = source
        .split_once("export const WIRE = ")
        .unwrap()
        .1
        .split_once(" as const;")
        .unwrap()
        .0;
    let wire: Value = serde_json::from_str(literal).unwrap();
    assert_eq!(wire["host"], "dev.octoii.browser");
    assert_eq!(wire["version"], PROTOCOL_VERSION);
    assert_eq!(wire["extension_max_frame"], EXTENSION_MAX_FRAME);
    assert_eq!(wire["bridge_max_frame"], BRIDGE_MAX_FRAME);
    let methods = [
        BridgeMethod::Open,
        BridgeMethod::Observe,
        BridgeMethod::Act,
        BridgeMethod::HandoffBegin,
        BridgeMethod::HandoffWait,
        BridgeMethod::Close,
        BridgeMethod::Release,
        BridgeMethod::List,
        BridgeMethod::ValidateUrl,
        BridgeMethod::CdpCall,
        BridgeMethod::HandoffRemoteAttach,
        BridgeMethod::HandoffRemoteDetach,
        BridgeMethod::HandoffRemoteCall,
        BridgeMethod::HandoffResolve,
    ];
    assert_eq!(wire["methods"], json!(methods));
    let events = sample_events();
    let names: Vec<_> = events
        .iter()
        .map(|event| serde_json::to_value(event).unwrap()["kind"].take())
        .collect();
    assert_eq!(wire["events"], json!(names));

    let request = BridgeFrame::Request {
        id: 7,
        method: BridgeMethod::ValidateUrl,
        params: json!({
            "scope":"tab","tab_id":31,"url":"https://example.com",
        }),
    };
    let reply = BridgeFrame::Response {
        id: 7,
        ok: false,
        result: None,
        error: Some(BrowserError::TabNotLeased),
    };
    frame_matches(
        &request,
        json!({
            "type":"request","id":7,"method":"validate.url",
            "params":{"scope":"tab","tab_id":31,"url":"https://example.com"},
        }),
    )
    .await;
    frame_matches(
        &reply,
        json!({"type":"response","id":7,"ok":false,"error":{"code":"tab_not_leased"}}),
    )
    .await;
    frame_matches(
        &BridgeFrame::Event { event: events[6].clone() },
        json!({
            "type":"event","event":{"kind":"handoff_resolved","tab_id":31,"handoff_id":"grant",
            "resolution":"continue","url":"https://example.com"},
        }),
    )
    .await;
}

async fn frame_matches(frame: &BridgeFrame, expected: Value) {
    let mut bytes = Vec::new();
    write_frame(&mut bytes, frame, EXTENSION_MAX_FRAME).await.unwrap();
    let payload: Value = serde_json::from_slice(&bytes[4..]).unwrap();
    assert_eq!(payload, expected);
    let read = read_frame(&mut bytes.as_slice(), BRIDGE_MAX_FRAME).await.unwrap().unwrap();
    assert_eq!(serde_json::to_value(read).unwrap(), expected);
}

fn sample_events() -> [BridgeEvent; 10] {
    let url = || "https://example.com".to_owned();
    [
        BridgeEvent::ExtensionHello {
            version: PROTOCOL_VERSION,
            allowed_origins: vec![url()],
        },
        BridgeEvent::PolicyChanged {
            allowed_origins: vec![url()],
        },
        BridgeEvent::TabLent { tab_id: 31, url: url() },
        BridgeEvent::TabReclaimed { tab_id: 31 },
        BridgeEvent::TabClosed { tab_id: 31 },
        BridgeEvent::TabNavigated { tab_id: 31, url: url() },
        BridgeEvent::HandoffResolved {
            tab_id: 31,
            handoff_id: "grant".into(),
            resolution: HandoffResolution::Continue,
            url: Some(url()),
        },
        BridgeEvent::CiteSelected {
            tab_id: 31,
            selection: Selection {
                selector: "#item".into(),
                tag_name: "div".into(),
                text: "example".into(),
                bounds: [0.0; 4],
            },
        },
        BridgeEvent::CdpEvent {
            tab_id: 31,
            method: "Page.frameNavigated".into(),
            params: json!({}),
        },
        BridgeEvent::TabAdopted {
            tab_id: 32,
            opener_id: 31,
            url: url(),
            group_id: 1,
        },
    ]
}

#[test]
fn extension_cdp_methods_and_events_match_rust_exactly() {
    use octoii_browser_core::CdpMethodPolicy;

    let source = extension_file("src/cdp-policy.ts");
    for (constant, rust) in [
        ("METHODS", CdpMethodPolicy::METHODS),
        ("DENIED_METHODS", CdpMethodPolicy::DENIED_METHODS),
        ("EVENTS", CdpMethodPolicy::EVENTS),
        ("HANDOFF_METHODS", CdpMethodPolicy::HANDOFF_METHODS),
        ("HANDOFF_SCREENCAST_METHODS", CdpMethodPolicy::HANDOFF_SCREENCAST_METHODS),
        ("HANDOFF_SCREENCAST_EVENTS", CdpMethodPolicy::HANDOFF_SCREENCAST_EVENTS),
    ] {
        let marker = format!("export const {constant} = ");
        let literal = source.split_once(&marker).unwrap().1.split_once(" as const;").unwrap().0;
        let ts: Vec<String> = serde_json::from_str(literal).unwrap();
        assert_eq!(ts.len(), rust.len(), "{constant}");
        assert_eq!(
            ts.iter().map(String::as_str).collect::<BTreeSet<_>>(),
            rust.iter().copied().collect::<BTreeSet<_>>(),
            "{constant}",
        );
    }
}

#[test]
fn extension_handoff_scripts_match_rust_exactly() {
    use octoii_browser_cdp::{CONFIRM_FOCUSED, INSPECT_FORMS, SELECT_FOCUSED, SELECT_TRUSTED, SUBMIT_TRUSTED};

    let source = extension_file("src/handoff-scripts.ts");
    for (name, script) in [
        ("CONFIRM_FOCUSED", CONFIRM_FOCUSED),
        ("SELECT_FOCUSED", SELECT_FOCUSED),
        ("INSPECT_FORMS", INSPECT_FORMS),
        ("SELECT_TRUSTED", SELECT_TRUSTED),
        ("SUBMIT_TRUSTED", SUBMIT_TRUSTED),
    ] {
        let marker = format!("export const {name} = String.raw`");
        let literal = source.split_once(&marker).unwrap().1.split_once("`;").unwrap().0;
        assert_eq!(literal, script, "{name}");
    }
}
