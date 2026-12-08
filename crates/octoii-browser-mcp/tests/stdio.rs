use std::{
    fs,
    future::ready,
    io,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use octoii_browser_core::{
    ActionResult, AuditEvent, AuditSink, BoxFuture, BrowserAction, BrowserBackend, BrowserError, BrowserHandle, BrowserLocation,
    ConsoleEntry, DiagnosticsBatch, HandoffReason, HandoffRequest, HandoffState, ObserveRequest, OpenRequest, PageView, ScreenshotArtifact,
    ScreenshotFormat, ScreenshotMode, ViewportMetrics,
};
use octoii_browser_mcp::{McpOptions, McpServer, ScreenshotPolicy};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream, ReadHalf, WriteHalf, duplex, split},
    sync::{Notify, Semaphore},
    task::JoinHandle,
};

const URL: &str = "https://example.com";
const CANARY: &str = "fixture-secret-canary";

#[derive(Debug)]
struct Fixture {
    location: BrowserLocation,
    tabs: Mutex<Vec<BrowserHandle>>,
    calls: AtomicUsize,
    observations: Mutex<Vec<Option<ScreenshotMode>>>,
    content: String,
    diagnostic: String,
    png: Vec<u8>,
    next_error: Mutex<Option<BrowserError>>,
    action_gate: Option<Semaphore>,
    action_started: Notify,
}

impl Default for Fixture {
    fn default() -> Self {
        Self {
            location: BrowserLocation::Host,
            tabs: Mutex::default(),
            calls: AtomicUsize::new(0),
            observations: Mutex::default(),
            content: "Sample".into(),
            diagnostic: String::new(),
            png: STANDARD
                .decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAIAAACQd1PeAAAADElEQVR4nGP4//8/AAX+Av4N70a4AAAAAElFTkSuQmCC")
                .unwrap(),
            next_error: Mutex::default(),
            action_gate: None,
            action_started: Notify::new(),
        }
    }
}

fn handle(location: BrowserLocation, id: &str, owner: Option<&str>) -> BrowserHandle {
    BrowserHandle {
        id: id.into(),
        location,
        target_id: format!("target-{id}"),
        created_at_ms: 1,
        owner_session: owner.map(str::to_owned),
    }
}

type BackendReply<'a, T> = BoxFuture<'a, Result<T, BrowserError>>;

impl Fixture {
    fn check(&self, handle: &BrowserHandle) -> Result<(), BrowserError> {
        if self.tabs.lock().unwrap().contains(handle) {
            Ok(())
        } else {
            Err(BrowserError::HandleNotFound)
        }
    }
}

impl BrowserBackend for Fixture {
    fn location(&self) -> BrowserLocation {
        self.location
    }

    fn open(&self, req: OpenRequest) -> BackendReply<'_, BrowserHandle> {
        let number = self.calls.fetch_add(1, Ordering::SeqCst);
        let opened = handle(self.location, &format!("test-{number}"), req.owner_session.as_deref());
        self.tabs.lock().unwrap().push(opened.clone());
        Box::pin(ready(Ok(opened)))
    }

    fn observe(&self, handle: &BrowserHandle, req: ObserveRequest) -> BackendReply<'_, PageView> {
        self.observations
            .lock()
            .unwrap()
            .push(req.screenshot.and_then(|screenshot| screenshot.mode));
        let result = self.check(handle).map(|()| PageView {
            handle: handle.clone(),
            url: format!("{URL}/"),
            title: "Fixture".into(),
            epoch: 1,
            viewport: ViewportMetrics::default(),
            view: req.view,
            content: Some(self.content.clone()),
            content_truncated: false,
            diagnostics_truncated: false,
            screenshot: req
                .screenshot
                .map(|_| ScreenshotArtifact::decode(ScreenshotFormat::Png, self.png.clone(), 4_194_304).unwrap()),
            downloads: Vec::new(),
            diagnostics: DiagnosticsBatch {
                console: vec![ConsoleEntry {
                    seq: 1,
                    level: "log".into(),
                    text: self.diagnostic.clone(),
                    timestamp_ms: 1,
                }],
                ..DiagnosticsBatch::default()
            },
            next_diag_cursor: 1,
            handoff: None,
        });
        Box::pin(ready(result))
    }

    fn act(&self, handle: &BrowserHandle, action: BrowserAction) -> BackendReply<'_, ActionResult> {
        let allowed = self.check(handle);
        Box::pin(async move {
            allowed?;
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.action_started.notify_one();
            if let Some(gate) = &self.action_gate {
                gate.acquire().await.unwrap().forget();
            }
            if let Some(error) = self.next_error.lock().unwrap().take() {
                return Err(error);
            }
            match action {
                BrowserAction::Back | BrowserAction::Wait { .. } => Ok(ActionResult::default()),
                BrowserAction::Type { text, .. } => Ok(ActionResult {
                    value: Some(json!(text)),
                    ..ActionResult::default()
                }),
                BrowserAction::Navigate { .. } => Err(BrowserError::HandoffRequired(HandoffReason::TwoFactor)),
                _ => Err(BrowserError::StaleElementRef),
            }
        })
    }

    fn request_handoff(&self, handle: &BrowserHandle, req: HandoffRequest) -> BackendReply<'_, HandoffState> {
        Box::pin(ready(self.check(handle).map(|()| HandoffState::WaitingForHuman {
            handoff_id: "abc".into(),
            handle_id: handle.id.clone(),
            origin: format!("{URL}/?token={CANARY}"),
            expires_at_ms: None,
            reason: req.reason,
            instructions: req.instructions,
            started_at_ms: 1,
        })))
    }

    fn wait_handoff(&self, handle: &BrowserHandle, id: &str) -> BackendReply<'_, HandoffState> {
        Box::pin(ready(self.check(handle).map(|()| HandoffState::Resumed {
            handoff_id: id.into(),
            resolved_at_ms: 2,
        })))
    }

    fn close(&self, handle: &BrowserHandle) -> BackendReply<'_, ()> {
        let result = self.check(handle).map(|()| self.tabs.lock().unwrap().retain(|tab| tab != handle));
        Box::pin(ready(result))
    }

    fn list<'a>(&'a self, owner: Option<&'a str>) -> BackendReply<'a, Vec<BrowserHandle>> {
        let handles = self
            .tabs
            .lock()
            .unwrap()
            .iter()
            .filter(|tab| {
                owner.is_none_or(|owner| {
                    tab.owner_session.as_deref() == Some(owner)
                        || (self.location == BrowserLocation::UserBrowser && tab.id == "lent" && tab.owner_session.is_none())
                })
            })
            .cloned()
            .collect();
        Box::pin(ready(Ok(handles)))
    }
}

struct Client {
    reader: BufReader<ReadHalf<DuplexStream>>,
    writer: WriteHalf<DuplexStream>,
    id: u32,
    limit: usize,
    frame_bytes: usize,
}

impl Client {
    async fn request(&mut self, method: &str, params: Value) -> Value {
        self.id += 1;
        let id = json!(self.id);
        self.send_request(&id, method, params).await;
        let reply = self.reply().await;
        assert_eq!(reply["id"], id);
        reply
    }

    async fn reply(&mut self) -> Value {
        let mut line = String::new();
        self.frame_bytes = self.reader.read_line(&mut line).await.unwrap();
        assert!(self.frame_bytes <= self.limit);
        assert!(line.ends_with('\n'));
        serde_json::from_str(&line).unwrap()
    }

    async fn send_request(&mut self, id: &Value, method: &str, params: Value) {
        self.send(json!({"jsonrpc":"2.0","id":id,"method":method,"params":params})).await;
    }

    async fn send(&mut self, value: Value) {
        self.writer.write_all(format!("{value}\n").as_bytes()).await.unwrap();
    }

    async fn call(&mut self, name: &str, arguments: Value) -> Value {
        self.request("tools/call", call(name, arguments)).await["result"].take()
    }

    async fn open(&mut self) -> Value {
        self.call("browser.open", json!({"url":URL})).await["structuredContent"].take()
    }
}

fn call(name: &str, arguments: Value) -> Value {
    let mut call = json!({"name":name});
    call["arguments"] = arguments;
    call
}

async fn connect(backend: Arc<Fixture>, options: McpOptions) -> (Client, JoinHandle<io::Result<()>>) {
    let limit = options.max_response_bytes;
    let (client, server) = duplex(65_536);
    let (reader, writer) = split(server);
    let daemon = tokio::spawn(McpServer::new(backend, options).unwrap().serve(reader, writer));
    let (reader, writer) = split(client);
    let mut client = Client {
        reader: BufReader::new(reader),
        writer,
        id: 0,
        limit,
        frame_bytes: 0,
    };
    let initialized = client
        .request(
            "initialize",
            json!({
                "protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test","version":"1"},
            }),
        )
        .await;
    assert_eq!(initialized["result"]["protocolVersion"], "2025-11-25");
    client.send(json!({"jsonrpc":"2.0","method":"notifications/initialized"})).await;
    (client, daemon)
}

fn assert_code(output: &Value, code: &str) {
    assert_eq!(output["isError"], true, "{output}");
    assert_eq!(output["structuredContent"]["error"]["code"], code);
}

#[tokio::test]
async fn all_tools_advertise_exact_annotations_and_validate_their_success_output() {
    let (mut client, daemon) = connect(Arc::new(Fixture::default()), McpOptions::default()).await;
    assert_eq!(client.request("ping", json!({})).await["result"], json!({}));
    let listed = client.request("tools/list", json!({})).await;
    let tools = listed["result"]["tools"].as_array().unwrap();
    let opened = client.call("browser.open", json!({"url":URL})).await;
    let handle = &opened["structuredContent"];
    let observed = client
        .call(
            "browser.observe",
            json!({"handle":handle,"request":{"screenshot":{"format":{"format":"png"}}}}),
        )
        .await;
    let acted = client
        .call(
            "browser.act",
            json!({"handle":handle,"action":{"kind":"wait","condition":{"kind":"load"}}}),
        )
        .await;
    let started = client
        .call(
            "browser.handoff",
            json!({"operation":"begin","handle":handle,"request":{
                "reason":HandoffReason::Login,"instructions":"Sign in",
            }}),
        )
        .await;
    let resumed = client
        .call("browser.handoff", json!({"operation":"wait","handle":handle,"handoff_id":"abc"}))
        .await;
    let listed = client.call("browser.list", json!({})).await;
    let closed = client.call("browser.close", json!({"handle":handle})).await;

    assert_eq!(tools.len(), 6);
    for (tool, (name, hints, outputs)) in tools.iter().zip([
        ("browser.open", [false, false, false, true], vec![&opened]),
        ("browser.observe", [true, false, true, true], vec![&observed]),
        ("browser.act", [false, true, false, true], vec![&acted]),
        ("browser.handoff", [false, false, false, false], vec![&started, &resumed]),
        ("browser.close", [false, true, true, false], vec![&closed]),
        ("browser.list", [true, false, true, false], vec![&listed]),
    ]) {
        assert_eq!(tool["name"], name);
        assert_eq!(tool["inputSchema"]["type"], "object");
        assert_eq!(tool["outputSchema"]["type"], "object");
        assert_eq!(
            tool["annotations"],
            json!({
                "readOnlyHint":hints[0],"destructiveHint":hints[1],"idempotentHint":hints[2],"openWorldHint":hints[3],
            })
        );
        let validator = jsonschema::validator_for(&tool["outputSchema"]).unwrap();
        assert!(!validator.is_valid(&json!({"unexpected":"output"})));
        for output in outputs {
            assert_eq!(output["isError"], false, "{name}: {output}");
            validator.validate(&output["structuredContent"]).unwrap();
            let summary = output["content"][0]["text"].as_str().unwrap();
            assert!(summary.len() < 80 && !summary.contains(['\n', '{']));
        }
    }
    let metadata = &observed["structuredContent"]["screenshot"];
    assert_eq!(metadata["width"], 1);
    assert_eq!(metadata["byte_len"], 69);
    assert!(metadata.get("path").is_none());
    assert_eq!(observed["content"][1]["type"], "image");
    assert_eq!(listed["structuredContent"]["handles"], json!([handle]));
    assert_eq!(closed["structuredContent"]["closed"], true);
    let invalid = client
        .request("tools/call", call("browser.list", json!({"idempotency_key":"key"})))
        .await;
    assert_eq!(invalid["error"]["code"], -32602);
    drop(client);
    daemon.await.unwrap().unwrap();
}

#[tokio::test]
async fn frame_budget_removes_diagnostics_before_trimming_json_escaped_utf8() {
    let content = "🙂\\\"\n".repeat(11_000);
    let fixture = Arc::new(Fixture {
        content: content.clone(),
        diagnostic: "d".repeat(90_000),
        ..Fixture::default()
    });
    let limit = 114_688;
    let (mut client, daemon) = connect(
        fixture,
        McpOptions {
            max_response_bytes: limit,
            ..McpOptions::default()
        },
    )
    .await;
    let handle = client.open().await;
    let params = call("browser.observe", json!({"handle":handle}));
    let observed = client.call("browser.observe", json!({"handle":handle})).await;
    assert_eq!(observed["structuredContent"]["content"], content);
    assert_eq!(observed["structuredContent"]["content_truncated"], false);
    assert_eq!(observed["structuredContent"]["diagnostics_truncated"], true);
    assert_eq!(observed["structuredContent"]["diagnostics"]["console"], json!([]));

    let long_id = json!("\"".repeat(9_000));
    client.send_request(&long_id, "tools/call", params).await;
    let reply = client.reply().await;
    assert_eq!(reply["id"], long_id);
    assert!(client.frame_bytes >= limit - 3);
    let output = &reply["result"]["structuredContent"];
    assert_eq!(output["content_truncated"], true);
    assert_eq!(output["diagnostics_truncated"], true);
    let trimmed = output["content"].as_str().unwrap();
    assert!(trimmed.len() < content.len() && content.starts_with(trimmed));

    let huge_id = json!("id".repeat(limit));
    client.send_request(&huge_id, "ping", json!({})).await;
    let reply = client.reply().await;
    assert!(reply["id"].is_null());
    assert_eq!(reply["error"]["code"], -32003);
    drop(client);
    daemon.await.unwrap().unwrap();
}

fn png_request(mode: Option<&str>) -> Value {
    json!({"screenshot":{"format":{"format":"png"},"mode":mode}})
}

#[tokio::test]
async fn screenshot_policy_precedes_backend_access_and_file_artifacts_are_verified() {
    let directory = tempfile::tempdir().unwrap();
    let artifact_dir = directory.path().join("screenshots");
    let fixture = Arc::new(Fixture::default());
    let (mut client, daemon) = connect(
        fixture.clone(),
        McpOptions {
            artifact_dir: Some(artifact_dir.clone()),
            ..McpOptions::default()
        },
    )
    .await;
    let handle = client.open().await;
    assert_eq!(mode(&artifact_dir), 0o700);
    let rejected = client
        .call("browser.observe", json!({"handle":handle,"request":png_request(Some("inline"))}))
        .await;
    assert_code(&rejected, "policy_denied");
    assert!(fixture.observations.lock().unwrap().is_empty());
    let params = json!({"handle":handle,"request":png_request(None)});
    let observed = client.call("browser.observe", params.clone()).await;
    assert_eq!(observed["isError"], false, "{observed}");
    assert_eq!(observed["content"].as_array().unwrap().len(), 1);
    let screenshot = &observed["structuredContent"]["screenshot"];
    let path = Path::new(screenshot["path"].as_str().unwrap());
    let digest = blake3::hash(&fixture.png).to_hex();
    assert_eq!(path.file_name().unwrap().to_str().unwrap(), format!("{digest}.png"));
    assert_eq!(path.parent().unwrap(), artifact_dir.canonicalize().unwrap());
    assert_eq!(fs::read(path).unwrap(), fixture.png);
    assert_eq!(mode(path), 0o600);

    let inode = path.metadata().unwrap().ino();
    assert_eq!(client.call("browser.observe", params.clone()).await, observed);
    assert_eq!(path.metadata().unwrap().ino(), inode);
    fs::write(path, vec![0; fixture.png.len()]).unwrap();
    assert_code(&client.call("browser.observe", params).await, "io");
    assert_eq!(*fixture.observations.lock().unwrap(), [Some(ScreenshotMode::File); 3]);
    drop(client);
    daemon.await.unwrap().unwrap();

    let (mut client, daemon) = connect(
        fixture,
        McpOptions {
            artifact_dir: Some(artifact_dir),
            screenshot_policy: Some(ScreenshotPolicy::PreferFile),
            ..McpOptions::default()
        },
    )
    .await;
    let observed = client
        .call("browser.observe", json!({"handle":handle,"request":png_request(Some("inline"))}))
        .await;
    assert_eq!(observed["content"][1]["type"], "image");
    drop(client);
    daemon.await.unwrap().unwrap();
}

#[tokio::test]
async fn inline_only_rejects_file_and_large_inline_screenshots_fit_in_a_single_error_frame() {
    let mut png = Vec::new();
    let mut encoder = png::Encoder::new(&mut png, 256, 256);
    encoder.set_color(png::ColorType::Rgb);
    encoder.set_compression(png::Compression::NoCompression);
    let mut writer = encoder.write_header().unwrap();
    writer.write_image_data(&vec![0; 256 * 256 * 3]).unwrap();
    writer.finish().unwrap();
    let fixture = Arc::new(Fixture { png, ..Fixture::default() });
    let (mut client, daemon) = connect(fixture.clone(), McpOptions::default()).await;
    let handle = client.open().await;
    let denied = client
        .call("browser.observe", json!({"handle":handle,"request":png_request(Some("file"))}))
        .await;
    assert_code(&denied, "policy_denied");
    assert!(fixture.observations.lock().unwrap().is_empty());
    let oversized = client
        .call("browser.observe", json!({"handle":handle,"request":png_request(None)}))
        .await;
    assert_code(&oversized, "payload_too_large");
    assert_eq!(client.request("ping", json!({})).await["result"], json!({}));
    drop(client);
    daemon.await.unwrap().unwrap();
}

fn mode(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

#[tokio::test]
async fn concurrent_mutations_coalesce_and_conflicts_never_reach_the_backend() {
    let fixture = Arc::new(Fixture {
        action_gate: Some(Semaphore::new(0)),
        ..Fixture::default()
    });
    let (mut client, daemon) = connect(fixture.clone(), McpOptions::default()).await;
    let handle = client.open().await;
    let back = call(
        "browser.act",
        json!({"handle":handle,"action":{"kind":"back"},"idempotency_key":"job:effect.1"}),
    );
    client.send_request(&json!(101), "tools/call", back.clone()).await;
    fixture.action_started.notified().await;
    client.send_request(&json!(102), "tools/call", back.clone()).await;
    let mut conflict = back.clone();
    conflict["arguments"]["action"]["kind"] = json!("forward");
    let rejected = client.request("tools/call", conflict).await;
    assert_code(&rejected["result"], "policy_denied");
    assert_eq!(fixture.calls.load(Ordering::SeqCst), 2);
    fixture.action_gate.as_ref().unwrap().add_permits(2);

    let first = client.reply().await;
    let second = client.reply().await;
    assert!(matches!(
        (first["id"].as_u64(), second["id"].as_u64()),
        (Some(101), Some(102)) | (Some(102), Some(101))
    ));
    assert_eq!(first["result"], second["result"]);
    assert_eq!(first["result"]["isError"], false);
    assert_eq!(fixture.calls.load(Ordering::SeqCst), 2);
    drop(client);
    daemon.await.unwrap().unwrap();
}

#[tokio::test]
async fn transient_outcomes_are_retriable_and_policy_refusals_are_replayed() {
    let fixture = Arc::new(Fixture::default());
    let (mut client, daemon) = connect(fixture.clone(), McpOptions::default()).await;
    let handle = client.open().await;

    for (index, (error, code)) in [
        (BrowserError::HandoffRequired(HandoffReason::TwoFactor), "handoff_required"),
        (BrowserError::HandoffPending, "handoff_pending"),
        (BrowserError::Timeout, "timeout"),
        (BrowserError::BackendUnavailable("fixture".into()), "backend_unavailable"),
        (BrowserError::PolicyDenied("session tab quota exceeded".into()), "policy_denied"),
    ]
    .into_iter()
    .enumerate()
    {
        *fixture.next_error.lock().unwrap() = Some(error);
        let params = json!({"handle":handle,"action":{"kind":"back"},"idempotency_key":format!("retry-{index}")});
        let result = client.call("browser.act", params.clone()).await;
        assert_code(&result, code);
        if index == 0 {
            assert_eq!(result["structuredContent"]["error"]["reason"], "two_factor");
        }
        let conflict = client
            .call(
                "browser.act",
                json!({
                    "handle":handle,"action":{"kind":"forward"},"idempotency_key":format!("retry-{index}"),
                }),
            )
            .await;
        assert_code(&conflict, "policy_denied");
        assert_eq!(client.call("browser.act", params).await["isError"], false);
    }
    *fixture.next_error.lock().unwrap() = Some(BrowserError::PolicyDenied("fixture policy".into()));
    let params = json!({"handle":handle,"action":{"kind":"back"},"idempotency_key":"denied"});
    let denied = client.call("browser.act", params.clone()).await;
    assert_code(&denied, "policy_denied");
    assert_eq!(client.call("browser.act", params).await, denied);
    assert_eq!(fixture.calls.load(Ordering::SeqCst), 12);

    for key in [String::new(), "invalid key".into(), "é".into(), "a".repeat(129)] {
        let invalid = client
            .request("tools/call", call("browser.open", json!({"url":URL,"idempotency_key":key})))
            .await;
        assert_eq!(invalid["error"]["code"], -32602);
    }
    assert_eq!(fixture.calls.load(Ordering::SeqCst), 12);
    drop(client);
    daemon.await.unwrap().unwrap();
}

#[derive(Default)]
struct RecordingAudit(Mutex<Vec<AuditEvent>>);

impl AuditSink for RecordingAudit {
    fn record(&self, event: AuditEvent) {
        self.0.lock().unwrap().push(event);
    }
}

#[tokio::test]
async fn durable_receipts_precede_replies_and_replay_history_after_close_and_restart() {
    let directory = tempfile::tempdir().unwrap();
    let store = directory.path().join("effects.json");
    let fixture = Arc::new(Fixture::default());
    let audit = Arc::new(RecordingAudit::default());
    let options = McpOptions {
        owner_session: Some("workflow-1".into()),
        idempotency_store: Some(store.clone()),
        audit_sink: audit.clone(),
        ..McpOptions::default()
    };
    let (mut client, daemon) = connect(fixture.clone(), options.clone()).await;
    assert!(McpServer::new(fixture.clone(), options.clone()).is_err());
    let open = json!({"url":format!("{URL}/details?token={CANARY}"),"idempotency_key":"open-effect"});
    let opened = client.call("browser.open", open.clone()).await;
    let handle = &opened["structuredContent"];
    assert_eq!(handle["owner_session"], "workflow-1");
    let first_receipt = fs::read_to_string(&store).unwrap();
    assert_eq!(mode(&store), 0o600);
    assert!(!first_receipt.contains(CANARY));

    let action = json!({"handle":handle,"action":{"kind":"type","ref_id":"e1-1","text":CANARY},"idempotency_key":"act-effect"});
    let acted = client.call("browser.act", action.clone()).await;
    assert_eq!(acted["structuredContent"]["value"], CANARY);
    let receipts = fs::read_to_string(&store).unwrap();
    assert_ne!(receipts, first_receipt);
    assert!(!receipts.contains(CANARY));

    let started = client
        .call(
            "browser.handoff",
            json!({"operation":"begin","handle":handle,"request":{
                "reason":HandoffReason::Login,"instructions":"Sign in",
            }}),
        )
        .await;
    assert_eq!(started["structuredContent"]["handoff_id"], "abc");
    client
        .call("browser.handoff", json!({"operation":"wait","handle":handle,"handoff_id":"abc"}))
        .await;
    assert_eq!(
        client.call("browser.close", json!({"handle":handle})).await["structuredContent"]["closed"],
        true
    );
    assert_eq!(client.call("browser.open", open.clone()).await, opened);
    assert_eq!(client.call("browser.act", action.clone()).await, acted);
    assert!(fixture.tabs.lock().unwrap().is_empty());
    assert_eq!(fixture.calls.load(Ordering::SeqCst), 2);
    drop(client);
    daemon.await.unwrap().unwrap();

    let (mut restarted, daemon) = connect(fixture.clone(), options.clone()).await;
    assert_eq!(restarted.call("browser.open", open.clone()).await, opened);
    let replayed = restarted.call("browser.act", action).await;
    assert_eq!(replayed["structuredContent"], json!(ActionResult::default()));
    assert_eq!(fixture.calls.load(Ordering::SeqCst), 2);
    drop(restarted);
    daemon.await.unwrap().unwrap();

    let events = serde_json::to_value(&*audit.0.lock().unwrap()).unwrap();
    assert_eq!(events[0]["idempotency_key"], "open-effect");
    assert_eq!(events[0]["origin"], URL);
    assert_eq!(events[1]["idempotency_key"], "act-effect");
    assert_eq!(events[2]["handoff_id"], "abc");
    assert_eq!(events[3]["handoff_id"], "abc");
    assert!(!events.to_string().contains(CANARY));

    let (mut other_session, daemon) = connect(
        fixture.clone(),
        McpOptions {
            owner_session: Some("workflow-2".into()),
            ..options
        },
    )
    .await;
    let opened_elsewhere = other_session.call("browser.open", open).await;
    assert_eq!(opened_elsewhere["structuredContent"]["owner_session"], "workflow-2");
    assert_eq!(fixture.calls.load(Ordering::SeqCst), 3);
    drop(other_session);
    daemon.await.unwrap().unwrap();
}

#[tokio::test]
async fn bound_owner_cannot_forge_handles_and_can_use_an_explicitly_lent_tab() {
    let own = handle(BrowserLocation::UserBrowser, "own", Some("one"));
    let other = handle(BrowserLocation::UserBrowser, "other", Some("two"));
    let lent = handle(BrowserLocation::UserBrowser, "lent", None);
    let unowned = handle(BrowserLocation::UserBrowser, "unowned", None);
    let fixture = Arc::new(Fixture {
        location: BrowserLocation::UserBrowser,
        tabs: Mutex::new(vec![own.clone(), other.clone(), lent.clone(), unowned.clone()]),
        ..Fixture::default()
    });
    let (mut client, daemon) = connect(
        fixture.clone(),
        McpOptions {
            owner_session: Some("one".into()),
            ..McpOptions::default()
        },
    )
    .await;
    let listed = client.call("browser.list", json!({})).await;
    assert_eq!(listed["structuredContent"]["handles"], json!([own, lent]));
    assert_code(&client.call("browser.list", json!({"owner_session":"two"})).await, "policy_denied");
    assert_code(
        &client.call("browser.open", json!({"url":URL,"owner_session":"two"})).await,
        "policy_denied",
    );
    assert_code(&client.call("browser.close", json!({"handle":other})).await, "policy_denied");
    assert_code(&client.call("browser.observe", json!({"handle":unowned})).await, "policy_denied");

    let mut forged = other.clone();
    forged.owner_session = None;
    assert_code(
        &client.call("browser.act", json!({"handle":forged,"action":{"kind":"back"}})).await,
        "policy_denied",
    );
    forged.owner_session = Some("one".into());
    assert_code(
        &client.call("browser.act", json!({"handle":forged,"action":{"kind":"back"}})).await,
        "handle_not_found",
    );
    assert_eq!(fixture.calls.load(Ordering::SeqCst), 0);

    assert_eq!(
        client.call("browser.observe", json!({"handle":lent})).await["structuredContent"]["handle"],
        json!(lent)
    );
    assert_eq!(
        client.call("browser.close", json!({"handle":lent})).await["structuredContent"]["closed"],
        true
    );
    assert!(fixture.tabs.lock().unwrap().contains(&other));
    assert!(fixture.tabs.lock().unwrap().contains(&unowned));
    drop(client);
    daemon.await.unwrap().unwrap();
}

#[test]
fn startup_rejects_insecure_storage_and_invalid_options() {
    let fixture = Arc::new(Fixture::default());
    let directory = tempfile::tempdir().unwrap();
    let wide = directory.path().join("wide");
    fs::create_dir(&wide).unwrap();
    fs::set_permissions(&wide, fs::Permissions::from_mode(0o755)).unwrap();
    let linked = directory.path().join("linked");
    std::os::unix::fs::symlink(directory.path(), &linked).unwrap();
    let receipt = directory.path().join("effects.json");
    std::os::unix::fs::symlink(&wide, &receipt).unwrap();

    for options in [
        McpOptions {
            artifact_dir: Some(wide),
            ..McpOptions::default()
        },
        McpOptions {
            artifact_dir: Some(linked),
            ..McpOptions::default()
        },
        McpOptions {
            screenshot_policy: Some(ScreenshotPolicy::PreferFile),
            ..McpOptions::default()
        },
        McpOptions {
            idempotency_store: Some(receipt),
            ..McpOptions::default()
        },
        McpOptions {
            owner_session: Some("bad scope".into()),
            ..McpOptions::default()
        },
        McpOptions {
            max_response_bytes: 1,
            ..McpOptions::default()
        },
    ] {
        assert!(McpServer::new(fixture.clone(), options).is_err());
    }
}

#[tokio::test]
async fn expired_receipts_are_pruned_at_startup() {
    let directory = tempfile::tempdir().unwrap();
    let store = directory.path().join("effects.json");
    let fixture = Arc::new(Fixture::default());
    let options = McpOptions {
        idempotency_store: Some(store.clone()),
        ..McpOptions::default()
    };
    let (mut client, daemon) = connect(fixture.clone(), options.clone()).await;
    let request = json!({"url":URL,"idempotency_key":"open-effect"});
    let initial = client.call("browser.open", request.clone()).await;
    assert_eq!(initial["isError"], false);
    drop(client);
    daemon.await.unwrap().unwrap();

    let mut receipts: Value = serde_json::from_slice(&fs::read(&store).unwrap()).unwrap();
    receipts[0]["expires_at_ms"] = 0.into();
    fs::write(&store, serde_json::to_vec(&receipts).unwrap()).unwrap();

    let (mut client, daemon) = connect(fixture.clone(), options).await;
    assert_eq!(fs::read_to_string(store).unwrap(), "[]");
    let retried = client.call("browser.open", request).await;
    assert_eq!(retried["isError"], false);
    assert_ne!(retried["structuredContent"], initial["structuredContent"]);
    assert_eq!(fixture.calls.load(Ordering::SeqCst), 2);
    drop(client);
    daemon.await.unwrap().unwrap();
}

#[tokio::test]
async fn failed_receipt_write_blocks_keyed_mutations_before_they_can_repeat_a_side_effect() {
    let directory = tempfile::tempdir().unwrap();
    let store = directory.path().join("effects.json");
    let fixture = Arc::new(Fixture::default());
    let options = McpOptions {
        idempotency_store: Some(store.clone()),
        ..McpOptions::default()
    };
    let (mut client, daemon) = connect(fixture.clone(), options).await;
    fs::create_dir(&store).unwrap();
    let request = json!({"url":URL,"idempotency_key":"open-effect"});
    assert_code(&client.call("browser.open", request.clone()).await, "io");
    assert_code(&client.call("browser.open", request).await, "io");
    assert_eq!(fixture.calls.load(Ordering::SeqCst), 1);
    drop(client);
    daemon.await.unwrap().unwrap();
}
