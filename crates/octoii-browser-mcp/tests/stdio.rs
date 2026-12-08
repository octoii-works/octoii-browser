use std::{
    future::ready,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use octoii_browser_core::{
    ActionResult, BoxFuture, BrowserAction, BrowserBackend, BrowserError, BrowserHandle, BrowserLocation, DiagnosticsBatch, HandoffReason,
    HandoffRequest, HandoffState, ObserveRequest, OpenRequest, PageView, ScreenshotArtifact,
};
use octoii_browser_mcp::McpServer;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, duplex, split};

#[derive(Debug, Default)]
struct Fixture {
    open: AtomicBool,
}

fn handle() -> BrowserHandle {
    BrowserHandle {
        id: "test".into(),
        location: BrowserLocation::Host,
        target_id: "tab".into(),
        created_at_ms: 1,
        owner_session: None,
    }
}

type BackendReply<'a, T> = BoxFuture<'a, Result<T, BrowserError>>;

impl BrowserBackend for Fixture {
    fn location(&self) -> BrowserLocation {
        BrowserLocation::Host
    }

    fn open(&self, req: OpenRequest) -> BackendReply<'_, BrowserHandle> {
        assert_eq!(req.url, "https://example.com");
        self.open.store(true, Ordering::Relaxed);
        Box::pin(ready(Ok(handle())))
    }

    fn observe(&self, handle: &BrowserHandle, req: ObserveRequest) -> BackendReply<'_, PageView> {
        let screenshot = req.screenshot.map(|_| ScreenshotArtifact {
            format: octoii_browser_core::ScreenshotFormat::Png,
            mime_type: "image/png".into(),
            width: 1,
            height: 1,
            image_bytes: b"png".to_vec(),
            blake3_hex: "digest".into(),
        });
        Box::pin(ready(Ok(PageView {
            handle: handle.clone(),
            url: "https://example.com/".into(),
            title: "Fixture".into(),
            epoch: 1,
            viewport: octoii_browser_core::ViewportMetrics::default(),
            view: req.view,
            content: Some("Sample".into()),
            content_truncated: false,
            diagnostics_truncated: false,
            screenshot,
            downloads: Vec::new(),
            diagnostics: DiagnosticsBatch::default(),
            next_diag_cursor: 0,
            handoff: None,
        })))
    }

    fn act(&self, _: &BrowserHandle, action: BrowserAction) -> BackendReply<'_, ActionResult> {
        Box::pin(ready(match action {
            BrowserAction::Wait { .. } => Ok(ActionResult::default()),
            BrowserAction::Navigate { .. } => Err(BrowserError::HandoffRequired(HandoffReason::TwoFactor)),
            _ => Err(BrowserError::StaleElementRef),
        }))
    }

    fn request_handoff(&self, _: &BrowserHandle, req: HandoffRequest) -> BackendReply<'_, HandoffState> {
        Box::pin(ready(Ok(HandoffState::WaitingForHuman {
            handoff_id: "abc".into(),
            handle_id: "test".into(),
            origin: "https://example.com".into(),
            expires_at_ms: None,
            reason: req.reason,
            instructions: req.instructions,
            started_at_ms: 1,
        })))
    }

    fn wait_handoff(&self, _: &BrowserHandle, id: &str) -> BackendReply<'_, HandoffState> {
        Box::pin(ready(Ok(HandoffState::Resumed {
            handoff_id: id.into(),
            resolved_at_ms: 2,
        })))
    }

    fn close(&self, _: &BrowserHandle) -> BackendReply<'_, ()> {
        self.open.store(false, Ordering::Relaxed);
        Box::pin(ready(Ok(())))
    }

    fn list<'a>(&'a self, _owner: Option<&'a str>) -> BackendReply<'a, Vec<BrowserHandle>> {
        let handles = if self.open.load(Ordering::Relaxed) {
            vec![handle()]
        } else {
            Vec::new()
        };
        Box::pin(ready(Ok(handles)))
    }
}

struct Client {
    reader: BufReader<tokio::io::ReadHalf<tokio::io::DuplexStream>>,
    writer: tokio::io::WriteHalf<tokio::io::DuplexStream>,
    id: u32,
}

impl Client {
    async fn request(&mut self, method: &str, params: Value) -> Value {
        self.id += 1;
        self.send(json!({"jsonrpc":"2.0","id":self.id,"method":method,"params":params}))
            .await;
        let mut line = String::new();
        self.reader.read_line(&mut line).await.unwrap();
        let reply: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(reply["id"], self.id);
        reply
    }

    async fn send(&mut self, value: Value) {
        self.writer.write_all(format!("{value}\n").as_bytes()).await.unwrap();
    }

    async fn call(&mut self, name: &str, arguments: Value) -> Value {
        self.request("tools/call", json!({"name":name,"arguments":arguments})).await["result"].take()
    }
}

#[tokio::test]
async fn mcp_stdio_lists_and_calls_all_browser_tools() {
    let (client, server) = duplex(65_536);
    let (reader, writer) = split(server);
    let daemon = tokio::spawn(McpServer::new(Arc::new(Fixture::default())).serve(reader, writer));
    let (reader, writer) = split(client);
    let mut client = Client {
        reader: BufReader::new(reader),
        writer,
        id: 0,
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
    assert_eq!(client.request("ping", json!({})).await["result"], json!({}));
    let tools = client.request("tools/list", json!({})).await;
    assert_eq!(tools["result"]["tools"].as_array().unwrap().len(), 6);
    assert_eq!(tools["result"]["tools"][2]["inputSchema"]["type"], "object");
    assert!(tools["result"]["tools"][1]["inputSchema"].to_string().contains("ScreenshotRequest"));
    assert!(tools["result"]["tools"][2]["inputSchema"].to_string().contains("WaitCondition"));

    let opened = client.call("browser.open", json!({"url":"https://example.com"})).await;
    assert_eq!(opened["structuredContent"], json!(handle()));
    let list = client.call("browser.list", json!({})).await;
    assert_eq!(list["structuredContent"]["handles"], json!([handle()]));
    check_tab(&mut client).await;
    let closed = client.call("browser.close", json!({"handle":handle()})).await;
    assert_eq!(closed["structuredContent"]["closed"], true);
    let invalid = client
        .request("tools/call", json!({"name":"browser.list","arguments":{"extra":true}}))
        .await;
    assert_eq!(invalid["error"]["code"], -32602);
    drop(client);
    daemon.await.unwrap().unwrap();
}

async fn check_tab(client: &mut Client) {
    let observed = client
        .call("browser.observe", json!({"handle":handle(),"request":{"screenshot":{}}}))
        .await;
    assert_eq!(observed["content"][1], json!({"type":"image","data":"cG5n","mimeType":"image/png"}));
    assert_eq!(observed["structuredContent"]["screenshot"]["width"], 1);
    assert!(observed["structuredContent"]["screenshot"].get("image_bytes").is_none());
    let error = client
        .call("browser.act", json!({"handle":handle(),"action":{"kind":"back"}}))
        .await;
    assert_eq!(error["isError"], true);
    assert_eq!(error["structuredContent"]["error"]["code"], "stale_element_ref");
    let wait = client
        .call(
            "browser.act",
            json!({"handle":handle(),"action":{
                "kind":"wait","condition":{"kind":"load"},"timeout_ms":500,
            }}),
        )
        .await;
    assert_eq!(wait["isError"], false);
    let handoff = client
        .call(
            "browser.act",
            json!({"handle":handle(),"action":{
                "kind":"navigate","url":"https://example.com/",
            }}),
        )
        .await;
    assert_eq!(handoff["structuredContent"]["error"]["code"], "handoff_required");
    assert_eq!(handoff["structuredContent"]["error"]["reason"], "two_factor");
    let started = client
        .call(
            "browser.handoff",
            json!({"operation":"begin","handle":handle(),"request":{
                "reason":HandoffReason::Login,"instructions":"Sign in",
            }}),
        )
        .await;
    assert_eq!(started["structuredContent"]["state"], "waiting_for_human");
    let resumed = client
        .call("browser.handoff", json!({"operation":"wait","handle":handle(),"handoff_id":"abc"}))
        .await;
    assert_eq!(resumed["structuredContent"]["state"], "resumed");
}
