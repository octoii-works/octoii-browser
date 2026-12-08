use std::{path::Path, time::Duration};

use octoii_browser_cdp::discover_chromium;
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
    process::{ChildStdin, ChildStdout, Command},
    time::timeout,
};

const SCRIPT: &str = "6 * 7";

#[tokio::test]
async fn mcp_operator_can_approve_a_regular_eval_script_file() {
    let Some(chrome) = discover_chromium() else {
        eprintln!("SKIP Eval-file integration: Chromium unavailable");
        return;
    };
    let root = tempfile::tempdir().unwrap();
    let script = root.path().join("approved.js");
    std::fs::write(&script, SCRIPT).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(fixture(listener));
    let mut process = launch(root.path(), &chrome, &script, addr.port());
    let mut input = process.stdin.take().unwrap();
    let mut output = BufReader::new(process.stdout.take().unwrap());
    let ready = rpc(
        &mut input,
        &mut output,
        1,
        "initialize",
        json!({
            "protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"fixture","version":"1"},
        }),
    )
    .await;
    assert_eq!(ready["result"]["protocolVersion"], "2025-11-25");
    input
        .write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n")
        .await
        .unwrap();
    let opened = rpc(
        &mut input,
        &mut output,
        2,
        "tools/call",
        json!({
            "name":"browser.open","arguments":{"url":format!("http://{addr}/")},
        }),
    )
    .await;
    let handle = &opened["result"]["structuredContent"];
    let action = |script| {
        json!({"name":"browser.act","arguments":{"handle":handle,"action":{
            "kind":"eval","script":script,"approval_digest":octoii_browser_core::eval_digest(script),
        }}})
    };
    let allowed = rpc(&mut input, &mut output, 3, "tools/call", action(SCRIPT)).await;
    assert_eq!(allowed["result"]["structuredContent"]["value"], 42);
    let denied = rpc(&mut input, &mut output, 4, "tools/call", action("1+1")).await;
    assert_eq!(denied["result"]["isError"], true);
    drop(input);
    assert!(timeout(Duration::from_secs(8), process.wait()).await.unwrap().unwrap().success());
    server.abort();
}

fn launch(root: &Path, chrome: &Path, script: &Path, port: u16) -> tokio::process::Child {
    use std::process::Stdio;
    Command::new(env!("CARGO_BIN_EXE_octoii-browser"))
        .env("HOME", root)
        .env("OCTOII_BROWSER_CHROME_BIN", chrome)
        .args([
            "mcp",
            "--backend",
            "host",
            "--allow-loopback-port",
            &port.to_string(),
            "--approve-eval-file",
        ])
        .arg(script)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap()
}

async fn rpc(input: &mut ChildStdin, output: &mut BufReader<ChildStdout>, id: u64, method: &str, params: Value) -> Value {
    let request = json!({"jsonrpc":"2.0","id":id,"method":method,"params":params});
    input.write_all(format!("{request}\n").as_bytes()).await.unwrap();
    let mut line = String::new();
    timeout(Duration::from_secs(12), output.read_line(&mut line))
        .await
        .unwrap()
        .unwrap();
    serde_json::from_str(&line).unwrap()
}

async fn fixture(listener: TcpListener) {
    while let Ok((mut stream, _)) = listener.accept().await {
        tokio::spawn(async move {
            let mut head = vec![];
            while head.len() < 65_536 && !head.ends_with(b"\r\n\r\n") {
                let Ok(byte) = stream.read_u8().await else { return };
                head.push(byte);
            }
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 7\r\nConnection: close\r\n\r\nfixture")
                .await;
        });
    }
}

#[test]
fn eval_file_rejects_nonregular_oversized_and_invalid_utf8_inputs() {
    let directory = tempfile::tempdir().unwrap();
    let large = directory.path().join("large.js");
    let invalid = directory.path().join("invalid.js");
    std::fs::File::create(&large).unwrap().set_len(256 * 1024 + 1).unwrap();
    std::fs::write(&invalid, [0xff, 0xfe]).unwrap();
    for path in [directory.path(), &large, &invalid] {
        let result = std::process::Command::new(env!("CARGO_BIN_EXE_octoii-browser"))
            .env("OCTOII_BROWSER_CHROME_BIN", "/usr/bin/true")
            .args(["mcp", "--backend", "host", "--approve-eval-file"])
            .arg(path)
            .output()
            .unwrap();
        assert!(!result.status.success());
        assert!(String::from_utf8_lossy(&result.stderr).contains("approved Eval file"));
    }
}
