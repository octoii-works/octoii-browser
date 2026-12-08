use std::{
    fs, io,
    os::{
        fd::AsRawFd,
        unix::{
            fs::{FileTypeExt, PermissionsExt},
            net::UnixStream as StdStream,
        },
    },
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};

use octoii_browser_bridge::CONTROL_MAX_FRAME;
use octoii_browser_cdp::discover_chromium;
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, UnixStream},
    process::{Child, ChildStdin, ChildStdout, Command},
    time::timeout,
};

const DEADLINE: Duration = Duration::from_secs(15);

#[tokio::test]
async fn inherited_control_and_stdio_share_host_and_control_eof_cleans_up() {
    let root = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let browser = discover_chromium();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(serve_fixture(listener, "fixture"));
    let paths = Paths::new(root.path());
    let mut command = paths.command(browser.as_deref().unwrap_or_else(|| Path::new("/usr/bin/true")));
    command
        .args(["mcp", "--backend", "host", "--allow-loopback-port", &address.port().to_string()])
        .arg("--owner-session")
        .arg("fixture")
        .arg("--artifact-dir")
        .arg(&paths.artifacts)
        .arg("--download-dir")
        .arg(&paths.downloads)
        .arg("--idempotency-store")
        .arg(&paths.receipts)
        .arg("--audit-log")
        .arg(&paths.audit);
    let (mut child, mut control) = launch(command);
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    assert_eq!(initialize(&mut stdin, &mut stdout).await["result"]["protocolVersion"], "2025-11-25");
    control_send(&mut control, 1, json!({"method":"subscribe_handoffs"})).await;
    assert_eq!(control_read(&mut control).await["result"]["subscribed"], true);
    assert_private(&paths.artifacts, 0o700);
    assert_private(&paths.downloads, 0o700);
    assert_private(&paths.audit, 0o600);
    assert_no_socket(root.path());

    if browser.is_some() {
        exercise_chromium(&mut stdin, &mut stdout, &mut control, &paths, format!("http://{address}/")).await;
    } else {
        eprintln!("SKIP inherited-fd Chromium launch: Chromium unavailable");
        close_session(&mut control, 2, 0).await;
    }

    drop(control);
    assert!(timeout(DEADLINE, child.wait()).await.unwrap().unwrap().success());
    drop(stdin);
    assert_no_socket(root.path());
    for entry in fs::read_dir(&paths.scratch).unwrap() {
        let root = entry.unwrap().path();
        if root.file_name().unwrap().to_string_lossy().starts_with("octoii-browser-profiles-") {
            assert_eq!(fs::read_dir(root).unwrap().count(), 0);
        }
    }
    server.abort();
}

#[tokio::test]
async fn stdio_eof_closes_inherited_control_and_auto_uses_host() {
    let root = tempfile::tempdir().unwrap();
    let paths = Paths::new(root.path());
    let ignored_socket = root.path().join("user.sock");
    let user = std::os::unix::net::UnixListener::bind(&ignored_socket).unwrap();
    user.set_nonblocking(true).unwrap();
    let mut command = paths.command(Path::new("/usr/bin/true"));
    command.args(["mcp", "--backend", "auto", "--socket"]).arg(ignored_socket);
    let (mut child, mut control) = launch(command);
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    assert!(initialize(&mut stdin, &mut stdout).await.get("error").is_none());
    close_session(&mut control, 1, 0).await;
    assert_eq!(user.accept().unwrap_err().kind(), io::ErrorKind::WouldBlock);
    drop(stdin);
    assert!(timeout(DEADLINE, child.wait()).await.unwrap().unwrap().success());
    assert_eq!(
        timeout(DEADLINE, control.read_u8()).await.unwrap().unwrap_err().kind(),
        io::ErrorKind::UnexpectedEof
    );
}

#[test]
fn control_fd_rejects_conflicts_user_backend_and_stdio_descriptors() {
    let root = tempfile::tempdir().unwrap();
    let socket = root.path().join("control.sock");
    for arguments in [
        vec!["mcp", "--control-fd", "9", "--control-socket", socket.to_str().unwrap()],
        vec!["--control-socket", socket.to_str().unwrap(), "mcp", "--control-fd", "9"],
        vec!["mcp", "--backend", "user", "--control-fd", "9"],
        vec!["mcp", "--control-fd", "0"],
        vec!["mcp", "--control-fd", "1"],
        vec!["mcp", "--control-fd", "2"],
        vec!["mcp", "--control-fd", "123456"],
    ] {
        let result = std::process::Command::new(env!("CARGO_BIN_EXE_octoii-browser"))
            .args(&arguments)
            .output()
            .unwrap();
        assert!(!result.status.success(), "{arguments:?}");
        assert!(String::from_utf8_lossy(&result.stderr).contains("--control-fd"), "{result:?}");
    }
    assert_no_socket(root.path());
}

#[derive(Debug)]
struct Paths {
    scratch: PathBuf,
    artifacts: PathBuf,
    downloads: PathBuf,
    receipts: PathBuf,
    audit: PathBuf,
}

impl Paths {
    fn new(root: &Path) -> Self {
        let scratch = root.join("scratch");
        fs::create_dir(&scratch).unwrap();
        Self {
            scratch,
            artifacts: root.join("artifacts"),
            downloads: root.join("downloads"),
            receipts: root.join("receipts.json"),
            audit: root.join("audit.jsonl"),
        }
    }

    fn command(&self, browser: &Path) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_octoii-browser"));
        command
            .env("HOME", "/nonexistent")
            .env("TMPDIR", &self.scratch)
            .env_remove("XDG_DATA_HOME")
            .env("OCTOII_BROWSER_CHROME_BIN", browser);
        command
    }
}

fn launch(mut command: Command) -> (Child, UnixStream) {
    let (parent, inherited) = StdStream::pair().unwrap();
    let raw = inherited.as_raw_fd();
    command
        .args(["--control-fd", &raw.to_string()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .kill_on_drop(true);
    // SAFETY: Only async-signal-safe syscalls run in the child. The inherited fd is
    // owned by this function until spawn returns and is the sole endpoint passed on.
    unsafe {
        command.pre_exec(move || {
            libc::umask(0);
            if libc::fcntl(raw, libc::F_SETFD, 0) == -1 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let child = command.spawn().unwrap();
    drop(inherited);
    parent.set_nonblocking(true).unwrap();
    (child, UnixStream::from_std(parent).unwrap())
}

async fn exercise_chromium(
    stdin: &mut ChildStdin,
    stdout: &mut BufReader<ChildStdout>,
    control: &mut UnixStream,
    paths: &Paths,
    url: String,
) {
    let open = rpc(
        stdin,
        stdout,
        2,
        "tools/call",
        json!({"name":"browser.open","arguments":{"url":url,"idempotency_key":"fixture:open"}}),
    )
    .await;
    assert_eq!(open["result"]["isError"], false, "{open}");
    let handle = &open["result"]["structuredContent"];
    assert_eq!(handle["owner_session"], "fixture");
    assert_private(&paths.receipts, 0o600);

    let observed = rpc(
        stdin,
        stdout,
        3,
        "tools/call",
        json!({"name":"browser.observe","arguments":{"handle":handle,"request":{"screenshot":{}}}}),
    )
    .await;
    assert_eq!(observed["result"]["isError"], false, "{observed}");
    let mut artifacts = fs::read_dir(&paths.artifacts).unwrap();
    let artifact = artifacts.next().unwrap().unwrap().path();
    assert_private(&artifact, 0o600);
    assert!(artifacts.next().is_none());

    let list = rpc(stdin, stdout, 4, "tools/call", json!({"name":"browser.list","arguments":{}})).await;
    assert_eq!(list["result"]["structuredContent"]["handles"], json!([handle]), "{list}");
    let handoff = rpc(
        stdin,
        stdout,
        5,
        "tools/call",
        json!({"name":"browser.handoff","arguments":{
            "operation":"begin","handle":handle,"request":{"reason":"login","instructions":"fixture","timeout_secs":30}
        }}),
    )
    .await;
    assert_eq!(handoff["result"]["isError"], false, "{handoff}");
    let event = control_read(control).await;
    assert_eq!(event["event"], "handoff_state_changed");
    let handoff_id = event["state"]["handoff_id"].as_str().unwrap();
    for sequence in [2, 5] {
        exercise_screencast(control, sequence, handle, handoff_id).await;
    }
    close_session(control, 8, 1).await;

    let list = rpc(stdin, stdout, 6, "tools/call", json!({"name":"browser.list","arguments":{}})).await;
    assert_eq!(list["result"]["structuredContent"]["handles"], json!([]), "{list}");
}

async fn exercise_screencast(control: &mut UnixStream, id: u8, handle: &Value, handoff: &str) {
    control_send(control, id, json!({"method":"screencast_start","params":{
        "handle":handle,"handoff_id":handoff,"config":{"format":{"format":"jpeg","quality":75},"max_width":480,"max_height":480,"every_nth_frame":1}
    }})).await;
    assert_eq!(control_reply(control, id).await["result"]["subscribed"], true);
    let frame = control_read(control).await;
    assert_eq!(frame["event"], "screencast_frame");
    assert!(frame["frame"]["image_bytes"].as_str().is_some_and(|bytes| !bytes.is_empty()));

    control_send(
        control,
        id + 1,
        json!({"method":"screencast_input","params":{
            "handle":handle,"handoff_id":handoff,"event":{"kind":"mouse_move","data":{"x":10,"y":10}}
        }}),
    )
    .await;
    assert_eq!(control_reply(control, id + 1).await["ok"], true);
    control_send(
        control,
        id + 2,
        json!({"method":"screencast_stop","params":{"handle":handle,"handoff_id":handoff}}),
    )
    .await;
    assert_eq!(control_reply(control, id + 2).await["ok"], true);
}

async fn initialize(stdin: &mut ChildStdin, stdout: &mut BufReader<ChildStdout>) -> Value {
    let response = rpc(
        stdin,
        stdout,
        1,
        "initialize",
        json!({
            "protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"fixture","version":"1"},
        }),
    )
    .await;
    stdin
        .write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n")
        .await
        .unwrap();
    response
}

async fn rpc(stdin: &mut ChildStdin, stdout: &mut BufReader<ChildStdout>, id: u8, method: &str, params: Value) -> Value {
    let message = json!({"jsonrpc":"2.0","id":id,"method":method,"params":params});
    stdin.write_all(format!("{message}\n").as_bytes()).await.unwrap();
    let mut line = String::new();
    timeout(DEADLINE, stdout.read_line(&mut line)).await.unwrap().unwrap();
    let response: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(response["id"], id);
    response
}

async fn close_session(control: &mut UnixStream, id: u8, expected: u8) {
    control_send(
        control,
        id,
        json!({"method":"close_session_tabs","params":{"owner_session":"fixture"}}),
    )
    .await;
    assert_eq!(
        control_reply(control, id).await,
        json!({"type":"control_reply","id":id,"ok":true,"result":{"closed":expected}})
    );
}

async fn control_reply(control: &mut UnixStream, id: u8) -> Value {
    timeout(DEADLINE, async {
        loop {
            let message = control_read(control).await;
            if message["type"] == "control_reply" {
                assert_eq!(message["id"], id);
                return message;
            }
        }
    })
    .await
    .unwrap()
}

async fn control_send(control: &mut UnixStream, id: u8, request: Value) {
    let bytes = serde_json::to_vec(&json!({"type":"control","id":id,"request":request})).unwrap();
    control.write_u32_le(u32::try_from(bytes.len()).unwrap()).await.unwrap();
    control.write_all(&bytes).await.unwrap();
}

async fn control_read(control: &mut UnixStream) -> Value {
    timeout(DEADLINE, async {
        let size = control.read_u32_le().await.unwrap() as usize;
        assert!(size <= CONTROL_MAX_FRAME);
        let mut bytes = vec![0; size];
        control.read_exact(&mut bytes).await.unwrap();
        serde_json::from_slice(&bytes).unwrap()
    })
    .await
    .unwrap()
}

fn assert_private(path: &Path, mode: u32) {
    assert_eq!(fs::metadata(path).unwrap().permissions().mode() & 0o777, mode, "{}", path.display());
}

fn assert_no_socket(root: &Path) {
    for entry in fs::read_dir(root).unwrap() {
        let entry = entry.unwrap();
        let kind = entry.file_type().unwrap();
        assert!(!kind.is_socket(), "unexpected socket at {}", entry.path().display());
        if kind.is_dir() {
            assert_no_socket(&entry.path());
        }
    }
}

async fn serve_fixture(listener: TcpListener, body: &'static str) {
    while let Ok((mut stream, _)) = listener.accept().await {
        tokio::spawn(async move {
            let mut head = Vec::new();
            while head.len() < 65_536 && !head.ends_with(b"\r\n\r\n") {
                let Ok(byte) = stream.read_u8().await else { return };
                head.push(byte);
            }
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(response.as_bytes()).await;
        });
    }
}

#[path = "support/external_passkey.rs"]
mod external_passkey;

#[path = "support/credential_cli.rs"]
mod credential_cli;
