use std::{
    fs,
    io::Write,
    process::{Command, Stdio},
    thread,
    time::Duration,
};

use serde_json::{Value, json};

const ID: &str = "abcdefghijklmnopabcdefghijklmnop";
const CLI: &str = env!("CARGO_BIN_EXE_octoii-browser");

#[test]
fn dry_run_then_register_native_messaging_manifest() {
    let home = tempfile::tempdir().unwrap();
    let command = || {
        let mut cli = Command::new(CLI);
        cli.env("HOME", home.path())
            .args(["setup", "--browser", "chrome", "--extension-id", ID, "--json"]);
        cli
    };
    let preview = command().arg("--dry-run").output().unwrap();
    assert!(preview.status.success());
    let preview: Value = serde_json::from_slice(&preview.stdout).unwrap();
    let path = std::path::Path::new(preview[0]["path"].as_str().unwrap());
    assert!(path.starts_with(home.path()));
    assert!(!path.exists());
    assert!(command().output().unwrap().status.success());
    let manifest: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    assert_eq!(manifest["name"], "dev.octoii.browser");
    assert_eq!(manifest["type"], "stdio");
    assert_eq!(manifest["allowed_origins"], json!([format!("chrome-extension://{ID}/")]));
    assert!(std::path::Path::new(manifest["path"].as_str().unwrap()).is_absolute());
}

#[test]
fn chrome_origin_argument_runs_native_host_without_a_wrapper() {
    let dir = tempfile::Builder::new().prefix("ob-").tempdir_in("/tmp").unwrap();
    let path = dir.path().join("bridge.sock");
    let mut child = Command::new(CLI)
        .arg(format!("chrome-extension://{ID}/"))
        .env("OCTOII_BROWSER_SOCKET", &path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let hello = serde_json::to_vec(&json!({
        "type":"event","event":{"kind":"extension_hello","version":octoii_browser_bridge::PROTOCOL_VERSION,"allowed_origins":[]},
    }))
    .unwrap();
    input.write_all(&u32::try_from(hello.len()).unwrap().to_le_bytes()).unwrap();
    input.write_all(&hello).unwrap();
    let mut connected = false;
    for _ in 0..30 {
        let result = Command::new(CLI)
            .env("OCTOII_BROWSER_SOCKET", &path)
            .args(["list", "--json"])
            .output()
            .unwrap();
        if result.status.success() {
            assert_eq!(serde_json::from_slice::<Value>(&result.stdout).unwrap(), json!([]));
            connected = true;
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    drop(input);
    let result = child.wait_with_output().unwrap();
    assert!(connected);
    assert!(result.status.success());
    assert_eq!(result.stdout, Vec::<u8>::new());
    assert!(!path.exists());
}
