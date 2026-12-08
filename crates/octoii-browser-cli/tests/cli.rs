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
    let default = Command::new(CLI)
        .env("HOME", home.path())
        .args(["setup", "--extension-id", ID, "--json", "--dry-run"])
        .output()
        .unwrap();
    assert!(default.status.success());
    assert_eq!(default.stdout, preview.stdout);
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
fn setup_registers_in_the_explicit_manifest_directory_without_home() {
    let root = tempfile::tempdir().unwrap();
    let directory = root.path().join("Custom Browser").join("NativeMessagingHosts");
    let path = directory.join("dev.octoii.browser.json");
    let command = || {
        let mut cli = Command::new(CLI);
        cli.env_remove("HOME")
            .args(["setup", "--extension-id", ID, "--json", "--manifest-dir"])
            .arg(&directory);
        cli
    };
    let preview = command().arg("--dry-run").output().unwrap();
    assert!(preview.status.success(), "{preview:?}");
    let preview: Value = serde_json::from_slice(&preview.stdout).unwrap();
    assert_eq!(preview[0]["path"], json!(path));
    assert_eq!(preview[0]["dry_run"], true);
    assert!(!directory.exists());

    let conflict = command().args(["--browser", "chrome"]).output().unwrap();
    assert!(!conflict.status.success());
    let error = String::from_utf8_lossy(&conflict.stderr);
    assert!(error.contains("--manifest-dir") && error.contains("--browser"), "{error}");
    assert!(!directory.exists());

    let result = command().output().unwrap();
    assert!(result.status.success(), "{result:?}");
    let result: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(result[0]["path"], json!(path));
    let manifest: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    assert_eq!(manifest, preview[0]["manifest"]);
    assert_eq!(manifest["allowed_origins"], json!([format!("chrome-extension://{ID}/")]));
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

#[test]
fn upload_directory_flag_validates_operator_configuration_at_startup() {
    let directory = tempfile::tempdir().unwrap();
    let valid = Command::new(CLI)
        .env("OCTOII_BROWSER_CHROME_BIN", "/usr/bin/true")
        .args(["mcp", "--backend", "host", "--allow-upload-dir"])
        .arg(directory.path())
        .output()
        .unwrap();
    assert!(valid.status.success());
    let invalid = Command::new(CLI)
        .args(["native-host", "--allow-upload-dir"])
        .arg(directory.path().join("missing"))
        .output()
        .unwrap();
    assert!(!invalid.status.success());
    assert!(String::from_utf8_lossy(&invalid.stderr).contains("upload directories"));
}

#[test]
fn host_profile_private_network_and_eval_flags_reach_mcp() {
    let valid = Command::new(CLI)
        .env("OCTOII_BROWSER_CHROME_BIN", "/usr/bin/true")
        .args([
            "mcp",
            "--backend",
            "host",
            "--profile",
            "work",
            "--allow-private-network",
            "--allow-origin",
            "https://10.0.1.2",
            "--approve-eval-digest",
            &octoii_browser_core::eval_digest("1+2"),
        ])
        .output()
        .unwrap();
    assert!(valid.status.success());

    for (flag, value) in [("--profile", "../work"), ("--approve-eval-digest", "foo")] {
        let invalid = Command::new(CLI)
            .env("OCTOII_BROWSER_CHROME_BIN", "/usr/bin/true")
            .args(["mcp", "--backend", "host", flag, value])
            .output()
            .unwrap();
        assert!(!invalid.status.success());
    }
    let invalid = Command::new(CLI)
        .args(["mcp", "--backend", "user", "--allow-private-network"])
        .output()
        .unwrap();
    assert!(!invalid.status.success());
}

#[test]
fn install_if_missing_reuses_configured_browser_without_creating_destination() {
    let root = tempfile::tempdir().unwrap();
    let destination = root.path().join("managed");
    let result = std::process::Command::new(env!("CARGO_BIN_EXE_octoii-browser"))
        .env("OCTOII_BROWSER_CHROME_BIN", "/usr/bin/true")
        .args(["install-browser", "--if-missing", "--json", "--dest"])
        .arg(&destination)
        .output()
        .unwrap();
    assert!(result.status.success(), "{result:?}");
    let report: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(report["status"], "already_available");
    assert_eq!(report["binary"], "/usr/bin/true");
    assert!(!destination.exists());
}

#[test]
fn doctor_advertises_explicit_install_for_a_missing_browser() {
    let root = tempfile::tempdir().unwrap();
    let result = std::process::Command::new(env!("CARGO_BIN_EXE_octoii-browser"))
        .env("HOME", root.path())
        .env("OCTOII_BROWSER_CHROME_BIN", root.path().join("missing"))
        .args(["doctor", "--json"])
        .output()
        .unwrap();
    assert!(result.status.success(), "{result:?}");
    let report: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    assert!(report["chromium"].is_null());
    assert_eq!(report["install_hint"], "octoii-browser install-browser");
}
