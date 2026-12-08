use std::{
    env, fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};

use octoii_browser_cdp::{HostBackend, HostOptions, managed_browser_directory};
use octoii_browser_core::{BrowserBackend, BrowserError, BrowserLocation, OpenRequest, OriginPolicy};
use tempfile::TempDir;
use tokio::time::timeout;

#[tokio::test]
async fn failed_handshake_reports_exit_and_bounded_sanitized_stderr() {
    let (_root, host) = fake_browser(
        r"#!/bin/sh
printf 'evicted diagnostic\nAuthorization: %0131072d clipped-header-secret\n' 0 >&2
printf 'sandbox setup failed\001\nCookie: cookie-secret\nAuthorization: Bearer header-secret\n' >&2
printf 'https://fixture-user:fixture-password@example.test/?token=query-secret\n' >&2
printf '%01500d\n' 0 >&2
exit 42
",
    );
    let failure = open_failure(&host).await;
    let (context, stderr) = failure.split_once(": ").unwrap();
    assert!(context.contains("handshake failed (exit code 42)"), "{context}");
    assert!(stderr.starts_with("sandbox setup failed\n"), "{stderr}");
    assert!(stderr.contains("[REDACTED]"));
    assert!(stderr.contains("https://example.test/?token="));
    assert_eq!(stderr.len(), 1024);
    for private in [
        "evicted diagnostic",
        "clipped-header-secret",
        "cookie-secret",
        "header-secret",
        "fixture-user",
        "fixture-password",
        "query-secret",
    ] {
        assert!(!stderr.contains(private));
    }
}

#[tokio::test]
async fn runtime_pipe_loss_reports_signal_to_pending_and_later_calls() {
    let (_root, host) = fake_browser(
        r#"#!/bin/bash
read -r -d '' command <&3 || exit 1
printf '{"id":1,"result":{"protocolVersion":"1.3"}}\000' >&4
read -r -d '' command <&3 || exit 1
printf '{"id":2,"result":{}}\000' >&4
read -r -d '' command <&3 || exit 1
printf 'fixture CDP pipe lost\nProxy-Authorization: Basic proxy-secret\n' >&2
exec 4>&-
kill -TERM "$$"
"#,
    );
    let failure = open_failure(&host).await;
    assert!(
        failure.contains(&format!("CDP pipe disconnected (signal {})", libc::SIGTERM)),
        "{failure}"
    );
    assert!(failure.contains("fixture CDP pipe lost\n[REDACTED]"));
    assert!(!failure.contains("proxy-secret"));
    assert_eq!(open_failure(&host).await, failure);
    host.shutdown().await;
}

#[tokio::test]
async fn host_launches_the_selected_browser() {
    const FIXTURE: &str = "OCTOII_TEST_BROWSER_DISCOVERY_FIXTURE";
    const EXPECTED: &str = "OCTOII_TEST_BROWSER_DISCOVERY_EXPECTED";
    const EXPLICIT: &str = "OCTOII_TEST_BROWSER_DISCOVERY_EXPLICIT";
    const BROWSER_BIN: &str = "OCTOII_BROWSER_CHROME_BIN";
    const BROWSER_DIR: &str = "OCTOII_BROWSER_DIR";

    if let Some(root) = env::var_os(FIXTURE).map(PathBuf::from) {
        let default_data = if cfg!(target_os = "macos") {
            root.join("Library/Application Support/octoii-browser")
        } else {
            root.join("octoii-browser")
        };
        let managed_dir = env::var_os(BROWSER_DIR)
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
            .unwrap_or_else(|| default_data.join("browsers"));
        assert_eq!(managed_browser_directory(), managed_dir);
        let expected = env::var(EXPECTED).unwrap();
        let options = HostOptions {
            data_directory: Some(root.join("data")),
            browser_binary: env::var_os(EXPLICIT).map(PathBuf::from),
            ..HostOptions::default()
        };
        let host = HostBackend::new(test_policy(), options);
        if expected == "invalid" {
            assert!(matches!(
                host,
                Err(BrowserError::BackendUnavailable(detail)) if detail.contains("configured Chromium binary")
            ));
        } else {
            let failure = open_failure(&host.unwrap()).await;
            assert!(failure.contains(&expected), "{failure}");
        }
        return;
    }

    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path();
    let environment = root.join("chrome-env");
    let explicit = root.join("chrome-explicit");
    let overridden = root.join("override");
    let managed = root.join("data/browsers");
    let missing = root.join("missing");
    fs::create_dir(root.join("data")).unwrap();
    fs::set_permissions(root.join("data"), fs::Permissions::from_mode(0o700)).unwrap();
    for (binary, message) in [(&environment, "environment browser"), (&explicit, "explicit browser")] {
        write_browser(binary, &format!("#!/bin/sh\necho '{message}' >&2\nexit 42\n"));
    }
    for (dir, browser) in [(&managed, "data directory browser"), (&overridden, "override directory browser")] {
        let relative = "headless-shell/123.0.0.1/bin/chrome-headless-shell";
        let binary = dir.join(relative);
        fs::create_dir_all(binary.parent().unwrap()).unwrap();
        fs::write(dir.join("current"), format!("{relative}\n")).unwrap();
        write_browser(
            &binary,
            &format!("#!/bin/sh\nfor arg do\n  [ \"$arg\" != '--headless=new' ] || exit 43\ndone\necho '{browser}' >&2\nexit 42\n"),
        );
    }

    for (environment, explicit, directory, expected) in [
        (
            Some(environment.as_path()),
            Some(explicit.as_path()),
            Some(overridden.as_path()),
            "environment browser",
        ),
        (None, Some(explicit.as_path()), Some(overridden.as_path()), "explicit browser"),
        (None, None, Some(overridden.as_path()), "override directory browser"),
        (None, None, Some(Path::new("relative")), "data directory browser"),
        (None, None, None, "data directory browser"),
        (Some(missing.as_path()), Some(explicit.as_path()), None, "invalid"),
        (None, Some(missing.as_path()), Some(overridden.as_path()), "invalid"),
        (None, Some(Path::new("chrome")), Some(overridden.as_path()), "invalid"),
    ] {
        let mut child = Command::new(env::current_exe().unwrap());
        child
            .args(["--exact", "host_launches_the_selected_browser"])
            .env(FIXTURE, root)
            .env(EXPECTED, expected)
            .env("HOME", root)
            .env("XDG_DATA_HOME", root);
        for (name, value) in [(BROWSER_BIN, environment), (EXPLICIT, explicit), (BROWSER_DIR, directory)] {
            if let Some(value) = value {
                child.env(name, value);
            } else {
                child.env_remove(name);
            }
        }
        let output = child.output().unwrap();
        assert!(output.status.success(), "{expected}: {}", String::from_utf8_lossy(&output.stdout));
    }
}

fn fake_browser(script: &str) -> (TempDir, HostBackend) {
    let root = tempfile::tempdir().unwrap();
    let binary = root.path().join("fake-chromium");
    write_browser(&binary, script);
    let host = HostBackend::with_binary(&binary, test_policy(), HostOptions::default()).unwrap();
    (root, host)
}

fn write_browser(binary: &Path, script: &str) {
    fs::write(binary, script).unwrap();
    fs::set_permissions(binary, fs::Permissions::from_mode(0o700)).unwrap();
}

fn test_policy() -> OriginPolicy {
    OriginPolicy {
        allow_about_blank: true,
        ..OriginPolicy::default()
    }
}

async fn open_failure(host: &HostBackend) -> String {
    let failure = timeout(
        Duration::from_secs(3),
        host.open(OpenRequest {
            url: "about:blank".into(),
            location: BrowserLocation::Host,
            viewport: None,
            label: None,
            idle_ttl_secs: None,
            owner_session: None,
        }),
    )
    .await
    .expect("CDP disconnection should wake calls immediately")
    .unwrap_err();
    let BrowserError::BackendUnavailable(detail) = failure else {
        panic!("unexpected backend error: {failure}");
    };
    detail
}
