use std::{fs, os::unix::fs::PermissionsExt, time::Duration};

use octoii_browser_cdp::{HostBackend, HostOptions};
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

fn fake_browser(script: &str) -> (TempDir, HostBackend) {
    let root = tempfile::tempdir().unwrap();
    let binary = root.path().join("fake-chromium");
    fs::write(&binary, script).unwrap();
    fs::set_permissions(&binary, fs::Permissions::from_mode(0o700)).unwrap();
    let policy = OriginPolicy {
        allow_about_blank: true,
        ..OriginPolicy::default()
    };
    let host = HostBackend::with_binary(&binary, policy, HostOptions::default()).unwrap();
    (root, host)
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
