use std::{os::unix::fs::PermissionsExt, time::Duration};

use octoii_browser_cdp::{HostBackend, HostOptions, discover_chromium};
use octoii_browser_core::{
    BrowserAction, BrowserBackend, BrowserError, BrowserLocation, MouseButton, ObserveRequest, OpenRequest, OriginPolicy, eval_digest,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    time::timeout,
};

#[tokio::test]
async fn real_chromium_round_trip() {
    let Some(binary) = discover_chromium() else {
        eprintln!("SKIP real Chromium integration: no browser executable found");
        return;
    };
    let site = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = site.local_addr().unwrap().port();
    let denied = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let denied_url = format!("http://{}/private", denied.local_addr().unwrap());
    let server = tokio::spawn(serve(site, denied_url.clone()));
    let mut policy = OriginPolicy::default();
    policy.allowed_loopback_ports.insert(port);
    let root = tempfile::tempdir().unwrap();
    std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let options = HostOptions {
        data_directory: root.path().into(),
        approved_eval_digests: [eval_digest("1 + 2")].into(),
        ..HostOptions::default()
    };
    let host = HostBackend::with_binary(&binary, policy, options).unwrap();
    let root = format!("http://127.0.0.1:{port}");
    let open = |url: String| OpenRequest {
        url,
        location: BrowserLocation::Host,
        viewport: None,
        label: None,
        idle_ttl_secs: None,
    };
    assert!(host.open(open("file:///etc/hosts".into())).await.is_err());
    assert!(host.open(open(denied_url)).await.is_err());
    let tab = host.open(open(format!("{root}/?token=secret"))).await.unwrap();
    let view = host
        .observe(
            &tab,
            ObserveRequest {
                include_screenshot: true,
                ..ObserveRequest::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(view.title, "Fixture");
    assert!(view.text.unwrap().contains("Activate"));
    assert!(!view.url.contains("secret"));
    assert!(view.diagnostics.console.iter().any(|entry| entry.text == "[REDACTED]"));
    assert_eq!(view.screenshot.as_ref().unwrap().width, 1280);
    assert_eq!(view.screenshot.as_ref().unwrap().height, 800);
    let password = view
        .a11y
        .iter()
        .find(|node| node.role == "textbox" && node.name == "Password")
        .unwrap();
    assert!(matches!(
        host.act(
            &tab,
            BrowserAction::Type {
                ref_id: password.ref_id.clone(),
                text: "test credential".into(),
                clear_first: true,
                submit: false,
            }
        )
        .await,
        Err(BrowserError::HandoffRequired(_))
    ));
    let button = view.a11y.into_iter().find(|node| node.role == "button").unwrap();
    let click = BrowserAction::Click {
        ref_id: button.ref_id,
        button: MouseButton::Left,
        click_count: 1,
    };
    host.act(&tab, click.clone()).await.unwrap();
    let updated = host
        .observe(
            &tab,
            ObserveRequest {
                diag_cursor: Some(view.next_diag_cursor),
                ..ObserveRequest::default()
            },
        )
        .await
        .unwrap();
    assert!(updated.text.unwrap().contains("Clicked"));
    assert!(matches!(host.act(&tab, click).await, Err(BrowserError::StaleElementRef)));
    verify_eval_approval(&host, &tab).await;
    assert!(
        host.act(
            &tab,
            BrowserAction::Navigate {
                url: format!("{root}/redirect")
            }
        )
        .await
        .is_err()
    );
    assert!(timeout(Duration::from_millis(250), denied.accept()).await.is_err());
    assert_eq!(host.list().await.unwrap(), vec![tab.clone()]);
    host.close(&tab).await.unwrap();
    assert_eq!(host.list().await.unwrap(), Vec::new());
    host.shutdown().await;
    server.abort();
}

async fn verify_eval_approval(host: &HostBackend, tab: &octoii_browser_core::BrowserHandle) {
    let eval = |digest| BrowserAction::Eval {
        script: "1 + 2".into(),
        approval_digest: digest,
    };
    assert!(matches!(
        host.act(tab, eval(String::new())).await,
        Err(BrowserError::EvalApprovalMismatch)
    ));
    assert!(matches!(
        host.act(
            tab,
            BrowserAction::Eval {
                script: "1 + 3".into(),
                approval_digest: eval_digest("1 + 3")
            }
        )
        .await,
        Err(BrowserError::PolicyDenied(_))
    ));
    assert_eq!(host.act(tab, eval(eval_digest("1 + 2"))).await.unwrap().value.unwrap(), 3);
}

async fn serve(listener: TcpListener, denied_url: String) {
    while let Ok((mut stream, _)) = listener.accept().await {
        let denied_url = denied_url.clone();
        tokio::spawn(async move {
            let mut request = [0; 4096];
            let Ok(length) = stream.read(&mut request).await else { return };
            let request = String::from_utf8_lossy(&request[..length]);
            let page = format!(
                r#"<!doctype html><title>Fixture</title><button onclick="document.querySelector('output').textContent='Clicked'">Activate</button><output>Ready</output><form><label for="secret">Password</label><input type="password" id="secret"></form><img src="{denied_url}" alt=""><script>console.log('Authorization: private')</script>"#
            );
            let response = if request.starts_with("GET /redirect ") {
                format!("HTTP/1.1 302 Found\r\nLocation: {denied_url}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            } else {
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{page}",
                    page.len()
                )
            };
            let _ = stream.write_all(response.as_bytes()).await;
        });
    }
}
