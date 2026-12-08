use octoii_browser_cdp::{HostBackend, HostOptions, discover_chromium};
use octoii_browser_core::{
    BrowserBackend, BrowserError, BrowserLocation, ObserveRequest, ObserveView, OpenRequest, OriginPolicy, ScreenshotFormat,
    ScreenshotRequest,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

const PAGE: &str = r#"<!doctype html><title>Compact fixture</title>
<nav>nav-noise</nav><main id="article"><h1>Launch plan</h1><button>Publish draft</button>
<ul><li>One item</li></ul><pre>cargo test</pre><blockquote>Quoted</blockquote>
<table><thead><tr><th>Name</th><th>Value</th></tr></thead><tbody><tr><td>One</td><td>Two</td></tr></tbody></table>
<a href="https://fixture-user:fixture-pass@example.com/path?token=secret-canary&amp;keep=yes">Read more</a>
<input type="password" value="password-canary" onclick="alert(42)">
<input autocomplete="one-time-code" value="otp-canary">
<input type="hidden" name="csrf" value="csrf-canary">
<span style="display:none">hidden-canary</span><script>const scriptCanary = 1;</script>
<select aria-label="Order"><option>First</option><option>Second</option></select>
</main><dialog open style="position:fixed;top:5px"><button>Confirm modal</button></dialog>
<div style="height:1500px"></div><button>Below fold</button>"#;

#[tokio::test]
async fn chromium_rendered_views_apply_scope_and_strip_secrets() {
    let Some(binary) = discover_chromium() else {
        eprintln!("SKIP observation integration: Chromium unavailable");
        return;
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let fixture = tokio::spawn(serve(listener));
    let root = tempfile::tempdir().unwrap();
    let mut policy = OriginPolicy::default();
    policy.allowed_loopback_ports.insert(address.port());
    let host = HostBackend::with_binary(
        &binary,
        policy,
        HostOptions {
            data_directory: Some(root.path().join("data")),
            ..HostOptions::default()
        },
    )
    .unwrap();
    let tab = host
        .open(OpenRequest {
            url: format!("http://{address}/"),
            location: BrowserLocation::Host,
            viewport: None,
            label: None,
            idle_ttl_secs: None,
            owner_session: None,
        })
        .await
        .unwrap();
    let viewport = host.observe(&tab, ObserveRequest::default()).await.unwrap().content.unwrap();
    assert!(viewport.contains("Confirm modal"), "{viewport}");
    assert!(!viewport.contains("Publish draft"));
    assert!(
        viewport
            .lines()
            .filter(|line| line.contains("[e"))
            .all(|line| line.contains("button"))
    );
    let full = host
        .observe(
            &tab,
            ObserveRequest {
                view: ObserveView::FullPage,
                ..ObserveRequest::default()
            },
        )
        .await
        .unwrap()
        .content
        .unwrap();
    assert!(full.lines().any(|line| line.contains("Below fold") && line.contains("(offscreen)")));
    assert!(full.lines().any(|line| line.contains("options=") && line.contains("count=2")));
    verify_exports(&host, &tab).await;
    host.shutdown().await;
    fixture.abort();
}

async fn verify_exports(host: &HostBackend, tab: &octoii_browser_core::BrowserHandle) {
    let request = |view| ObserveRequest {
        view,
        root_selector: Some("#article".into()),
        ..ObserveRequest::default()
    };
    let markdown = host.observe(tab, request(ObserveView::Markdown)).await.unwrap().content.unwrap();
    for text in [
        "# Launch plan",
        "- One item",
        "cargo test",
        "| Name | Value |",
        "[Read more](https://example.com/path?token=%5BREDACTED%5D&keep=yes)",
    ] {
        assert!(markdown.contains(text), "{text} missing from {markdown}");
    }
    for noise in [
        "nav-noise",
        "hidden-canary",
        "fixture-pass",
        "secret-canary",
        "password-canary",
        "otp-canary",
        "csrf-canary",
        "Confirm modal",
        "scriptCanary",
    ] {
        assert!(!markdown.contains(noise), "{noise}");
    }
    let nav_markdown = host
        .observe(
            tab,
            ObserveRequest {
                view: ObserveView::Markdown,
                root_selector: Some("nav".into()),
                ..ObserveRequest::default()
            },
        )
        .await
        .unwrap()
        .content
        .unwrap();
    assert!(nav_markdown.contains("nav-noise"), "{nav_markdown}");
    let html = host.observe(tab, request(ObserveView::Html)).await.unwrap().content.unwrap();
    assert!(html.contains("<main id=\"article\">"));
    for noise in [
        "<script",
        "onclick",
        "password-canary",
        "otp-canary",
        "csrf-canary",
        "fixture-pass",
        "secret-canary",
    ] {
        assert!(!html.contains(noise), "{noise}");
    }
    assert!(matches!(
        host.observe(
            tab,
            ObserveRequest {
                root_selector: Some("#missing".into()),
                ..request(ObserveView::Html)
            }
        )
        .await,
        Err(BrowserError::SelectorNotFound(_))
    ));
    for format in [ScreenshotFormat::default(), ScreenshotFormat::Png] {
        let image = host
            .observe(
                tab,
                ObserveRequest {
                    view: ObserveView::Minimal,
                    screenshot: Some(ScreenshotRequest {
                        format,
                        ..ScreenshotRequest::default()
                    }),
                    ..ObserveRequest::default()
                },
            )
            .await
            .unwrap()
            .screenshot
            .unwrap();
        assert_eq!(image.mime_type, format.mime_type());
    }
}

async fn serve(listener: TcpListener) {
    while let Ok((mut connection, _)) = listener.accept().await {
        tokio::spawn(async move {
            let mut head = vec![];
            while head.len() < 65_536 && !head.ends_with(b"\r\n\r\n") {
                let Ok(byte) = connection.read_u8().await else { return };
                head.push(byte);
            }
            if head.ends_with(b"\r\n\r\n") {
                let headers = format!(
                    "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\n\r\n",
                    PAGE.len()
                );
                let _ = connection.write_all(headers.as_bytes()).await;
                let _ = connection.write_all(PAGE.as_bytes()).await;
            }
        });
    }
}
