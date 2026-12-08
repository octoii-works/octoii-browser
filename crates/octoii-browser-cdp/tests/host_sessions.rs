use std::{os::unix::fs::PermissionsExt, sync::Arc, time::Duration};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use octoii_browser_cdp::{HostBackend, HostOptions, UploadPolicy, discover_chromium};
use octoii_browser_core::{
    BrowserAction, BrowserBackend, BrowserError, BrowserLocation, MouseButton, ObserveRequest, ObserveView, OpenRequest, OriginPolicy,
    ProfileMode, ScreenshotRequest, WaitCondition,
};
use sha1::{Digest as _, Sha1};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    sync::{Mutex, Semaphore},
    time::timeout,
};

static CHROMIUM: Mutex<()> = Mutex::const_new(());

#[derive(Debug)]
struct SlowPage {
    requested: Semaphore,
    respond: Semaphore,
}

#[tokio::test]
async fn real_chromium_recovers_a_slot_after_open_is_cancelled() {
    let Some(binary) = discover_chromium() else {
        eprintln!("SKIP real Chromium cancellation test: no browser executable found");
        return;
    };
    let _chromium = CHROMIUM.lock().await;
    let site = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = site.local_addr().unwrap().port();
    let slow = Arc::new(SlowPage {
        requested: Semaphore::new(0),
        respond: Semaphore::new(0),
    });
    let server = tokio::spawn(fixture(site, Some(slow.clone())));
    let root = tempfile::tempdir().unwrap();
    std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let mut policy = OriginPolicy::default();
    policy.allowed_loopback_ports.insert(port);
    let host = Arc::new(
        HostBackend::with_binary(
            &binary,
            policy,
            HostOptions {
                data_directory: Some(root.path().into()),
                max_tabs_per_session: 1,
                ..HostOptions::default()
            },
        )
        .unwrap(),
    );
    let request = |path: &str| OpenRequest {
        url: format!("http://127.0.0.1:{port}{path}"),
        location: BrowserLocation::Host,
        viewport: None,
        label: None,
        idle_ttl_secs: None,
        owner_session: Some("cancelled".into()),
    };
    let opening = {
        let host = host.clone();
        let request = request("/slow");
        tokio::spawn(async move { host.open(request).await })
    };
    timeout(Duration::from_secs(5), slow.requested.acquire())
        .await
        .unwrap()
        .unwrap()
        .forget();
    assert!(matches!(
        host.open(request("/session")).await,
        Err(BrowserError::PolicyDenied(reason)) if reason == "session tab quota exceeded"
    ));
    opening.abort();
    assert!(opening.await.unwrap_err().is_cancelled());
    slow.respond.add_permits(1);
    assert_eq!(host.close_session_tabs("cancelled").await.unwrap(), 0);
    assert_eq!(host.list(None).await.unwrap(), Vec::new());
    host.open(request("/session")).await.unwrap();
    host.shutdown().await;
    server.abort();
}

#[tokio::test]
async fn real_chromium_enforces_owner_quotas_and_stores_private_downloads() {
    let Some(binary) = discover_chromium() else {
        eprintln!("SKIP real Chromium owner quota test: no browser executable found");
        return;
    };
    let _chromium = CHROMIUM.lock().await;
    let site = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = site.local_addr().unwrap().port();
    let server = tokio::spawn(fixture(site, None));
    let root = tempfile::tempdir().unwrap();
    std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let directory = root.path().join("custom-downloads");
    let mut policy = OriginPolicy::default();
    policy.allowed_loopback_ports.insert(port);
    let host = HostBackend::with_binary(
        &binary,
        policy,
        HostOptions {
            data_directory: Some(root.path().into()),
            download_directory: Some(directory.clone()),
            max_tabs_per_session: 2,
            ..HostOptions::default()
        },
    )
    .unwrap();
    assert_eq!(std::fs::metadata(&directory).unwrap().permissions().mode() & 0o777, 0o700);
    let request = |owner: Option<&str>| OpenRequest {
        url: format!("http://127.0.0.1:{port}/actions"),
        location: BrowserLocation::Host,
        viewport: None,
        label: None,
        idle_ttl_secs: None,
        owner_session: owner.map(str::to_owned),
    };
    let alpha = Some("alpha");
    let (first, second, third) = tokio::join!(host.open(request(alpha)), host.open(request(alpha)), host.open(request(alpha)));
    let tabs: Vec<_> = [first, second, third]
        .into_iter()
        .filter_map(|result| match result {
            Ok(tab) => Some(tab),
            Err(BrowserError::PolicyDenied(reason)) => {
                assert_eq!(reason, "session tab quota exceeded");
                None
            }
            Err(error) => panic!("{error}"),
        })
        .collect();
    let [parent, spare] = tabs.as_slice() else {
        panic!("expected two tabs")
    };
    let beta = host.open(request(Some("beta"))).await.unwrap();
    let (unowned, _) = tokio::try_join!(host.open(request(None)), host.open(request(None))).unwrap();
    assert!(matches!(host.open(request(None)).await, Err(BrowserError::PolicyDenied(_))));
    assert_eq!(host.list(Some("alpha")).await.unwrap().len(), 2);
    assert_eq!(host.list(Some("beta")).await.unwrap(), vec![beta.clone()]);

    let mut forged = parent.clone();
    forged.owner_session = Some("beta".into());
    assert!(matches!(
        host.observe(&forged, ObserveRequest::default()).await,
        Err(BrowserError::PolicyDenied(reason)) if reason == "tab belongs to another session"
    ));
    assert!(matches!(host.close(&forged).await, Err(BrowserError::PolicyDenied(_))));
    let view = host.observe(parent, ObserveRequest::default()).await.unwrap();
    let click = BrowserAction::Click {
        ref_id: reference(view.content.as_deref().unwrap(), "Popup"),
        button: MouseButton::Left,
        click_count: 1,
    };
    assert!(host.act(parent, click.clone()).await.unwrap().spawned_handle.is_none());
    assert_eq!(host.list(Some("alpha")).await.unwrap().len(), 2);
    host.close(spare).await.unwrap();
    let popup = host.act(parent, click).await.unwrap().spawned_handle.unwrap();
    assert_eq!(popup.owner_session.as_deref(), alpha);
    assert!(host.list(alpha).await.unwrap().contains(&popup));
    assert!(matches!(host.open(request(alpha)).await, Err(BrowserError::PolicyDenied(_))));

    let result = host
        .act(
            &beta,
            BrowserAction::Navigate {
                url: format!("http://127.0.0.1:{port}/download"),
            },
        )
        .await
        .unwrap();
    let download = result.download.unwrap();
    let path = std::path::Path::new(&download.path);
    assert_eq!(path.parent().unwrap().canonicalize().unwrap(), directory.canonicalize().unwrap());
    assert_eq!(std::fs::metadata(path).unwrap().permissions().mode() & 0o777, 0o600);
    assert_eq!(std::fs::read(path).unwrap(), b"download body");

    assert_eq!(host.close_session_tabs("alpha").await.unwrap(), 2);
    assert_eq!(host.close_session_tabs("alpha").await.unwrap(), 0);
    assert_eq!(host.list(alpha).await.unwrap(), Vec::new());
    let remaining = host.list(None).await.unwrap();
    assert_eq!(remaining.len(), 3);
    assert!(remaining.contains(&beta));
    assert!(remaining.contains(&unowned));
    host.open(request(alpha)).await.unwrap();
    host.shutdown().await;
    assert!(path.exists());
    server.abort();
}

#[tokio::test]
async fn real_chromium_preserves_browser_sessions_and_isolates_contexts() {
    let Some(binary) = discover_chromium() else {
        eprintln!("SKIP real Chromium session test: no browser executable found");
        return;
    };
    let _chromium = CHROMIUM.lock().await;
    let site = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = site.local_addr().unwrap().port();
    let server = tokio::spawn(fixture(site, None));
    let root = tempfile::tempdir().unwrap();
    std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let url = format!("http://127.0.0.1:{port}");
    let mut policy = OriginPolicy::default();
    policy.allowed_loopback_ports.insert(port);
    let uploads = root.path().join("uploads");
    std::fs::create_dir(&uploads).unwrap();
    let file = uploads.join("approved.txt");
    std::fs::write(&file, b"synthetic file").unwrap();
    let options = HostOptions {
        data_directory: Some(root.path().into()),
        uploads: UploadPolicy::new(&[uploads]).unwrap(),
        ..HostOptions::default()
    };
    let request = |path: &str| OpenRequest {
        url: format!("{url}{path}"),
        location: BrowserLocation::Host,
        viewport: None,
        label: None,
        idle_ttl_secs: None,
        owner_session: None,
    };
    let ephemeral = HostBackend::with_binary(&binary, policy.clone(), options.clone()).unwrap();
    let first = ephemeral.open(request("/login")).await.unwrap();
    ephemeral
        .act(
            &first,
            BrowserAction::Navigate {
                url: format!("{url}/session"),
            },
        )
        .await
        .unwrap();
    let view = ephemeral.observe(&first, body_request()).await.unwrap();
    assert!(view.content.unwrap().contains("signed in"));
    assert!(!serde_json::to_string(&view.diagnostics).unwrap().contains("cookie-value"));
    let second = ephemeral.open(request("/session")).await.unwrap();
    assert!(
        ephemeral
            .observe(&second, body_request())
            .await
            .unwrap()
            .content
            .unwrap()
            .contains("signed out")
    );
    let (stream, actions) = tokio::try_join!(ephemeral.open(request("/stream")), ephemeral.open(request("/actions"))).unwrap();
    assert_eq!(ephemeral.list(None).await.unwrap().len(), 4);
    for text in ["websocket-ok", "sse-ok"] {
        ephemeral
            .act(
                &stream,
                BrowserAction::Wait {
                    condition: WaitCondition::Text { text: text.into() },
                    timeout_ms: Some(5_000),
                },
            )
            .await
            .unwrap();
    }
    exercise_artifacts(&ephemeral, actions, &url).await;
    exercise_upload(&ephemeral, request("/upload"), &file).await;
    ephemeral.shutdown().await;

    let options = HostOptions {
        profile: ProfileMode::Named("isolated-test".into()),
        ..options
    };
    let first = HostBackend::with_binary(&binary, policy.clone(), options.clone()).unwrap();
    first.open(request("/login")).await.unwrap();
    first.shutdown().await;
    let restarted = HostBackend::with_binary(&binary, policy, options).unwrap();
    let restored = restarted.open(request("/session")).await.unwrap();
    let view = restarted.observe(&restored, body_request()).await.unwrap();
    assert!(view.content.unwrap().contains("signed in"));
    restarted.shutdown().await;
    server.abort();
}

async fn exercise_artifacts(host: &HostBackend, tab: octoii_browser_core::BrowserHandle, url: &str) {
    let view = host
        .observe(
            &tab,
            ObserveRequest {
                screenshot: Some(ScreenshotRequest {
                    annotate: true,
                    format: octoii_browser_core::ScreenshotFormat::Png,
                    ..ScreenshotRequest::default()
                }),
                ..ObserveRequest::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(view.screenshot.unwrap().mime_type, "image/png");
    let body = view.content.as_deref().unwrap();
    let click = |name| BrowserAction::Click {
        ref_id: reference(body, name),
        button: MouseButton::Left,
        click_count: 1,
    };
    assert!(matches!(
        host.act(&tab, click("Covered")).await,
        Err(BrowserError::ElementObscured(_))
    ));
    assert!(matches!(
        host.act(&tab, click("Inside frame")).await,
        Err(BrowserError::ElementObscured(_))
    ));
    let popup = host.act(&tab, click("Popup")).await.unwrap().spawned_handle.unwrap();
    let observed = host.observe(&popup, body_request()).await.unwrap();
    assert!(observed.content.unwrap().contains("popup body"));
    let result = host
        .act(
            &tab,
            BrowserAction::Navigate {
                url: format!("{url}/download"),
            },
        )
        .await
        .unwrap();
    let download = result.download.unwrap();
    assert_eq!(download.filename, "fixture.txt");
    assert_eq!(std::fs::read(download.path).unwrap(), b"download body");
}

async fn exercise_upload(host: &HostBackend, request: OpenRequest, file: &std::path::Path) {
    let tab = host.open(request).await.unwrap();
    let view = host.observe(&tab, ObserveRequest::default()).await.unwrap();
    let upload = |label: &str| BrowserAction::Upload {
        ref_id: reference(view.content.as_deref().unwrap(), label),
        paths: vec![file.display().to_string()],
    };
    assert!(matches!(
        host.act(&tab, upload("Protected fixture")).await,
        Err(BrowserError::HandoffRequired(_))
    ));
    host.act(&tab, upload("Upload fixture")).await.unwrap();
    let view = host.observe(&tab, body_request()).await.unwrap();
    assert!(view.content.unwrap().contains("approved.txt"));
}

async fn fixture(site: TcpListener, slow: Option<Arc<SlowPage>>) {
    while let Ok((mut stream, _)) = site.accept().await {
        let slow = slow.clone();
        tokio::spawn(async move {
            let mut bytes = Vec::new();
            while !bytes.ends_with(b"\r\n\r\n") && bytes.len() < 65_536 {
                let Ok(byte) = stream.read_u8().await else { return };
                bytes.push(byte);
            }
            let raw = String::from_utf8_lossy(&bytes);
            if let Some(key) = raw.lines().find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("sec-websocket-key").then_some(value.trim())
            }) {
                let accept = STANDARD.encode(Sha1::digest(format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11")));
                let response = format!(
                    "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
                );
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.write_all(b"\x81\x02ok").await;
                return;
            }
            let request = raw.to_ascii_lowercase();
            let (media, extra, body) = if request.starts_with("get /login ") {
                (
                    "text/html",
                    "Set-Cookie: fixture=cookie-value; Max-Age=1200; Path=/; HttpOnly\r\n",
                    "Login fixture",
                )
            } else if request.starts_with("get /slow ")
                && let Some(slow) = slow
            {
                slow.requested.add_permits(1);
                slow.respond.acquire().await.unwrap().forget();
                ("text/html", "", "Slow fixture")
            } else if request.starts_with("get /actions ") {
                (
                    "text/html",
                    "",
                    r#"<!doctype html><button style="position:absolute;left:8px;top:8px">Covered</button>
                    <div style="position:absolute;left:0;top:0;width:100px;height:40px;z-index:1;background:white"></div>
                    <a style="position:absolute;left:8px;top:80px" href="/popup" target="_blank" rel="opener">Popup</a>
                    <iframe style="position:absolute;left:8px;top:220px;width:200px;height:100px" src="/frame"></iframe>
                    <div style="position:absolute;left:0;top:210px;width:230px;height:140px;z-index:1;background:white"></div>"#,
                )
            } else if request.starts_with("get /frame ") {
                ("text/html", "", "<!doctype html><button>Inside frame</button>")
            } else if request.starts_with("get /upload ") {
                (
                    "text/html",
                    "",
                    r#"<!doctype html><input type="file" aria-label="Upload fixture"
                    onchange="document.querySelector('output').textContent=this.files[0].name"><output></output>
                    <form><input type="password"><input type="file" aria-label="Protected fixture"></form>"#,
                )
            } else if request.starts_with("get /popup ") {
                ("text/html", "", "popup body")
            } else if request.starts_with("get /download ") {
                (
                    "text/plain",
                    "Content-Disposition: attachment; filename=fixture.txt\r\n",
                    "download body",
                )
            } else if request.starts_with("get /stream ") {
                (
                    "text/html",
                    "",
                    r"<!doctype html><main></main><script>
                    new WebSocket('ws://' + location.host + '/ws').onmessage = e => document.querySelector('main').append('websocket-' + e.data);
                    new EventSource('/events').onmessage = e => document.querySelector('main').append('sse-' + e.data);
                </script>",
                )
            } else if request.starts_with("get /events ") {
                ("text/event-stream", "", "data: ok\n\n")
            } else if request.contains("cookie: fixture=cookie-value") {
                ("text/html", "", "signed in")
            } else {
                ("text/html", "", "signed out")
            };
            let response = format!(
                "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: {media}\r\nContent-Length: {}\r\n{extra}\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(response.as_bytes()).await;
        });
    }
}

fn reference(content: &str, name: &str) -> String {
    content
        .lines()
        .find_map(|line| {
            let (reference, label) = line.trim_start().strip_prefix('[')?.split_once(']')?;
            label.contains(name).then(|| reference.to_owned())
        })
        .expect("interactive fixture was not in the compact view")
}

fn body_request() -> ObserveRequest {
    ObserveRequest {
        view: ObserveView::Markdown,
        ..ObserveRequest::default()
    }
}
