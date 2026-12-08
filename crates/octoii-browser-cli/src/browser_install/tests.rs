use std::{
    io::{Cursor, Write as _},
    sync::{Arc, Mutex},
};

use rcgen::generate_simple_self_signed;
use reqwest::Certificate;
use serde_json::json;
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
    task::JoinHandle,
};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{ServerConfig, pki_types::PrivatePkcs8KeyDer},
};

use super::*;

const VERSION: &str = "158.0.8127.107";
const INDEX: &str = "/chrome-for-testing/last-known-good-versions-with-downloads.json";
const EXACT: &str = "/chrome-for-testing/158.0.8127.107.json";
const ORIGIN: &str = "https://googlechromelabs.github.io";

struct HttpsFixture {
    client: Client,
    requests: Arc<Mutex<Vec<String>>>,
    worker: JoinHandle<()>,
}

impl HttpsFixture {
    async fn start(response: impl Fn(&str) -> Vec<u8> + Send + Sync + 'static) -> Self {
        let hosts = ["googlechromelabs.github.io", "storage.googleapis.com"];
        let key = generate_simple_self_signed(hosts.map(str::to_owned).to_vec()).unwrap();
        let certificate = key.cert.der();
        let tls = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![certificate.clone()],
                PrivatePkcs8KeyDer::from(key.signing_key.serialize_der()).into(),
            )
            .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let client = network::client_builder()
            .add_root_certificate(Certificate::from_der(certificate.as_ref()).unwrap())
            .resolve(hosts[0], address)
            .resolve(hosts[1], address)
            .build()
            .unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let captured = requests.clone();
        let acceptor = TlsAcceptor::from(Arc::new(tls));
        let worker = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let Ok(stream) = acceptor.accept(stream).await else { continue };
                let mut stream = BufReader::new(stream);
                let mut first = String::new();
                if stream.read_line(&mut first).await.is_err() {
                    continue;
                }
                let Some(path) = first.split_ascii_whitespace().nth(1) else {
                    continue;
                };
                captured.lock().unwrap().push(path.into());
                loop {
                    let mut line = String::new();
                    if stream.read_line(&mut line).await.unwrap_or_default() == 0 || line == "\r\n" {
                        break;
                    }
                }
                let _ = stream.get_mut().write_all(&response(path)).await;
                let _ = stream.get_mut().shutdown().await;
            }
        });
        Self { client, requests, worker }
    }
}

impl Drop for HttpsFixture {
    fn drop(&mut self) {
        self.worker.abort();
    }
}

fn http(body: &[u8]) -> Vec<u8> {
    let mut response = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).into_bytes();
    response.extend_from_slice(body);
    response
}

fn redirect(target: &str) -> Vec<u8> {
    format!("HTTP/1.1 302 Found\r\nLocation: {target}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").into_bytes()
}

fn shell_archive() -> Vec<u8> {
    let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let chosen = Flavor::HeadlessShell.archive_binary(Platform::LinuxArm64);
    let options = zip::write::SimpleFileOptions::default().unix_permissions(0o755);
    zip.start_file(chosen.to_str().unwrap(), options).unwrap();
    zip.write_all(b"#!/bin/sh\nexit 0\n").unwrap();
    zip.finish().unwrap().into_inner()
}

fn stable_manifest() -> Vec<u8> {
    json!({"channels":{"Stable":{"version":VERSION,"downloads":{"chrome-headless-shell":[
        {"platform":"linux-arm64","url":"https://storage.googleapis.com/artifact"}
    ]}}}})
    .to_string()
    .into_bytes()
}

fn options() -> InstallBrowser {
    InstallBrowser {
        flavor: Flavor::HeadlessShell,
        channel: Channel::Stable,
        dest: None,
        version: None,
        if_missing: false,
        dry_run: false,
    }
}

#[tokio::test]
async fn mocked_https_installs_official_archive_and_publishes_discovery() {
    let archive = shell_archive();
    let fixture = HttpsFixture::start(move |path| match path {
        INDEX => http(&stable_manifest()),
        EXACT => http(
            json!({"version":VERSION,"downloads":{"chrome-headless-shell":[
                {"platform":"linux-arm64","url":"https://storage.googleapis.com/artifact"}
            ]}})
            .to_string()
            .as_bytes(),
        ),
        "/artifact" => redirect("https://googlechromelabs.github.io/final"),
        "/final" => http(&archive),
        _ => panic!("unexpected HTTPS request {path}"),
    })
    .await;
    let root = tempfile::tempdir().unwrap();
    let destination = root.path().join("fresh/data/browsers");
    let plan = InstallBrowser {
        dry_run: true,
        version: Some(VERSION.into()),
        ..options()
    };
    let planned = install_selected(plan, destination.clone(), Platform::LinuxArm64, &fixture.client)
        .await
        .unwrap();
    let InstallReport::Planned { version, binary, .. } = planned else {
        panic!("expected dry run");
    };
    assert_eq!(version, VERSION);
    assert!(!destination.exists());
    assert_eq!(*fixture.requests.lock().unwrap(), [EXACT]);

    let report = install_selected(options(), destination.clone(), Platform::LinuxArm64, &fixture.client)
        .await
        .unwrap();
    let InstallReport::Installed {
        version,
        binary: installed,
    } = report
    else {
        panic!("expected an installed browser");
    };
    assert_eq!(version, VERSION);
    let canonical = std::fs::canonicalize(binary).unwrap();
    assert_eq!(std::fs::canonicalize(installed).unwrap(), canonical);
    assert_eq!(
        std::fs::canonicalize(discover_managed_chromium(&destination).unwrap()).unwrap(),
        canonical
    );
    assert_eq!(*fixture.requests.lock().unwrap(), [EXACT, INDEX, "/artifact", "/final"]);
}

#[tokio::test]
async fn redirect_egress_and_response_limits_fail_closed() {
    let fixture = HttpsFixture::start(|path| match path {
        "/cross" => redirect("https://untrusted.example/private"),
        "/cleartext" => redirect("http://storage.googleapis.com/private"),
        "/credentials" => redirect("https://username:secret@storage.googleapis.com/private"),
        "/cycle" => redirect("/cycle"),
        "/fixed" => http(b"oversized"),
        "/chunked" => {
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n3\r\nabc\r\n3\r\ndef\r\n0\r\n\r\n".to_vec()
        }
        _ => panic!("unexpected HTTPS request {path}"),
    })
    .await;
    for path in ["/cross", "/cleartext", "/credentials", "/cycle"] {
        let url = Url::parse(&format!("{ORIGIN}{path}")).unwrap();
        assert!(matches!(
            network::get(&fixture.client, url).await,
            Err(BrowserError::PolicyDenied(_))
        ));
    }
    for path in ["/fixed", "/chunked"] {
        let url = Url::parse(&format!("{ORIGIN}{path}")).unwrap();
        let response = network::get(&fixture.client, url).await.unwrap();
        assert!(matches!(
            network::copy_limited(response, &mut Vec::new(), 4).await,
            Err(BrowserError::PayloadTooLarge)
        ));
    }
    assert_eq!(
        *fixture.requests.lock().unwrap(),
        [
            "/cross",
            "/cleartext",
            "/credentials",
            "/cycle",
            "/cycle",
            "/cycle",
            "/cycle",
            "/cycle",
            "/cycle",
            "/fixed",
            "/chunked"
        ]
    );
}

#[test]
fn validates_exact_versions_and_artifact_layout() {
    assert_eq!(exact_version(VERSION).unwrap(), VERSION);
    for invalid in ["", "158", "158.0.0.0/metadata", "158.0.0.+1", "158.0.0.01", "158.0.0.0.1"] {
        assert!(exact_version(invalid).is_err(), "{invalid}");
    }
    let exact = json!({"version":VERSION,"downloads":{}}).to_string();
    assert!(parse_manifest(exact.as_bytes(), Channel::Stable, Some("157.0.0.0")).is_err());
    assert_eq!(
        Flavor::Chrome.archive_binary(Platform::MacArm64),
        PathBuf::from("chrome-mac-arm64/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing")
    );
    assert_eq!(
        Flavor::HeadlessShell.archive_binary(Platform::Linux64),
        PathBuf::from("chrome-headless-shell-linux64/chrome-headless-shell")
    );
}
