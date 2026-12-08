use std::{sync::Arc, time::Duration};

use octoii_browser_cdp::{HostBackend, HostOptions, discover_chromium};
use octoii_browser_core::{
    BrowserAction, BrowserBackend, BrowserError, BrowserHandle, BrowserLocation, FormControlKind, FormInspection, FormKind, HandoffReason,
    HandoffRequest, HandoffResolution, HandoffState, ObserveRequest, ObserveView, OpenRequest, OriginPolicy, SecretField,
    SecretFillOperation, SecretFillRequest, SecretText, WaitCondition,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    sync::Notify,
    time::{sleep, timeout},
};

const USERNAME: &str = "protected-fixture-user";
const PASSWORD: &str = "protected-fixture-password";
const OTP: &str = "314159";
const SELECTED: &str = "protected-select-option";
const STEP_ONE: &str = r#"
    <main><form action="/password" method="post">
      <label>Username <input name="user" autocomplete="username" value="existing-user-canary"></label>
      <button>Next</button>
    </form><label>Alternate account <input autocomplete="username webauthn"></label></main>
"#;
const STEP_TWO: &str = r#"
    <main><form action="/completed" method="post">
      <label>Password <input name="password" type="password" autocomplete="current-password"></label>
      <label>Code <input name="otp" autocomplete="one-time-code"></label>
      <label>Country <select name="country" autocomplete="country">
        <option value="">Choose</option><option value="protected-select-option">Fixture option</option>
      </select></label>
      <output id="result"></output><button>Sign in</button>
    </form></main>
    <script>
      const select = document.querySelector('select');
      function report(event) {
        document.querySelector('output').textContent += event.type + ' ' + select.value + ' ';
        console.info(event.type, select.value);
      }
      select.addEventListener('input', report);
      select.addEventListener('change', report);
    </script>
"#;

#[tokio::test]
async fn same_origin_form_steps_refresh_refs_and_keep_secrets_out_of_agent_views() {
    let Some(browser) = discover_chromium() else {
        eprintln!("SKIP trusted form integration: Chromium unavailable");
        return;
    };
    let root = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let authority = listener.local_addr().unwrap();
    let received = Arc::new(Notify::new());
    let server = tokio::spawn(serve_steps(listener, received.clone()));
    let host = test_host(&browser, root.path(), [authority.port()]);
    let tab = open(&host, &format!("http://{authority}/")).await;
    verify_passkey_guard(&host, &tab).await;
    assert!(matches!(
        host.inspect_forms(&tab, "inactive").await,
        Err(BrowserError::HandoffNotActive)
    ));
    let handoff = begin(&host, &tab).await;
    let first = host.inspect_forms(&tab, &handoff).await.unwrap();
    let first_wire = serde_json::to_string(&first).unwrap();
    assert!(!first_wire.contains("existing-user-canary"));
    assert!(
        first
            .forms
            .iter()
            .any(|form| form.kind == FormKind::Passkey && form.webauthn_trigger_ref_id.is_some())
    );
    let username = field(&first, "username");
    let submit = first.forms[0].submit_ref_id.clone().unwrap();
    assert!(username.has_value);
    fill(
        &host,
        &tab,
        &handoff,
        "step:1",
        vec![text(&username.ref_id, USERNAME)],
        Some(submit),
    )
    .await
    .unwrap();
    timeout(Duration::from_secs(5), received.notified()).await.unwrap();

    let second = wait_for_password(&host, &tab, &handoff).await;
    assert_ne!(field(&second, "current-password").ref_id, username.ref_id);
    assert!(matches!(
        fill(&host, &tab, &handoff, "step:old", vec![text(&username.ref_id, USERNAME)], None).await,
        Err(BrowserError::StaleElementRef)
    ));
    let country = field(&second, "country");
    assert_eq!(country.control, FormControlKind::Select);
    let options = country.options.as_ref().unwrap();
    assert!(options.labels.iter().any(|label| label == "Fixture option"));
    assert!(!serde_json::to_string(&second).unwrap().contains(SELECTED));
    fill_second_step(&host, &tab, &handoff, &second).await;
    let pending = host.observe(&tab, ObserveRequest::default()).await.unwrap();
    assert!(pending.content.is_none());
    assert!(matches!(pending.handoff, Some(HandoffState::WaitingForHuman { .. })));
    host.resolve_handoff(&tab, &handoff, HandoffResolution::Continue).await.unwrap();
    host.act(
        &tab,
        BrowserAction::Wait {
            condition: WaitCondition::Text { text: "change ".into() },
            timeout_ms: Some(5000),
        },
    )
    .await
    .unwrap();
    // The same values are present in the DOM and logs but cannot return to the agent.
    let visible = host
        .observe(
            &tab,
            ObserveRequest {
                view: ObserveView::Html,
                ..ObserveRequest::default()
            },
        )
        .await
        .unwrap();
    assert!(
        visible
            .content
            .as_ref()
            .is_some_and(|html| html.contains("input") && html.contains("change"))
    );
    let observation = serde_json::to_string(&visible).unwrap();
    for canary in [USERNAME, PASSWORD, OTP, SELECTED] {
        assert!(!observation.contains(canary), "secret appeared in agent observation");
    }
    host.shutdown().await;
    server.abort();
}

async fn verify_passkey_guard(host: &HostBackend, tab: &BrowserHandle) {
    let observed = host.observe(tab, ObserveRequest::default()).await.unwrap().content.unwrap();
    let reference = observed
        .lines()
        .find_map(|line| {
            let (reference, label) = line.trim_start().strip_prefix('[')?.split_once(']')?;
            label.contains("Alternate account").then_some(reference)
        })
        .unwrap();
    let action = BrowserAction::Type {
        ref_id: reference.into(),
        text: "fixture".into(),
        clear_first: false,
        submit: false,
    };
    assert!(matches!(
        host.act(tab, action).await,
        Err(BrowserError::HandoffRequired(HandoffReason::Passkey))
    ));
}

async fn fill_second_step(host: &HostBackend, tab: &BrowserHandle, id: &str, forms: &FormInspection) {
    let country = field(forms, "country");
    let invalid = SecretField::Select {
        ref_id: country.ref_id.clone(),
        values: vec![SecretText::new("missing-choice-canary".into())],
    };
    let denied = fill(host, tab, id, "step:bad-selection", vec![invalid], None).await.unwrap_err();
    assert!(!denied.to_string().contains("missing-choice-canary"));
    fill(
        host,
        tab,
        id,
        "step:2",
        vec![
            text(&field(forms, "current-password").ref_id, PASSWORD),
            text(&field(forms, "one-time-code").ref_id, OTP),
            SecretField::Select {
                ref_id: country.ref_id.clone(),
                values: vec![SecretText::new(SELECTED.into())],
            },
        ],
        None,
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn handoff_inspection_and_fill_reject_cross_origin_navigation() {
    let Some(browser) = discover_chromium() else {
        eprintln!("SKIP cross-origin handoff test: Chromium unavailable");
        return;
    };
    let root = tempfile::tempdir().unwrap();
    let from = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let to = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let authority = from.local_addr().unwrap();
    let other = to.local_addr().unwrap();
    let delivered = Arc::new(Notify::new());
    let source = tokio::spawn(serve_source(from, other.to_string()));
    let destination = tokio::spawn(serve_steps(to, delivered.clone()));
    let host = test_host(&browser, root.path(), [authority.port(), other.port()]);
    let tab = open(&host, &format!("http://{authority}/")).await;
    let handoff = begin(&host, &tab).await;
    let forms = host.inspect_forms(&tab, &handoff).await.unwrap();
    fill(
        &host,
        &tab,
        &handoff,
        "cross:1",
        vec![text(&field(&forms, "username").ref_id, USERNAME)],
        forms.forms[0].submit_ref_id.clone(),
    )
    .await
    .unwrap();
    timeout(Duration::from_secs(5), delivered.notified()).await.unwrap();
    timeout(Duration::from_secs(5), async {
        loop {
            if matches!(host.inspect_forms(&tab, &handoff).await, Err(BrowserError::OriginOrRpMismatch)) {
                break;
            }
            sleep(Duration::from_millis(40)).await;
        }
    })
    .await
    .unwrap();
    assert!(matches!(
        fill(
            &host,
            &tab,
            &handoff,
            "cross:2",
            vec![text(&field(&forms, "username").ref_id, USERNAME)],
            None
        )
        .await,
        Err(BrowserError::OriginOrRpMismatch)
    ));
    host.shutdown().await;
    source.abort();
    destination.abort();
}

fn test_host(browser: &std::path::Path, data: &std::path::Path, ports: impl IntoIterator<Item = u16>) -> HostBackend {
    let options = HostOptions {
        data_directory: Some(data.join("data")),
        ..HostOptions::default()
    };
    let policy = OriginPolicy {
        allowed_loopback_ports: ports.into_iter().collect(),
        ..OriginPolicy::default()
    };
    HostBackend::with_binary(browser, policy, options).unwrap()
}

async fn open(host: &HostBackend, url: &str) -> BrowserHandle {
    host.open(OpenRequest {
        url: url.into(),
        location: BrowserLocation::Host,
        viewport: None,
        label: None,
        idle_ttl_secs: None,
        owner_session: None,
    })
    .await
    .unwrap()
}

async fn begin(host: &HostBackend, tab: &BrowserHandle) -> String {
    let request = HandoffRequest {
        reason: HandoffReason::Login,
        instructions: "Fixture login".into(),
        timeout_secs: Some(30),
    };
    let state = host.request_handoff(tab, request).await.unwrap();
    let HandoffState::WaitingForHuman { handoff_id, .. } = state else {
        panic!("expected a pending handoff");
    };
    handoff_id
}

async fn wait_for_password(host: &HostBackend, tab: &BrowserHandle, id: &str) -> FormInspection {
    timeout(Duration::from_secs(5), async {
        loop {
            match host.inspect_forms(tab, id).await {
                Ok(inspection)
                    if inspection
                        .forms
                        .iter()
                        .flat_map(|form| &form.fields)
                        .any(|field| field.autocomplete.iter().any(|token| token == "current-password")) =>
                {
                    return inspection;
                }
                Ok(_) | Err(BrowserError::StaleElementRef) => {}
                Err(error) => panic!("form inspection failed: {error}"),
            }
            sleep(Duration::from_millis(40)).await;
        }
    })
    .await
    .unwrap()
}

fn field<'a>(inspection: &'a FormInspection, token: &str) -> &'a octoii_browser_core::FormFieldSlot {
    inspection
        .forms
        .iter()
        .flat_map(|form| &form.fields)
        .find(|field| field.autocomplete.iter().any(|item| item == token))
        .unwrap()
}

fn text(reference: &str, value: &str) -> SecretField {
    SecretField::Text {
        ref_id: reference.into(),
        value: SecretText::new(value.into()),
        clear_first: true,
    }
}

async fn fill(
    host: &HostBackend,
    tab: &BrowserHandle,
    handoff: &str,
    approval: &str,
    fields: Vec<SecretField>,
    submit_ref_id: Option<String>,
) -> Result<(), BrowserError> {
    host.secret_fill(SecretFillRequest {
        handle: tab.clone(),
        handoff_id: handoff.into(),
        approval_id: approval.into(),
        expires_at_ms: None,
        operation: SecretFillOperation::InjectAndSubmit { fields, submit_ref_id },
    })
    .await
}

async fn serve_steps(listener: TcpListener, received: Arc<Notify>) {
    serve(listener, move |request| {
        if request.starts_with("POST /password ") || request.starts_with("GET /cross ") {
            received.notify_one();
            http(STEP_TWO)
        } else {
            http(STEP_ONE)
        }
    })
    .await;
}

async fn serve_source(listener: TcpListener, other: String) {
    serve(listener, move |request| {
        if request.starts_with("POST /password ") {
            format!("HTTP/1.1 303 See Other\r\nLocation: http://{other}/cross\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        } else {
            http(STEP_ONE)
        }
    })
    .await;
}

async fn serve(listener: TcpListener, respond: impl Fn(&str) -> String + Send + Sync + 'static) {
    let respond = Arc::new(respond);
    while let Ok((mut socket, _)) = listener.accept().await {
        let respond = respond.clone();
        tokio::spawn(async move {
            let mut header = Vec::new();
            while header.len() < 65_536 && !header.ends_with(b"\r\n\r\n") {
                let Ok(byte) = socket.read_u8().await else { return };
                header.push(byte);
            }
            let response = respond(&String::from_utf8_lossy(&header));
            let _ = socket.write_all(response.as_bytes()).await;
        });
    }
}

fn http(html: &str) -> String {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{html}",
        html.len()
    )
}
