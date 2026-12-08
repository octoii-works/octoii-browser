use std::{io::Cursor, time::Duration};

use octoii_browser_core::{
    BrowserAction, HandoffReason, HandoffRequest, ObserveView, ScreenshotFormat, ScreenshotRequest, SecretFillOperation, SecretFillRequest,
    WaitCondition,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    time::{sleep, timeout},
};

use super::*;

const ADDRESS: &str = "octoii-autofill-fixture";
const MARKUP: &str = "octoii-autofill-attribute";
const FORM: &str = r#"
<!doctype html><title>Autofill fixture</title>
<form action="/done" method="post">
  <label for="street-address">Street</label>
  <input id="street-address" name="street-address" autocomplete="street-address"
         style="position:absolute;left:20px;top:40px;width:260px;height:36px">
  <div style="margin-top:80px">
    <label>City <input name="city" autocomplete="address-level2"></label>
    <label>State <input name="state" autocomplete="address-level1"></label>
    <label>ZIP <input name="zip" autocomplete="postal-code"></label>
    <label>Country <input name="country" autocomplete="country"></label>
    <button>Submit address</button>
  </div>
</form>"#;

#[tokio::test]
async fn native_autofill_masks_values_and_allows_only_verified_form_submission() {
    let Some(browser) = crate::discover_chromium() else {
        eprintln!("SKIP native autofill test: Chromium unavailable");
        return;
    };
    let root = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(serve(listener));
    let mut policy = OriginPolicy::default();
    policy.allowed_loopback_ports.insert(address.port());
    let options = HostOptions {
        data_directory: Some(root.path().join("data")),
        ..HostOptions::default()
    };
    let host = HostBackend::with_binary(&browser, policy, options).unwrap();
    let handle = host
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
    let (_, tab) = host.tab(&handle).await.unwrap();
    match tab.page.call("Autofill.enable", json!({})).await {
        Ok(_) => {}
        Err(BrowserError::Protocol(detail)) if detail.contains("-32601") => {
            eprintln!("SKIP native autofill test: Chromium build lacks the Autofill domain");
            host.shutdown().await;
            server.abort();
            return;
        }
        Err(error) => panic!("could not enable native autofill fixture: {error}"),
    }
    trigger_autofill(&tab).await;
    verify_masked_views(&host, &handle).await;
    verify_autofilled_submission(&host, &handle).await;
    host.shutdown().await;
    server.abort();
}

async fn trigger_autofill(tab: &HostTab) {
    let tree = tab.page.call("DOM.getDocument", json!({"depth":0})).await.unwrap();
    let queried = tab
        .page
        .call(
            "DOM.querySelector",
            json!({"nodeId":tree["root"]["nodeId"],"selector":"#street-address"}),
        )
        .await
        .unwrap();
    let field = tab
        .page
        .call("DOM.describeNode", json!({"nodeId":queried["nodeId"]}))
        .await
        .unwrap();
    let args = json!({"fieldId":field["node"]["backendNodeId"],"address":{"fields":[
        {"name":"ADDRESS_HOME_LINE1","value":ADDRESS},
        {"name":"ADDRESS_HOME_CITY","value":"New York"},
        {"name":"ADDRESS_HOME_STATE","value":"NY"},
        {"name":"ADDRESS_HOME_ZIP","value":"10001"},
        {"name":"ADDRESS_HOME_COUNTRY","value":"US"}
    ]}});
    let document = tab.page.document().await.unwrap();
    timeout(Duration::from_secs(5), async {
        loop {
            if tab.page.call("Autofill.trigger", args.clone()).await.is_ok()
                && tab
                    .page
                    .evaluate(document.context, "document.querySelector('#street-address').matches(':autofill')")
                    .await
                    .unwrap()
                    == true
            {
                break;
            }
            sleep(Duration::from_millis(60)).await;
        }
    })
    .await
    .expect("Chromium did not set the native autofill pseudo-class");
    let expression = format!(
        r"(() => {{
        const field = document.querySelector('#street-address');
        field.setAttribute('value', '{MARKUP}');
        return field.matches(':autofill') && field.value === '{ADDRESS}';
    }})()"
    );
    assert_eq!(tab.page.evaluate(document.context, &expression).await.unwrap(), true);
}

async fn verify_masked_views(host: &HostBackend, handle: &BrowserHandle) {
    let observed = host
        .observe(
            handle,
            ObserveRequest {
                view: ObserveView::FullPage,
                screenshot: Some(ScreenshotRequest {
                    format: ScreenshotFormat::Png,
                    ..ScreenshotRequest::default()
                }),
                ..ObserveRequest::default()
            },
        )
        .await
        .unwrap();
    assert!(!observed.content.as_ref().unwrap().contains(ADDRESS));
    let screenshot = observed.screenshot.unwrap();
    let decoder = png::Decoder::new(Cursor::new(screenshot.image_bytes));
    let mut reader = decoder.read_info().unwrap();
    let mut pixels = vec![0; reader.output_buffer_size().unwrap()];
    let image = reader.next_frame(&mut pixels).unwrap();
    let channels = image.color_type.samples();
    assert!(channels >= 3);
    let offset = image.line_size * 65 + channels * 250;
    assert_eq!(&pixels[offset..offset + 3], [33, 33, 33]);

    let html = host
        .observe(
            handle,
            ObserveRequest {
                view: ObserveView::Html,
                ..ObserveRequest::default()
            },
        )
        .await
        .unwrap()
        .content
        .unwrap();
    assert!(html.contains("street-address"));
    assert!(!html.contains(MARKUP));
    assert!(!html.contains(ADDRESS));
}

async fn verify_autofilled_submission(host: &HostBackend, handle: &BrowserHandle) {
    let handoff = host
        .request_handoff(
            handle,
            HandoffRequest {
                reason: HandoffReason::Login,
                instructions: "Protect the fixture address".into(),
                timeout_secs: Some(20),
            },
        )
        .await
        .unwrap();
    let HandoffState::WaitingForHuman { handoff_id, .. } = handoff else {
        panic!("expected active handoff")
    };
    let forms = host.inspect_forms(handle, &handoff_id).await.unwrap();
    let form = forms
        .forms
        .iter()
        .find(|form| form.fields.iter().any(|field| field.autofilled && field.has_value))
        .unwrap();
    assert!(!serde_json::to_string(&forms).unwrap().contains(ADDRESS));
    let submit_ref_id = form.submit_ref_id.clone().unwrap();
    host.secret_fill(SecretFillRequest {
        handle: handle.clone(),
        handoff_id: handoff_id.clone(),
        approval_id: "fixture:autofill".into(),
        expires_at_ms: None,
        operation: SecretFillOperation::SubmitAutofilled { submit_ref_id },
    })
    .await
    .unwrap();
    host.resolve_handoff(handle, &handoff_id, HandoffResolution::Continue)
        .await
        .unwrap();
    host.act(
        handle,
        BrowserAction::Wait {
            condition: WaitCondition::Text {
                text: "Submitted address".into(),
            },
            timeout_ms: Some(5000),
        },
    )
    .await
    .unwrap();
}

async fn serve(listener: TcpListener) {
    while let Ok((mut stream, _)) = listener.accept().await {
        tokio::spawn(async move {
            let mut head = Vec::new();
            while head.len() < 65_536 && !head.ends_with(b"\r\n\r\n") {
                let Ok(byte) = stream.read_u8().await else { return };
                head.push(byte);
            }
            let body = if head.starts_with(b"POST /done ") {
                "Submitted address"
            } else {
                FORM
            };
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(response.as_bytes()).await;
        });
    }
}
