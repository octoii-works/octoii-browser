use super::*;

use zeroize::Zeroizing;

const PAGE: &str = include_str!("../../../octoii-browser-cdp/tests/fixtures/passkey.html");

#[tokio::test]
async fn external_passkey_round_trip_over_inherited_control_without_keychain_or_audit_leaks() {
    let Some(browser) = discover_chromium() else {
        eprintln!("SKIP external Passkey integration: Chromium unavailable");
        return;
    };
    let root = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let paths = Paths::new(root.path());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let fixture = tokio::spawn(serve_fixture(listener, PAGE));
    let (mut child, mut control) = launch_external(&paths, &browser, port);
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    assert!(initialize(&mut stdin, &mut stdout).await.get("error").is_none());
    control_send(&mut control, 10, json!({"method":"subscribe_audit"})).await;
    assert_eq!(control_reply(&mut control, 10).await["result"]["subscribed"], true);

    let url = format!("http://localhost:{port}/?token=audit-redaction-canary");
    let opened = rpc(
        &mut stdin,
        &mut stdout,
        2,
        "tools/call",
        json!({"name":"browser.open","arguments":{"url":url,"idempotency_key":"external:open"}}),
    )
    .await;
    assert_eq!(opened["result"]["isError"], false, "{opened}");
    let handle = &opened["result"]["structuredContent"];
    let opened_event = control_read(&mut control).await;
    assert_eq!(opened_event["audit"]["action_kind"], "open");
    assert_eq!(opened_event["audit"]["origin"], format!("http://localhost:{port}"));
    assert!(!opened_event.to_string().contains("audit-redaction-canary"));

    let observed = rpc(
        &mut stdin,
        &mut stdout,
        3,
        "tools/call",
        json!({"name":"browser.observe","arguments":{"handle":handle}}),
    )
    .await;
    let content = observed["result"]["structuredContent"]["content"].as_str().unwrap();
    let register = reference(content, "Register fixture passkey");
    let signin = reference(content, "Use fixture passkey");

    control_send(
        &mut control,
        11,
        json!({"method":"passkey_register","params":{
            "handle":handle,"approval":approval("register:external","localhost",""),"label":"fixture","trigger_ref_id":register
        }}),
    )
    .await;
    let (mut registered, registration_audit) = audited_reply(&mut control, 11, "passkey_register").await;
    let material = &mut registered["result"];
    let Value::String(private_key) = material["private_key_pkcs8_b64"].take() else {
        panic!("expected the external key");
    };
    let private_key = Zeroizing::new(private_key);
    assert!(private_key.len() > 100);
    let meta = &material["meta"];
    assert_eq!(meta["rp_id"], "localhost");
    let credential_id = meta["credential_id_b64url"].as_str().unwrap();
    assert_ne!(credential_id, "");
    wait_for_text(&mut stdin, &mut stdout, 4, handle, "Registration completed").await;

    let assertion = Assertion {
        handle,
        meta,
        private_key: private_key.as_str(),
        signin: &signin,
    };
    let assertion_audit = verify_assertions(&mut control, &assertion).await;
    wait_for_text(&mut stdin, &mut stdout, 5, handle, "Assertion verified").await;
    let clicked = rpc(
        &mut stdin,
        &mut stdout,
        6,
        "tools/call",
        json!({"name":"browser.act","arguments":{
            "handle":handle,"action":{"kind":"click","ref_id":signin,"button":"left","click_count":1}
        }}),
    )
    .await;
    assert_eq!(clicked["result"]["isError"], false);
    wait_for_text(&mut stdin, &mut stdout, 7, handle, "Assertion declined").await;
    control_send(&mut control, 17, json!({"method":"passkey_list"})).await;
    assert_eq!(control_reply(&mut control, 17).await["error"]["code"], "policy_denied");

    let logs = fs::read_to_string(&paths.audit).unwrap();
    for record in [registration_audit.to_string(), assertion_audit.to_string(), logs] {
        assert!(!record.contains(private_key.as_str()));
        assert!(!record.contains("private_key_pkcs8_b64"));
        assert!(!record.contains(credential_id));
    }
    assert!(!paths.scratch.join("Library/Keychains").exists());
    drop(control);
    assert!(timeout(DEADLINE, child.wait()).await.unwrap().unwrap().success());
    drop(stdin);
    fixture.abort();
}

fn launch_external(paths: &Paths, browser: &Path, port: u16) -> (Child, UnixStream) {
    let mut command = paths.command(browser);
    command
        .args([
            "mcp",
            "--backend",
            "host",
            "--passkey-vault",
            "external",
            "--chromium-sandbox",
            "external",
            "--allow-loopback-port",
            &port.to_string(),
        ])
        .arg("--download-dir")
        .arg(&paths.downloads)
        .arg("--audit-log")
        .arg(&paths.audit);
    launch(command)
}

struct Assertion<'a> {
    handle: &'a Value,
    meta: &'a Value,
    private_key: &'a str,
    signin: &'a str,
}

impl Assertion<'_> {
    fn request(&self, rp: &str) -> Value {
        json!({"method":"passkey_assert","params":{
            "handle":self.handle,
            "approval":approval("assert:external", rp, self.meta["credential_id_b64url"].as_str().unwrap()),
            "trigger_ref_id":self.signin,
            "credential":{"meta":self.meta,"private_key_pkcs8_b64":self.private_key}
        }})
    }
}

async fn verify_assertions(control: &mut UnixStream, assertion: &Assertion<'_>) -> Value {
    let mut mismatched = assertion.request("localhost");
    mismatched["params"]["credential"]["meta"]["credential_id_b64url"] = json!("other");
    control_send(control, 12, mismatched).await;
    assert_eq!(control_reply(control, 12).await["error"]["code"], "origin_or_rp_mismatch");
    control_send(control, 13, assertion.request("127.0.0.1")).await;
    assert_eq!(control_reply(control, 13).await["error"]["code"], "origin_or_rp_mismatch");
    let mut without_material = assertion.request("localhost");
    without_material["params"].as_object_mut().unwrap().remove("credential");
    control_send(control, 14, without_material).await;
    assert_eq!(control_reply(control, 14).await["error"]["code"], "policy_denied");
    control_send(control, 15, assertion.request("localhost")).await;
    let (accepted, audit) = audited_reply(control, 15, "passkey_assert").await;
    assert_eq!(accepted["ok"], true, "{accepted}");
    assert_eq!(
        accepted["result"]["sign_count"].as_u64().unwrap(),
        assertion.meta["sign_count"].as_u64().unwrap() + 1
    );
    assert!(accepted["result"].get("private_key_pkcs8_b64").is_none());
    assert!(audit["artifact_blake3"].as_str().is_some_and(|digest| digest.len() == 64));
    control_send(control, 16, assertion.request("localhost")).await;
    assert_eq!(control_reply(control, 16).await["error"]["code"], "approval_expired_or_replayed");
    audit
}

async fn audited_reply(control: &mut UnixStream, id: u8, kind: &str) -> (Value, Value) {
    timeout(DEADLINE, async {
        let (mut reply, mut audit) = (None, None);
        while reply.is_none() || audit.is_none() {
            let mut frame = control_read(control).await;
            if frame["id"] == id {
                assert_eq!(frame["ok"], true, "passkey request failed");
                reply = Some(frame);
            } else if frame["audit"]["action_kind"] == kind {
                audit = Some(frame["audit"].take());
            }
        }
        (reply.unwrap(), audit.unwrap())
    })
    .await
    .unwrap()
}

fn approval(id: &str, rp: &str, credential: &str) -> Value {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap();
    json!({"approval_id":id,"rp_id":rp,"credential_id_b64url":credential,"expires_at_ms":u64::try_from(now.as_millis()).unwrap()+60_000})
}

fn reference(tree: &str, label: &str) -> String {
    tree.lines()
        .find_map(|line| {
            let (reference, name) = line.trim_start().strip_prefix('[')?.split_once(']')?;
            name.contains(label).then(|| reference.to_owned())
        })
        .unwrap()
}

async fn wait_for_text(stdin: &mut ChildStdin, stdout: &mut BufReader<ChildStdout>, id: u8, handle: &Value, text: &str) {
    let result = rpc(
        stdin,
        stdout,
        id,
        "tools/call",
        json!({"name":"browser.act","arguments":{
            "handle":handle,"action":{"kind":"wait","condition":{"kind":"text","text":text},"timeout_ms":5000}
        }}),
    )
    .await;
    assert_eq!(result["result"]["isError"], false, "{result}");
}

#[tokio::test]
async fn other_passkey_modes_reject_external_key_material() {
    let root = tempfile::tempdir().unwrap();
    let paths = Paths::new(root.path());
    for (mode, error) in [("platform", "policy_denied"), ("none", "backend_unavailable")] {
        let mut command = paths.command(Path::new("/usr/bin/true"));
        command.args(["mcp", "--backend", "host", "--passkey-vault", mode]);
        let (mut child, mut control) = launch(command);
        control_send(
            &mut control,
            1,
            json!({"method":"passkey_assert","params":{
                "handle":{"id":"fixture","location":"host","target_id":"test","created_at_ms":1,"owner_session":null},
                "approval":null,
                "trigger_ref_id":"e1-1",
                "credential":{"meta":{"credential_id_b64url":"fixture","rp_id":"localhost","user_handle_b64url":"AQ",
                    "label":"test","created_at_ms":1,"sign_count":0},"private_key_pkcs8_b64":"fixture"}
            }}),
        )
        .await;
        assert_eq!(control_reply(&mut control, 1).await["error"]["code"], error);
        drop(control);
        assert!(timeout(DEADLINE, child.wait()).await.unwrap().unwrap().success());
    }
}

#[test]
fn user_backend_refuses_explicit_host_runtime_modes() {
    for arguments in [["--passkey-vault", "none"], ["--chromium-sandbox", "internal"]] {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_octoii-browser"))
            .args(["mcp", "--backend", "user"])
            .args(arguments)
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("Host settings require the Host backend"));
    }
}
