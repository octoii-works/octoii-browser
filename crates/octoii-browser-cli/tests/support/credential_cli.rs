use std::process::Output;

use octoii_browser_bridge::ControlClient;

use super::*;

const OP_SECRET: &str = "fixture-op-password-value";
const COMMAND_SECRET: &str = "fixture-command-password-value";
const STDERR_SECRET: &str = "fixture-provider-stderr-value";
const LOGIN_FORM: &str = r#"
<!doctype html><title>Credential fixture</title>
<main>
 <form method="post" action="/">
   <label>Username <input name="user" autocomplete="username"></label>
   <label>Password <input name="password" type="password" autocomplete="current-password" value="initial-private-value"></label>
   <button>Sign in</button>
 </form>
 <p id="status"></p>
</main>
<script>
 const form = document.querySelector('form');
 form.addEventListener('submit', event => {
   event.preventDefault();
   const fields = new FormData(form);
   const value = fields.get('password');
   if (fields.get('user') !== 'fixture-account') return;
   if (value === 'fixture-op-password-value') document.querySelector('#status').textContent += 'op accepted ';
   if (value === 'fixture-command-password-value') document.querySelector('#status').textContent += 'command accepted ';
   console.info('fixture audit', value);
 });
</script>"#;

#[tokio::test]
async fn op_list_matches_only_the_canonical_origin() {
    let root = scratch();
    let provider = Providers::create(root.path(), "https://example.test");
    let output = provider
        .cli()
        .args([
            "credential",
            "list",
            "--provider",
            "1password",
            "--origin",
            "https://example.test:443/signin",
            "--json",
        ])
        .output()
        .await
        .unwrap();
    let list = report(&output);
    assert_eq!(list.as_array().unwrap().len(), 1);
    assert_eq!(list[0]["item_id"], "matching-login");
    assert!(!provider.reveal.exists());
}

#[tokio::test]
async fn credential_commands_fill_a_real_host_only_through_trusted_control() {
    let Some(browser) = discover_chromium() else {
        eprintln!("SKIP credential subprocess integration: Chromium unavailable");
        return;
    };
    let root = scratch();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let fixture = tokio::spawn(serve_fixture(listener, LOGIN_FORM));
    let origin = format!("http://127.0.0.1:{port}");
    let provider = Providers::create(root.path(), &origin);
    let paths = Paths::new(root.path());
    let mut host = BrowserFixture::start(&browser, &paths, port, &provider.root).await;
    let tab = host.handoff(&origin).await;
    assert!(!provider.reveal.exists(), "MCP must not invoke a credential provider");

    let output = tab.request(&provider, "inspect").output().await.unwrap();
    let forms = report(&output);
    assert_eq!(forms["origin"], origin);
    assert!(!String::from_utf8_lossy(&output.stdout).contains("initial-private-value"));
    assert_eq!(forms["forms"][0]["fields"][1]["has_value"], true);
    let listed = tab
        .request(&provider, "list")
        .args(["--provider", "1password"])
        .output()
        .await
        .unwrap();
    assert_eq!(report(&listed)[0]["item_id"], "matching-login");

    let cross_origin = tab
        .request(&provider, "fill")
        .args([
            "--provider",
            "1password",
            "--item-id",
            "cross-origin-login",
            "--approval-id",
            "fixture:wrong",
        ])
        .output()
        .await
        .unwrap();
    assert!(!cross_origin.status.success());
    assert_clean(&cross_origin);
    assert!(!provider.reveal.exists(), "op revealed a credential before checking its origin");

    let op = tab
        .request(&provider, "fill")
        .args([
            "--provider",
            "1password",
            "--item-id",
            "matching-login",
            "--approval-id",
            "fixture:op",
            "--submit",
        ])
        .output()
        .await
        .unwrap();
    assert_eq!(report(&op), json!({"ok":true,"filled_fields":2}));
    assert!(provider.reveal.exists());

    let denied = tab
        .request(&provider, "submit-autofilled")
        .args(["--approval-id", "fixture:unmarked"])
        .output()
        .await
        .unwrap();
    assert!(!denied.status.success());
    assert_clean(&denied);
    assert!(String::from_utf8_lossy(&denied.stderr).contains("no autofilled form"));

    let external = tab
        .request(&provider, "fill")
        .args([
            "--provider",
            "command",
            "--item-id",
            "matching-login",
            "--approval-id",
            "fixture:command",
            "--submit",
            "--provider-bin",
        ])
        .arg(&provider.command)
        .output()
        .await
        .unwrap();
    assert_eq!(report(&external), json!({"ok":true,"filled_fields":2}));

    host.resume(&tab).await;
    let observation = host
        .call("browser.observe", json!({"handle":tab.handle,"request":{"view":"html"}}))
        .await;
    let content = observation["structuredContent"]["content"].as_str().unwrap();
    assert!(content.contains("op accepted"));
    assert!(content.contains("command accepted"));
    for source in [observation.to_string(), fs::read_to_string(&paths.audit).unwrap()] {
        assert!(!source.contains("fixture-account"));
        assert!(!source.contains(OP_SECRET));
        assert!(!source.contains(COMMAND_SECRET));
    }
    host.stop().await;
    fixture.abort();
}

fn scratch() -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix("oc-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")
        .unwrap()
}

struct Providers {
    root: PathBuf,
    command: PathBuf,
    reveal: PathBuf,
}

impl Providers {
    fn create(root: &Path, origin: &str) -> Self {
        let command = root.join("provider");
        let reveal = root.join("revealed");
        let rights = format!("{origin}/login");
        let wrong = origin
            .replace("127.0.0.1", "127.0.0.1.evil.test")
            .replace("example.test", "evil-example.test");
        let listing = json!([
            {"id":"matching-login","title":"Fixture account","category":"LOGIN","urls":[{"href":rights}]},
            {"id":"cross-origin-login","title":"Cross origin account","category":"LOGIN","urls":[{"href":wrong}]}
        ]);
        let item = json!({"id":"matching-login","title":"Fixture account","urls":[{"href":rights}],"fields":[
            {"purpose":"USERNAME","type":"STRING","value":"fixture-account"},
            {"purpose":"PASSWORD","type":"CONCEALED","value":OP_SECRET}
        ]});
        let program = format!(
            r#"#!/bin/sh
printf '%s\n' '{STDERR_SECRET}' >&2
case "$2" in
 list) printf '%s\n' '{listing}' ;;
 get) : > '{reveal}'; printf '%s\n' '{item}' ;;
 *) exit 1 ;;
esac
"#,
            reveal = reveal.display()
        );
        executable(&root.join("op"), &program);
        let resolved = json!({"kind":"form_fields","fields":[
            {"token":"username","value":"fixture-account"},
            {"token":"current-password","value":COMMAND_SECRET}
        ]});
        let external = format!(
            r#"#!/bin/sh
request=$(/bin/cat)
case "$request" in
  *'"op":"resolve"'*'"origin":"{origin}"'*|*'"origin":"{origin}"'*'"op":"resolve"'*) printf '%s\n' '{resolved}' ;;
  *) exit 1 ;;
esac
"#
        );
        executable(&command, &external);
        Self {
            root: root.into(),
            command,
            reveal,
        }
    }

    fn cli(&self) -> Command {
        let mut cli = Command::new(env!("CARGO_BIN_EXE_octoii-browser"));
        cli.env("PATH", &self.root).env("HOME", &self.root);
        cli
    }
}

fn executable(path: &Path, source: &str) {
    fs::write(path, source).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}

fn assert_clean(output: &Output) {
    for stream in [&output.stdout, &output.stderr] {
        let text = String::from_utf8_lossy(stream);
        for canary in [OP_SECRET, COMMAND_SECRET, STDERR_SECRET] {
            assert!(!text.contains(canary), "credential appeared in CLI output");
        }
    }
}

fn report(output: &Output) -> Value {
    assert_clean(output);
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    serde_json::from_slice(&output.stdout).unwrap()
}

struct Tab {
    socket: PathBuf,
    handle: Value,
    handoff_id: String,
}

impl Tab {
    fn request(&self, providers: &Providers, action: &str) -> Command {
        let mut request = providers.cli();
        request.args(["credential", action, "--json", "--socket"]).arg(&self.socket).args([
            "--handle-json",
            &self.handle.to_string(),
            "--handoff-id",
            &self.handoff_id,
        ]);
        request
    }
}

struct BrowserFixture {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    socket: PathBuf,
    next_id: u8,
}

impl BrowserFixture {
    async fn start(browser: &Path, paths: &Paths, port: u16, provider_path: &Path) -> Self {
        let socket = paths.scratch.parent().unwrap().join("host.sock");
        let mut command = paths.command(browser);
        let mut child = command
            .env("PATH", provider_path)
            .args(["mcp", "--backend", "host", "--control-socket"])
            .arg(&socket)
            .arg("--allow-loopback-port")
            .arg(port.to_string())
            .arg("--download-dir")
            .arg(&paths.downloads)
            .arg("--audit-log")
            .arg(&paths.audit)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        let mut stdout = BufReader::new(child.stdout.take().unwrap());
        assert!(initialize(&mut stdin, &mut stdout).await["result"].is_object());
        Self {
            child,
            stdin,
            stdout,
            socket,
            next_id: 2,
        }
    }

    async fn call(&mut self, tool: &str, arguments: Value) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        let result = rpc(
            &mut self.stdin,
            &mut self.stdout,
            id,
            "tools/call",
            json!({"name":tool,"arguments":arguments}),
        )
        .await;
        let result = &result["result"];
        assert_eq!(result["isError"], false, "{result}");
        result.clone()
    }

    async fn handoff(&mut self, origin: &str) -> Tab {
        let opened = self.call("browser.open", json!({"url":origin})).await;
        let handle = &opened["structuredContent"];
        let handoff = self
            .call(
                "browser.handoff",
                json!({"operation":"begin","handle":handle,
            "request":{"reason":"login","instructions":"Fixture handoff","timeout_secs":30}}),
            )
            .await;
        Tab {
            socket: self.socket.clone(),
            handle: handle.clone(),
            handoff_id: handoff["structuredContent"]["handoff_id"].as_str().unwrap().into(),
        }
    }

    async fn resume(&self, tab: &Tab) {
        let control = ControlClient::new(self.socket.clone());
        let resolved = control
            .request(
                &serde_json::to_vec(&json!({"method":"resolve_handoff","params":{
                    "handle":tab.handle,"handoff_id":tab.handoff_id,"resolution":"continue"
                }}))
                .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resolved["ok"], true);
    }

    async fn stop(self) {
        let Self { mut child, stdin, .. } = self;
        drop(stdin);
        assert!(timeout(DEADLINE, child.wait()).await.unwrap().unwrap().success());
    }
}

const AUTOFILL_FORM: &str = r#"
<!doctype html><title>Autofilled address fixture</title>
<form method="post" action="/">
  <label>Street <input id="street-address" name="address" autocomplete="street-address"></label>
  <label>City <input name="city" autocomplete="address-level2"></label>
  <label>State <input name="state" autocomplete="address-level1"></label>
  <label>ZIP <input name="zip" autocomplete="postal-code"></label>
  <label>Country <input name="country" autocomplete="country"></label>
  <button>Submit address</button>
</form>
<script>
 document.forms[0].addEventListener('submit', event => {
    event.preventDefault();
    if (document.querySelector('#street-address').value === '271 Fixture Street') {
      document.querySelector('form').replaceWith('native autofill accepted');
    }
 });
</script>
"#;

#[tokio::test]
async fn credential_submit_autofilled_completes_a_native_chromium_form() {
    let Some(browser) = discover_chromium() else {
        eprintln!("SKIP credential autofill subprocess test: Chromium unavailable");
        return;
    };
    if !Path::new("/usr/bin/python3").is_file()
        || browser
            .file_name()
            .is_some_and(|name| name.to_string_lossy().contains("headless-shell"))
    {
        eprintln!("SKIP credential autofill subprocess test: needs Python and a Chromium build with the native Autofill domain");
        return;
    }
    let root = scratch();
    let executable_path = root.path().join("test-chromium");
    let source = include_str!("../fixtures/native_autofill_relay.py");
    let binary = serde_json::to_string(&browser).unwrap();
    executable(&executable_path, &format!("#!/usr/bin/python3\nBROWSER = {binary}\n{source}"));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let fixture = tokio::spawn(serve_fixture(listener, AUTOFILL_FORM));
    let origin = format!("http://127.0.0.1:{port}");
    let paths = Paths::new(root.path());
    let providers = Providers::create(root.path(), &origin);
    let mut host = BrowserFixture::start(&executable_path, &paths, port, &providers.root).await;
    let tab = host.handoff(&origin).await;

    let inspected = tab.request(&providers, "inspect").output().await.unwrap();
    let forms = report(&inspected);
    assert_eq!(forms["forms"][0]["fields"][0]["autofilled"], true);
    assert!(!String::from_utf8_lossy(&inspected.stdout).contains("271 Fixture Street"));
    let submitted = tab
        .request(&providers, "submit-autofilled")
        .args(["--approval-id", "fixture:native"])
        .output()
        .await
        .unwrap();
    assert_eq!(report(&submitted), json!({"ok":true}));

    host.resume(&tab).await;
    let html = host
        .call("browser.observe", json!({"handle":tab.handle,"request":{"view":"html"}}))
        .await;
    assert!(
        html["structuredContent"]["content"]
            .as_str()
            .unwrap()
            .contains("native autofill accepted")
    );
    assert!(!html.to_string().contains("271 Fixture Street"));
    assert!(!fs::read_to_string(&paths.audit).unwrap().contains("271 Fixture Street"));
    host.stop().await;
    fixture.abort();
}
