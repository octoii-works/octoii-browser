use std::{fs::Permissions, path::PathBuf};

use octoii_browser_core::{CredentialFieldValue, FormKind};
use tempfile::TempDir;

use super::*;

fn executable(dir: &TempDir, body: &str) -> PathBuf {
    let path = dir.path().join("provider");
    fs::write(&path, format!("#!/bin/sh\nset -eu\n{body}\n")).unwrap();
    fs::set_permissions(&path, Permissions::from_mode(0o700)).unwrap();
    path
}

fn query() -> CredentialQuery {
    CredentialQuery {
        origin: AuditOrigin::from_url("https://example.test").unwrap(),
        form_kind: FormKind::Login,
        autocomplete_tokens: vec!["username".into()],
    }
}

fn form_fields(credential: ResolvedCredential) -> Vec<CredentialFieldValue> {
    let ResolvedCredential::FormFields { fields } = credential else {
        panic!("expected form fields");
    };
    fields
}

#[test]
fn validates_explicit_command_binary() {
    let dir = TempDir::new().unwrap();
    let binary = executable(&dir, "exit 0");
    assert!(build(ProviderKind::OnePassword, None).is_ok());
    assert!(build(ProviderKind::OnePassword, Some(&binary)).is_err());
    assert!(build(ProviderKind::Command, None).is_err());
    assert!(build(ProviderKind::Command, Some(dir.path())).is_err());
    assert!(build(ProviderKind::Command, Some(Path::new("relative"))).is_err());
    assert!(build(ProviderKind::Command, Some(&binary)).is_ok());
    fs::set_permissions(&binary, Permissions::from_mode(0o600)).unwrap();
    assert!(build(ProviderKind::Command, Some(&binary)).is_err());
}

#[tokio::test]
async fn command_uses_the_stdin_protocol_and_sanitizes_metadata() {
    let dir = TempDir::new().unwrap();
    let script = r#"
test "$#" -eq 0
case "$(/bin/cat)" in
    '{"op":"list","query":{"origin":"https://example.test","form_kind":"login","autocomplete_tokens":["username"]}}')
        /bin/cat <<'JSON'
{"items":[{"provider_id":"mock","item_id":"item-1","title":"Authorization: Bearer title-canary","username_hint":"https://user:hint-canary@example.test/\u202e","kinds":["password"]}]}
JSON
        ;;
    '{"op":"resolve","origin":"https://example.test","item_id":"item-1","approval_id":"approval-1"}')
        printf '%s' '{"kind":"form_fields","fields":[{"token":"current-password","value":"form-canary"}]}'
        ;;
    *) exit 1 ;;
esac
"#;
    let provider = build(ProviderKind::Command, Some(&executable(&dir, script))).unwrap();
    let query = query();
    let summaries = provider.list_matches(&query).await.unwrap();
    assert_eq!(summaries.len(), 1);
    assert_eq!(summaries[0].item_id, "item-1");
    assert_eq!(summaries[0].provider_id, "mock");
    assert_eq!(summaries[0].title, "[REDACTED]");
    assert!(!summaries[0].username_hint.as_deref().unwrap().contains("hint-canary"));
    assert!(!summaries[0].username_hint.as_deref().unwrap().contains('\u{202e}'));
    let fields = form_fields(provider.resolve(&query.origin, "item-1", "approval-1").await.unwrap());
    assert_eq!(fields[0].token, "current-password");
    assert_eq!(fields[0].value.expose_secret(), "form-canary");
}

#[tokio::test]
async fn command_rejects_invalid_json_with_fixed_errors() {
    let dir = TempDir::new().unwrap();
    for response in [
        r#"{"items":[],"debug":"stdout-canary"}"#,
        r#"{"items":[{"provider_id":"mock","item_id":"item-1","title":"Title","kinds":[],"debug":"stdout-canary"}]}"#,
        r#"{"items":[]} {"debug":"stdout-canary"}"#,
    ] {
        let script = format!("/bin/cat >/dev/null\nprintf '%s' '{response}'\nprintf '%s' 'stderr-canary' >&2");
        let provider = build(ProviderKind::Command, Some(&executable(&dir, &script))).unwrap();
        let error = provider.list_matches(&query()).await.unwrap_err().to_string();
        assert_eq!(error, "browser protocol error: invalid credential provider response");
    }
    let path = executable(
        &dir,
        "/bin/cat >/dev/null\nprintf '%s' '{\"kind\":\"form_fields\",\"fields\":[],\"unexpected\":1}'",
    );
    let provider = build(ProviderKind::Command, Some(&path)).unwrap();
    assert!(matches!(
        provider.resolve(&query().origin, "item", "approval").await,
        Err(BrowserError::Protocol(_))
    ));
}

#[tokio::test]
async fn enforces_subprocess_io_and_time_limits() {
    let dir = TempDir::new().unwrap();
    let request = CommandRequest::Resolve {
        origin: &query().origin,
        item_id: &"x".repeat(MAX_BYTES),
        approval_id: "approval",
    };
    assert!(matches!(encode_request(&request), Err(BrowserError::PayloadTooLarge)));

    let exact = executable(&dir, "/bin/dd if=/dev/zero bs=262144 count=1");
    assert_eq!(
        run(Command::new(exact), None, None, PROCESS_TIMEOUT).await.unwrap().len(),
        MAX_BYTES
    );
    let extra = executable(&dir, "/bin/dd if=/dev/zero bs=262144 count=1\nprintf x");
    assert!(matches!(
        run(Command::new(extra), None, None, PROCESS_TIMEOUT).await,
        Err(BrowserError::PayloadTooLarge)
    ));

    let sleeping = executable(&dir, "exec /bin/sleep 60");
    let input = vec![0_u8; MAX_BYTES];
    assert!(matches!(
        run(Command::new(sleeping), None, Some(&input), Duration::from_millis(50)).await,
        Err(BrowserError::Timeout)
    ));

    let failed = executable(&dir, "printf 'stderr-canary' >&2\nprintf 'stdout-canary'\nexit 1");
    let error = run(Command::new(failed), None, None, PROCESS_TIMEOUT)
        .await
        .unwrap_err()
        .to_string();
    assert_eq!(error, "browser backend unavailable: credential provider command failed");
}

#[tokio::test]
async fn one_password_list_filters_exact_origins_and_uses_safe_metadata() {
    let dir = TempDir::new().unwrap();
    let script = r#"
test "$*" = 'item list --format=json'
/bin/cat <<'JSON'
[
  {"id":"chosen","urls":[{"href":"https://EXAMPLE.TEST:443/a?key=url-canary"}],"category":"LOGIN","title":"Example","additional_information":"alice@example.test"},
  {"id":"password-item","urls":[{"href":"https://example.test"}],"category":"PASSWORD","title":"Authorization: title-canary","additional_information":"password-canary"},
  {"id":"malicious-host","urls":[{"href":"https://evil-example.test/"}],"category":"LOGIN"},
  {"id":"subdomain","urls":[{"href":"https://a.example.test/"}],"category":"LOGIN"},
  {"id":"wrong-port","urls":[{"href":"https://example.test:444/"}],"category":"LOGIN"},
  {"id":"wrong-scheme","urls":[{"href":"http://example.test/"}],"category":"LOGIN"},
  {"id":"userinfo","urls":[{"href":"https://example.test@other.test/"}],"category":"LOGIN"}
]
JSON
"#;
    let provider = OnePassword(executable(&dir, script));
    let items = provider.list_matches(&query()).await.unwrap();
    assert_eq!(items.len(), 2);
    assert_eq!(items[0].item_id, "chosen");
    assert_eq!(items[0].title, "Example");
    assert_eq!(items[0].username_hint.as_deref(), Some("a***"));
    assert_eq!(items[1].item_id, "password-item");
    assert_eq!(items[1].title, "[REDACTED]");
    assert_eq!(items[1].username_hint, None);
}

fn mock_op(dir: &TempDir, metadata: &str, revealed: &str) -> OnePassword {
    OnePassword(executable(
        dir,
        &format!(
            r#"
case "$*" in
    'item list --format=json') printf '%s' '{metadata}' ;;
    'item get chosen --format=json --reveal')
        : > "$0.revealed"
        printf '%s' '{revealed}' ;;
    *) exit 1 ;;
esac
"#,
        ),
    ))
}

#[tokio::test]
async fn one_password_rechecks_item_and_origin_before_returning_fields() {
    const MATCH: &str = r#"[{"id":"chosen","urls":[{"href":"https://example.test"}]}]"#;
    const WRONG_ORIGIN: &str = r#"{"id":"chosen","urls":[{"href":"https://example.test:444"}]}"#;
    const WRONG_ITEM: &str = r#"{"id":"other","urls":[{"href":"https://example.test"}]}"#;
    let query = query();
    for metadata in [format!("[{WRONG_ORIGIN}]"), format!("[{WRONG_ITEM}]"), "[]".into()] {
        let dir = TempDir::new().unwrap();
        let provider = mock_op(&dir, &metadata, "{}");
        assert!(matches!(
            provider.resolve(&query.origin, "chosen", "approval").await,
            Err(BrowserError::OriginOrRpMismatch)
        ));
        assert!(!dir.path().join("provider.revealed").exists());
    }
    for revealed in [WRONG_ORIGIN, WRONG_ITEM] {
        let dir = TempDir::new().unwrap();
        let provider = mock_op(&dir, MATCH, revealed);
        assert!(matches!(
            provider.resolve(&query.origin, "chosen", "approval").await,
            Err(BrowserError::OriginOrRpMismatch)
        ));
        assert!(dir.path().join("provider.revealed").is_file());
    }
}

#[tokio::test]
async fn one_password_uses_generated_totp_and_explicit_field_semantics() {
    let metadata = r#"[{"id":"chosen","urls":[{"href":"https://example.test"}]}]"#;
    let cases = [
        (
            r#"{"id":"chosen","category":"LOGIN","urls":[{"href":"https://example.test"}],"fields":[
              {"id":"username","type":"STRING","purpose":"USERNAME","value":"login-canary"},
              {"id":"password","type":"CONCEALED","purpose":"PASSWORD","value":"password-canary"},
              {"id":"unrelated","type":"CONCEALED","label":"password","value":"unrelated-canary"},
              {"id":"otp1","type":"OTP","value":"otpauth://totp/example?secret=seed-canary","totp":"012345"},
              {"id":"otp2","type":"OTP","value":"123456"},
              {"id":"otp3","type":"OTP","value":"123456","totp":"seed-canary"}
            ]}"#,
            vec![
                ("username", "login-canary"),
                ("current-password", "password-canary"),
                ("one-time-code", "012345"),
            ],
        ),
        (
            r#"{"id":"chosen","category":"IDENTITY","urls":[{"href":"https://example.test"}],"fields":[
              {"id":"firstname","type":"STRING","value":"First"},
              {"id":"lastname","type":"STRING","value":"Last"},
              {"id":"defphone","type":"PHONE","value":"5550101"},
              {"id":"email","type":"EMAIL","value":"identity@example.test"},
              {"id":"address","type":"ADDRESS","value":"Example Street"},
              {"id":"zip","type":"STRING","value":"A1B 2C3"},
              {"id":"country","type":"MENU","value":"CA"}
            ]}"#,
            vec![
                ("given-name", "First"),
                ("family-name", "Last"),
                ("tel", "5550101"),
                ("email", "identity@example.test"),
                ("street-address", "Example Street"),
                ("postal-code", "A1B 2C3"),
                ("country", "CA"),
            ],
        ),
        (
            r#"{"id":"chosen","category":"CREDIT_CARD","urls":[{"href":"https://example.test"}],"fields":[
              {"id":"cardholder","type":"STRING","value":"Card Holder"},
              {"id":"ccnum","type":"CREDIT_CARD_NUMBER","value":"4111111111111111"},
              {"id":"cvv","type":"CONCEALED","value":"123"},
              {"id":"expiry","type":"MONTH_YEAR","value":"2032/04"}
            ]}"#,
            vec![
                ("cc-name", "Card Holder"),
                ("cc-number", "4111111111111111"),
                ("cc-csc", "123"),
                ("cc-exp-year", "2032"),
                ("cc-exp-month", "04"),
            ],
        ),
    ];
    let query = query();
    for (response, expected) in cases {
        let dir = TempDir::new().unwrap();
        let provider = mock_op(&dir, metadata, response);
        let fields = form_fields(provider.resolve(&query.origin, "chosen", "approval").await.unwrap());
        let actual: Vec<_> = fields
            .iter()
            .map(|field| (field.token.as_str(), field.value.expose_secret()))
            .collect();
        assert_eq!(actual, expected);
    }
}

#[test]
fn filtered_environment_forwards_scoped_one_password_vars_only_when_requested() {
    let vars = [
        ("PATH", "/usr/bin"),
        ("OP_SERVICE_ACCOUNT_TOKEN", "ops-canary"),
        ("OP_ACCOUNT", "team.1password.com"),
        ("UNRELATED_SECRET", "must-not-leak"),
    ];
    let lookup = |name: &str| {
        vars.iter()
            .find(|(key, _)| *key == name)
            .map(|(_, value)| std::ffi::OsString::from(value))
    };

    let generic = filtered_environment(None, lookup);
    assert_eq!(generic.len(), 1);
    assert_eq!(generic[0].0, "PATH");

    let op = filtered_environment(Some(one_password::OP_ENVIRONMENT), lookup);
    let keys: Vec<_> = op.iter().map(|(key, _)| *key).collect();
    assert_eq!(keys, vec!["PATH", "OP_ACCOUNT", "OP_SERVICE_ACCOUNT_TOKEN"]);
}
