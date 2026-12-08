mod one_password;

use std::{
    env, fs, io,
    os::unix::fs::PermissionsExt as _,
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};

use octoii_browser_core::{
    AuditOrigin, BoxFuture, BrowserError, CredentialKind, CredentialProvider, CredentialQuery, CredentialSummary, ResolvedCredential,
    Sanitizer, SecretText,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    process::{ChildStdin, ChildStdout, Command},
    time::timeout,
};
use zeroize::Zeroizing;

use super::ProviderKind;
use one_password::OnePassword;

const MAX_BYTES: usize = 256 * 1024;
const PROCESS_TIMEOUT: Duration = Duration::from_secs(30);
const SUMMARY_TEXT_BYTES: usize = 128;

pub(super) fn build(kind: ProviderKind, binary: Option<&Path>) -> Result<Box<dyn CredentialProvider>, BrowserError> {
    match (kind, binary) {
        (ProviderKind::OnePassword, None) => Ok(Box::new(OnePassword::new())),
        (ProviderKind::OnePassword, Some(_)) => Err(BrowserError::Protocol("--provider-bin is only valid for command".into())),
        (ProviderKind::Command, Some(binary))
            if binary.is_absolute() && fs::metadata(binary).is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0) =>
        {
            Ok(Box::new(CommandProvider(binary.to_owned())))
        }
        (ProviderKind::Command, _) => Err(BrowserError::Protocol(
            "command requires an absolute executable --provider-bin".into(),
        )),
    }
}

struct CommandProvider(PathBuf);

#[derive(Serialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum CommandRequest<'a> {
    List {
        query: &'a CredentialQuery,
    },
    Resolve {
        origin: &'a AuditOrigin,
        item_id: &'a str,
        approval_id: &'a str,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CommandList {
    items: Vec<CommandSummary>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CommandSummary {
    provider_id: String,
    item_id: String,
    title: SecretText,
    username_hint: Option<SecretText>,
    kinds: Vec<CredentialKind>,
}

impl CommandSummary {
    fn into_summary(self) -> Result<CredentialSummary, BrowserError> {
        if !valid_identifier(&self.provider_id) || !valid_identifier(&self.item_id) {
            return Err(invalid_response());
        }
        Ok(CredentialSummary {
            provider_id: self.provider_id,
            item_id: self.item_id,
            title: sanitize_summary_text(self.title.expose_secret()),
            username_hint: self.username_hint.and_then(|hint| account_hint(hint.expose_secret())),
            kinds: self.kinds,
        })
    }
}

impl CommandProvider {
    async fn request<T: DeserializeOwned>(&self, request: CommandRequest<'_>) -> Result<T, BrowserError> {
        let input = encode_request(&request)?;
        let output = run(Command::new(&self.0), None, Some(&input), PROCESS_TIMEOUT).await?;
        parse(&output)
    }
}

impl CredentialProvider for CommandProvider {
    fn provider_id(&self) -> &'static str {
        "command"
    }

    fn list_matches<'a>(&'a self, query: &'a CredentialQuery) -> BoxFuture<'a, Result<Vec<CredentialSummary>, BrowserError>> {
        Box::pin(async move {
            let response: CommandList = self.request(CommandRequest::List { query }).await?;
            response.items.into_iter().map(CommandSummary::into_summary).collect()
        })
    }

    fn resolve<'a>(
        &'a self,
        origin: &'a AuditOrigin,
        item_id: &'a str,
        approval_id: &'a str,
    ) -> BoxFuture<'a, Result<ResolvedCredential, BrowserError>> {
        Box::pin(async move {
            self.request(CommandRequest::Resolve {
                origin,
                item_id,
                approval_id,
            })
            .await
        })
    }
}

fn valid_identifier(text: &str) -> bool {
    !text.trim().is_empty() && !text.chars().any(unsafe_display_char)
}

fn unsafe_display_char(ch: char) -> bool {
    ch.is_control() || matches!(ch, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

fn sanitize_summary_text(raw: &str) -> String {
    let mut text = Sanitizer::sanitize_text(raw, SUMMARY_TEXT_BYTES).0;
    text.retain(|ch| !unsafe_display_char(ch));
    text
}

fn account_hint(text: &str) -> Option<String> {
    text.trim()
        .chars()
        .next()
        .filter(char::is_ascii_alphanumeric)
        .map(|initial| format!("{initial}***"))
}

fn invalid_response() -> BrowserError {
    BrowserError::Protocol("invalid credential provider response".into())
}

fn parse<T: DeserializeOwned>(output: &[u8]) -> Result<T, BrowserError> {
    serde_json::from_slice(output).map_err(|_| invalid_response())
}

fn encode_request(request: &CommandRequest<'_>) -> Result<Zeroizing<Vec<u8>>, BrowserError> {
    let mut input = Zeroizing::new(vec![0; MAX_BYTES]);
    let mut remaining = input.as_mut_slice();
    if let Err(error) = serde_json::to_writer(&mut remaining, request) {
        return Err(if error.is_io() {
            BrowserError::PayloadTooLarge
        } else {
            BrowserError::Protocol("cannot encode credential provider request".into())
        });
    }
    let written = MAX_BYTES - remaining.len();
    input.truncate(written);
    Ok(input)
}

const BASE_ENVIRONMENT: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "TMPDIR",
    "XDG_CONFIG_HOME",
    "XDG_RUNTIME_DIR",
    "DBUS_SESSION_BUS_ADDRESS",
    "DISPLAY",
    "WAYLAND_DISPLAY",
];

fn filtered_environment<'a>(
    extra: Option<&'a [&'a str]>,
    mut lookup: impl FnMut(&str) -> Option<std::ffi::OsString>,
) -> Vec<(&'a str, std::ffi::OsString)> {
    BASE_ENVIRONMENT
        .iter()
        .chain(extra.into_iter().flatten())
        .filter_map(|&key| lookup(key).map(|value| (key, value)))
        .collect()
}

async fn run(
    mut command: Command,
    extra_env: Option<&[&str]>,
    input: Option<&[u8]>,
    deadline: Duration,
) -> Result<Zeroizing<Vec<u8>>, BrowserError> {
    // Pass only OS paths, desktop session settings, and explicit provider-scoped auth variables.
    command
        .env_clear()
        .envs(filtered_environment(extra_env, |key| env::var_os(key)))
        .stdin(if input.is_some() { Stdio::piped() } else { Stdio::null() })
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);

    timeout(deadline, async {
        let mut child = command
            .spawn()
            .map_err(|_| BrowserError::BackendUnavailable("could not start credential provider".into()))?;
        let stdout = child.stdout.take().ok_or_else(provider_io_error)?;
        let (output, ()) = tokio::try_join!(read_output(stdout), write_input(child.stdin.take(), input))?;
        if !child.wait().await.map_err(|_| provider_io_error())?.success() {
            return Err(BrowserError::BackendUnavailable("credential provider command failed".into()));
        }
        Ok(output)
    })
    .await
    .map_err(|_| BrowserError::Timeout)?
}

async fn write_input(stdin: Option<ChildStdin>, input: Option<&[u8]>) -> Result<(), BrowserError> {
    if let Some(input) = input {
        let mut stdin = stdin.ok_or_else(provider_io_error)?;
        stdin.write_all(input).await.map_err(|_| provider_io_error())?;
    }
    Ok(())
}

async fn read_output(mut stdout: ChildStdout) -> Result<Zeroizing<Vec<u8>>, BrowserError> {
    let mut output = Zeroizing::new(vec![0; MAX_BYTES]);
    let mut written = 0;
    while written < MAX_BYTES {
        match stdout.read(&mut output[written..]).await {
            Ok(0) => break,
            Ok(read) => written += read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return Err(provider_io_error()),
        }
    }
    if written == MAX_BYTES {
        let mut extra = Zeroizing::new([0_u8]);
        if stdout.read(extra.as_mut()).await.map_err(|_| provider_io_error())? != 0 {
            return Err(BrowserError::PayloadTooLarge);
        }
    }
    output.truncate(written);
    Ok(output)
}

fn provider_io_error() -> BrowserError {
    BrowserError::Io("credential provider pipe failed".into())
}

#[cfg(test)]
mod tests;
