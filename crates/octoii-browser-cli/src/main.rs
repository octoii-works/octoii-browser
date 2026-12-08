//! Unified CLI, MCP and Chromium Native Messaging entry points.

mod browser_install;
mod credential;
mod setup;
mod trusted;

use std::{
    env,
    error::Error,
    ffi::OsString,
    fs::OpenOptions,
    future::pending,
    io::{self, Read as _},
    os::{
        fd::{FromRawFd, OwnedFd, RawFd},
        unix::fs::OpenOptionsExt,
    },
    path::{Path, PathBuf},
    process::ExitCode,
    sync::Arc,
};

use clap::{Args, Parser, Subcommand, ValueEnum};
use octoii_browser_bridge::{AuditFanout, BridgeClient, BridgeDaemon, ControlServer, JsonlAuditSink, socket_path};
use octoii_browser_cdp::{ChromiumSandbox, HostBackend, HostOptions, UploadPolicy, discover_chromium};
use octoii_browser_core::{
    AuditSink, BrowserAction, BrowserBackend, BrowserError, BrowserHandle, BrowserLocation, HandoffReason, HandoffRequest, ObserveRequest,
    OpenRequest, OriginMode, OriginPattern, OriginPolicy, PasskeyVaultMode, ProfileMode, Viewport, eval_digest,
};
use octoii_browser_mcp::{McpOptions, McpServer, ScreenshotPolicy};
use serde::Serialize;
use serde_json::json;

type CliResult<T> = Result<T, Box<dyn Error>>;

#[derive(Parser)]
#[command(version, about, name = "octoii-browser")]
struct Cli {
    #[arg(long, global = true)]
    socket: Option<PathBuf>,
    /// Authenticated out-of-band Host control socket.
    #[arg(long, global = true)]
    control_socket: Option<PathBuf>,
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Serve browser tools over MCP stdio.
    Mcp {
        #[arg(long, value_enum, default_value_t = Backend::Auto)]
        backend: Backend,
        /// Inherit a connected same-UID Unix stream for Host control.
        #[arg(long, conflicts_with = "control_socket")]
        control_fd: Option<RawFd>,
        /// Host passkey provider: platform, external, or none.
        #[arg(long, value_parser = passkey_vault_mode)]
        passkey_vault: Option<PasskeyVaultMode>,
        /// Host Chromium isolation: internal (default) or an operator-owned external sandbox.
        #[arg(long, value_parser = chromium_sandbox_mode)]
        chromium_sandbox: Option<ChromiumSandbox>,
        /// Use an explicit absolute Chromium or chrome-headless-shell binary on Host.
        #[arg(long)]
        browser_bin: Option<PathBuf>,
        /// Reuse a named isolated Host profile.
        #[arg(long)]
        profile: Option<String>,
        /// Authorize an exact BLAKE3 script digest for this Host session.
        #[arg(long = "approve-eval-digest")]
        approved_eval_digests: Vec<String>,
        /// Approve the digest of a UTF-8 script file for Host Eval.
        #[arg(long = "approve-eval-file")]
        approved_eval_files: Vec<PathBuf>,
        /// Private directory for downloads made by Host.
        #[arg(long)]
        download_dir: Option<PathBuf>,
        #[arg(long, default_value_t = 8, value_parser = tab_limit)]
        max_tabs_per_session: usize,
        /// Allow macOS Chromium to create APFS code-sign app clones (disabled by default for Host).
        #[arg(long)]
        allow_mac_code_sign_clone: bool,
        #[command(flatten)]
        mcp: Box<McpArgs>,
        #[command(flatten)]
        policy: Policy,
    },
    /// Run the Native Messaging host for Chromium.
    NativeHost {
        #[arg(long)]
        audit_log: Option<PathBuf>,
        #[arg(long, default_value_t = 8, value_parser = tab_limit)]
        max_tabs_per_session: usize,
        #[command(flatten)]
        policy: Policy,
    },
    /// Register this binary with a Chromium browser.
    Setup(setup::Setup),
    /// Install an official Chrome for Testing binary.
    InstallBrowser(browser_install::InstallBrowser),
    /// Inspect forms and perform approved fills from a trusted operator process.
    #[command(subcommand)]
    Credential(Box<credential::CredentialCommand>),
    /// Report Chromium, Native Messaging and bridge status.
    Doctor,
    /// Open a tab in the connected user browser.
    Open {
        url: String,
        #[arg(long)]
        owner_session: Option<String>,
        #[arg(long)]
        label: Option<String>,
        #[arg(long)]
        idle_ttl_secs: Option<u64>,
        #[arg(long, value_parser = parse_json::<Viewport>)]
        viewport: Option<Viewport>,
    },
    /// Read a tab in the connected user browser.
    Observe {
        handle: String,
        #[arg(long, value_parser = parse_json::<ObserveRequest>)]
        request: Option<ObserveRequest>,
    },
    /// Apply a JSON action to a tab in the connected user browser.
    Act {
        handle: String,
        #[arg(value_parser = parse_json::<BrowserAction>)]
        action: BrowserAction,
    },
    /// Begin or wait for a handoff, or submit a trusted operation.
    Handoff {
        #[command(subcommand)]
        command: HandoffCommand,
    },
    /// Manage agent-specific credentials through the trusted Host socket.
    Passkey {
        #[command(subcommand)]
        command: PasskeyCommand,
    },
    /// Close an agent tab or release a lent tab.
    Close { handle: String },
    /// List leased tabs in the connected user browser.
    List {
        #[arg(long)]
        owner_session: Option<String>,
    },
    /// Print the BLAKE3 digest of an Eval script for approval.
    EvalDigest { script: String },
}

#[derive(Subcommand)]
enum HandoffCommand {
    Begin {
        handle: String,
        #[arg(long,value_parser=parse_json::<HandoffReason>,default_value="\"login\"")]
        reason: HandoffReason,
        #[arg(long, default_value = "Please complete this step in your browser.")]
        instructions: String,
        #[arg(long)]
        timeout_secs: Option<u64>,
    },
    Wait {
        handle: String,
        handoff_id: String,
    },
    /// Read a JSON `SecretFillRequest` from stdin on a trusted control connection.
    SecretFill,
}

#[derive(Subcommand)]
enum PasskeyCommand {
    List,
    Revoke { credential_id: String },
}

#[derive(Copy, Clone, ValueEnum)]
enum Backend {
    Auto,
    Host,
    User,
}

#[derive(Copy, Clone, ValueEnum)]
enum ScreenshotStorage {
    FileOnly,
    PreferFile,
}

#[derive(Args)]
struct McpArgs {
    /// Store screenshots by digest in a private directory.
    #[arg(long)]
    artifact_dir: Option<PathBuf>,
    #[arg(long, value_enum, requires = "artifact_dir")]
    screenshot_policy: Option<ScreenshotStorage>,
    /// Maximum size of an MCP JSON-RPC response line in bytes.
    #[arg(long, default_value_t = 131_072)]
    max_response_bytes: usize,
    #[arg(long)]
    owner_session: Option<String>,
    /// Durable idempotency receipts for open and act.
    #[arg(long)]
    idempotency_store: Option<PathBuf>,
    /// Private JSONL audit log.
    #[arg(long)]
    audit_log: Option<PathBuf>,
}

impl McpArgs {
    fn resolve(self) -> CliResult<(McpOptions, Arc<AuditFanout>)> {
        let file = self
            .audit_log
            .map(JsonlAuditSink::open)
            .transpose()?
            .map(|sink| Arc::new(sink) as Arc<dyn AuditSink>);
        let audit = Arc::new(AuditFanout::new(file));
        let screenshot_policy = self.screenshot_policy.map(|policy| match policy {
            ScreenshotStorage::FileOnly => ScreenshotPolicy::FileOnly,
            ScreenshotStorage::PreferFile => ScreenshotPolicy::PreferFile,
        });
        let options = McpOptions {
            artifact_dir: self.artifact_dir,
            screenshot_policy,
            max_response_bytes: self.max_response_bytes,
            owner_session: self.owner_session,
            idempotency_store: self.idempotency_store,
            audit_sink: audit.clone(),
        };
        Ok((options, audit))
    }
}

fn passkey_vault_mode(value: &str) -> Result<PasskeyVaultMode, &'static str> {
    match value {
        "platform" => Ok(PasskeyVaultMode::Platform),
        "external" => Ok(PasskeyVaultMode::External),
        "none" => Ok(PasskeyVaultMode::None),
        _ => Err("expected platform, external, or none"),
    }
}

fn chromium_sandbox_mode(value: &str) -> Result<ChromiumSandbox, &'static str> {
    match value {
        "internal" => Ok(ChromiumSandbox::Internal),
        "external" => Ok(ChromiumSandbox::External),
        _ => Err("expected internal or external"),
    }
}

fn tab_limit(raw: &str) -> Result<usize, String> {
    raw.parse::<usize>()
        .ok()
        .filter(|limit| (1..=32).contains(limit))
        .ok_or_else(|| "tab quota must be between 1 and 32".into())
}

fn approved_file_digest(path: &Path) -> CliResult<String> {
    const MAX_SCRIPT: u64 = 256 * 1024;
    let open = OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK).open(path);
    let file = open.map_err(|error| io::Error::new(error.kind(), "could not open approved Eval file"))?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() > MAX_SCRIPT {
        return Err(BrowserError::PolicyDenied("approved Eval file must be a regular file of at most 256 KiB".into()).into());
    }
    let mut bytes = Vec::new();
    file.take(MAX_SCRIPT + 1).read_to_end(&mut bytes)?;
    if u64::try_from(bytes.len())? > MAX_SCRIPT {
        return Err(BrowserError::PayloadTooLarge.into());
    }
    let script = std::str::from_utf8(&bytes).map_err(|_| BrowserError::PolicyDenied("approved Eval file is not UTF-8".into()))?;
    Ok(eval_digest(script))
}

#[derive(Args, Default)]
struct Policy {
    #[arg(long = "allow-origin")]
    origins: Vec<OriginPattern>,
    #[arg(long = "allow-loopback-port", value_parser = clap::value_parser!(u16).range(1..))]
    loopback_ports: Vec<u16>,
    #[arg(long)]
    allow_public_internet: bool,
    /// Permit RFC1918 and IPv6 ULA addresses under the configured origin policy.
    #[arg(long)]
    allow_private_network: bool,
    /// Permit uploads from this directory. Repeat to approve more than one.
    #[arg(long = "allow-upload-dir")]
    upload_dirs: Vec<PathBuf>,
}

impl Policy {
    fn resolve(self) -> Result<(OriginPolicy, UploadPolicy), BrowserError> {
        let uploads = UploadPolicy::new(&self.upload_dirs)?;
        let origin = OriginPolicy {
            mode: if self.allow_public_internet {
                OriginMode::PublicInternet
            } else {
                OriginMode::AllowlistOnly
            },
            allowed_origins: self.origins,
            allowed_loopback_ports: self.loopback_ports.into_iter().collect(),
            allow_private_network: self.allow_private_network,
            ..OriginPolicy::default()
        };
        Ok((origin, uploads))
    }
}

fn main() -> ExitCode {
    match run(env::args_os().collect()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("octoii-browser: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run(arguments: Vec<OsString>) -> CliResult<()> {
    if let Some(origin) = arguments.get(1).and_then(|arg| arg.to_str())
        && origin.starts_with("chrome-extension://")
    {
        setup::verify_chrome_origin(origin)?;
        let upload_dirs = env::var_os("OCTOII_BROWSER_UPLOAD_DIRS");
        let directories: Vec<_> = upload_dirs.as_ref().into_iter().flat_map(env::split_paths).collect();
        let audit_log = env::var_os("OCTOII_BROWSER_AUDIT_LOG").map(PathBuf::from);
        return run_async(native_host(
            None,
            OriginPolicy::default(),
            UploadPolicy::new(&directories)?,
            8,
            audit_log,
        ));
    }
    let cli = Cli::parse_from(arguments);
    let control_fd = match &cli.command {
        Command::Mcp { control_fd: Some(_), .. } if cli.control_socket.is_some() => {
            return Err(BrowserError::PolicyDenied("--control-fd cannot be used with --control-socket".into()).into());
        }
        Command::Mcp {
            backend: Backend::User,
            control_fd: Some(_),
            ..
        } => {
            return Err(BrowserError::PolicyDenied("--control-fd requires Host MCP".into()).into());
        }
        Command::Mcp { control_fd: Some(fd), .. } => Some(take_inherited_fd(*fd)?),
        _ => None,
    };
    run_async(run_command(cli, control_fd))
}

fn take_inherited_fd(fd: RawFd) -> Result<OwnedFd, BrowserError> {
    // SAFETY: Before runtime startup, fd >= 3 is either an inherited descriptor
    // or closed. Check before claiming ownership. The bridge sets FD_CLOEXEC
    // during validation, before any child can be spawned.
    if fd < 3 || unsafe { libc::fcntl(fd, libc::F_GETFD) } == -1 {
        return Err(BrowserError::PolicyDenied(
            "--control-fd must name an open inherited descriptor above stderr".into(),
        ));
    }
    // SAFETY: The launcher transferred this live descriptor to the CLI.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn run_async(future: impl Future<Output = CliResult<()>>) -> CliResult<()> {
    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    let outcome = runtime.block_on(future);
    runtime.shutdown_timeout(std::time::Duration::from_millis(100));
    outcome
}

async fn run_command(cli: Cli, inherited: Option<OwnedFd>) -> CliResult<()> {
    let Cli {
        socket,
        control_socket,
        json,
        command,
    } = cli;
    match command {
        Command::Mcp {
            backend,
            passkey_vault,
            chromium_sandbox,
            browser_bin,
            profile,
            approved_eval_digests,
            approved_eval_files,
            download_dir,
            max_tabs_per_session,
            allow_mac_code_sign_clone,
            mcp: rpc,
            policy,
            ..
        } => {
            let control = match inherited {
                Some(fd) => Some(McpControl::Inherited(ControlServer::from_fd(fd)?)),
                None => control_socket.map(McpControl::Path),
            };
            let (policy, uploads) = policy.resolve()?;
            let mut approved_eval_digests: std::collections::BTreeSet<_> = approved_eval_digests.into_iter().collect();
            for path in approved_eval_files {
                approved_eval_digests.insert(approved_file_digest(&path)?);
            }
            let options = HostOptions {
                browser_binary: browser_bin,
                profile: profile.map_or(ProfileMode::Ephemeral, ProfileMode::Named),
                approved_eval_digests,
                download_directory: download_dir,
                max_tabs_per_session,
                allow_mac_code_sign_clone,
                uploads,
                ..HostOptions::default()
            };
            let host = HostConfig {
                options,
                passkey_vault,
                chromium_sandbox,
            };
            mcp(socket, control, backend, policy, host, *rpc).await
        }
        Command::NativeHost {
            policy,
            max_tabs_per_session,
            audit_log,
        } => {
            let (policy, uploads) = policy.resolve()?;
            native_host(socket, policy, uploads, max_tabs_per_session, audit_log).await
        }
        Command::Setup(options) => print(setup::register(options)?, json),
        Command::InstallBrowser(options) => print(browser_install::install(options).await?, json),
        Command::Credential(command) => print(credential::run(*command, socket).await?, json),
        Command::Doctor => doctor(socket, json).await,
        Command::EvalDigest { script } => {
            if json {
                print(serde_json::json!({"approval_digest":eval_digest(&script)}), true)
            } else {
                println!("{}", eval_digest(&script));
                Ok(())
            }
        }
        Command::Handoff {
            command: HandoffCommand::SecretFill,
        } => trusted::fill_from_stdin(socket_path(control_socket.or(socket))?).await,
        Command::Passkey { command } => {
            let path =
                control_socket.ok_or_else(|| BrowserError::BackendUnavailable("passkey management requires --control-socket".into()))?;
            let body = match command {
                PasskeyCommand::List => json!({"method":"passkey_list"}),
                PasskeyCommand::Revoke { credential_id } => json!({"method":"passkey_revoke","params":{"credential_id":credential_id}}),
            };
            let result = octoii_browser_bridge::ControlClient::new(path)
                .request(&serde_json::to_vec(&body)?)
                .await?;
            if result["ok"] == true {
                print(&result["result"], json)
            } else {
                Err(BrowserError::Protocol("passkey management request rejected".into()).into())
            }
        }
        command => direct(BridgeClient::new(socket_path(socket)?), command, json).await,
    }
}

enum McpControl {
    Path(PathBuf),
    Inherited(ControlServer),
}

struct HostConfig {
    options: HostOptions,
    passkey_vault: Option<PasskeyVaultMode>,
    chromium_sandbox: Option<ChromiumSandbox>,
}

async fn mcp(
    socket: Option<PathBuf>,
    control: Option<McpControl>,
    backend: Backend,
    policy: OriginPolicy,
    host: HostConfig,
    rpc: McpArgs,
) -> CliResult<()> {
    let HostConfig {
        mut options,
        passkey_vault,
        chromium_sandbox,
    } = host;
    let host_settings = options.profile != ProfileMode::Ephemeral
        || !options.approved_eval_digests.is_empty()
        || options.uploads.is_enabled()
        || options.download_directory.is_some()
        || options.max_tabs_per_session != HostOptions::default().max_tabs_per_session
        || options.allow_mac_code_sign_clone
        || options.browser_binary.is_some()
        || passkey_vault.is_some()
        || chromium_sandbox.is_some()
        || matches!(control, Some(McpControl::Inherited(_)))
        || policy.mode != OriginMode::AllowlistOnly
        || !policy.allowed_origins.is_empty()
        || !policy.allowed_loopback_ports.is_empty()
        || policy.allow_private_network;
    let user = match backend {
        Backend::User => {
            if host_settings {
                return Err(BrowserError::PolicyDenied(
                    "Host settings require the Host backend. Configure UserBrowser policies on the native host".into(),
                )
                .into());
            }
            Some(BridgeClient::new(socket_path(socket)?))
        }
        Backend::Auto if !host_settings => {
            let client = socket_path(socket).ok().map(BridgeClient::new);
            match client {
                Some(client) if client.ready().await.is_ok() => Some(client),
                _ => None,
            }
        }
        Backend::Host | Backend::Auto => None,
    };
    let (rpc, audit) = rpc.resolve()?;
    if let Some(client) = user {
        if matches!(&control, Some(McpControl::Path(path)) if path != client.path()) {
            return Err(BrowserError::PolicyDenied("use the UserBrowser native host socket for trusted control".into()).into());
        }
        McpServer::new(Arc::new(client), rpc)?
            .serve(tokio::io::stdin(), tokio::io::stdout())
            .await?;
    } else {
        options.chromium_sandbox = chromium_sandbox.unwrap_or_default();
        let host = Arc::new(HostBackend::new(policy, options)?.with_audit_sink(rpc.audit_sink.clone()));
        let protocol = McpServer::new(host.clone(), rpc)?;
        serve_host(protocol, host, control, passkey_vault.unwrap_or_default(), audit).await?;
    }
    Ok(())
}

async fn serve_host(
    protocol: McpServer,
    host: Arc<HostBackend>,
    control: Option<McpControl>,
    passkey_vault: PasskeyVaultMode,
    audit: Arc<AuditFanout>,
) -> CliResult<()> {
    let (stdin, eof) = trusted::ObservedStdin::new();
    let (server, eof) = match control {
        Some(McpControl::Inherited(server)) => (Some(server), Some(eof)),
        Some(McpControl::Path(path)) => (Some(ControlServer::bind(&path)?), None),
        None => (None, None),
    };
    let stdin_closed = async {
        if let Some(eof) = eof {
            let _ = eof.await;
        } else {
            pending::<()>().await;
        }
    };
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let run_mcp = async {
        tokio::select! {
            result = protocol.serve(stdin, tokio::io::stdout()) => result,
            () = stdin_closed => Ok(()),
            _ = terminate.recv() => Ok(()),
        }
    };
    if let Some(server) = server {
        server
            .serve(Arc::new(trusted::HostControl::new(host, passkey_vault, audit)), run_mcp)
            .await?
            .transpose()?;
    } else {
        let result = run_mcp.await;
        host.shutdown().await;
        result?;
    }
    Ok(())
}

async fn native_host(
    socket: Option<PathBuf>,
    policy: OriginPolicy,
    uploads: UploadPolicy,
    max_tabs_per_session: usize,
    audit_log: Option<PathBuf>,
) -> CliResult<()> {
    let socket = socket_path(socket)?;
    let mut daemon = BridgeDaemon::bind(&socket, policy, uploads, max_tabs_per_session)?;
    if let Some(path) = audit_log {
        daemon = daemon.with_audit_sink(Arc::new(JsonlAuditSink::open(path)?));
    }
    daemon.serve(tokio::io::stdin(), tokio::io::stdout()).await?;
    Ok(())
}

async fn doctor(socket: Option<PathBuf>, json: bool) -> CliResult<()> {
    let bridge = match socket_path(socket) {
        Ok(path) => {
            let client = BridgeClient::new(path);
            let error = client.ready().await.err();
            serde_json::json!({
                "path":client.path(),"ready":error.is_none(),"error":error,
            })
        }
        Err(error) => serde_json::json!({"path":null,"ready":false,"error":error}),
    };
    let chromium = discover_chromium();
    let mut report = json!({"chromium":chromium,"manifests":setup::status(),"bridge":bridge});
    if chromium.is_none() {
        report["install_hint"] = json!("octoii-browser install-browser");
    }
    print(report, json)
}

async fn direct(backend: BridgeClient, command: Command, json: bool) -> CliResult<()> {
    match command {
        Command::Open {
            url,
            owner_session,
            label,
            idle_ttl_secs,
            viewport,
        } => {
            let request = OpenRequest {
                url,
                location: BrowserLocation::UserBrowser,
                viewport,
                label,
                idle_ttl_secs,
                owner_session,
            };
            print(backend.open(request).await?, json)
        }
        Command::Observe { handle, request } => {
            let handle = lookup(&backend, &handle).await?;
            print(backend.observe(&handle, request.unwrap_or_default()).await?, json)
        }
        Command::Act { handle, action } => {
            let handle = lookup(&backend, &handle).await?;
            print(backend.act(&handle, action).await?, json)
        }
        Command::Handoff {
            command:
                HandoffCommand::Begin {
                    handle,
                    reason,
                    instructions,
                    timeout_secs,
                },
        } => {
            let handle = lookup(&backend, &handle).await?;
            let request = HandoffRequest {
                reason,
                instructions,
                timeout_secs,
            };
            print(backend.request_handoff(&handle, request).await?, json)
        }
        Command::Handoff {
            command: HandoffCommand::Wait { handle, handoff_id },
        } => {
            let handle = parse_json::<BrowserHandle>(&handle)?;
            print(backend.wait_handoff(&handle, &handoff_id).await?, json)
        }
        Command::Close { handle } => {
            let handle = lookup(&backend, &handle).await?;
            backend.close(&handle).await?;
            print(json!({"closed":true}), json)
        }
        Command::List { owner_session } => print(backend.list(owner_session.as_deref()).await?, json),
        _ => unreachable!("standalone commands are handled before direct tab requests"),
    }
}

async fn lookup(backend: &BridgeClient, id: &str) -> Result<BrowserHandle, BrowserError> {
    if id.starts_with('{') {
        return parse_json(id).map_err(|_| BrowserError::HandleNotFound);
    }
    backend
        .list(None)
        .await?
        .into_iter()
        .find(|handle| handle.id == id)
        .ok_or(BrowserError::TabNotLeased)
}

fn parse_json<T: serde::de::DeserializeOwned>(raw: &str) -> Result<T, String> {
    serde_json::from_str(raw).map_err(|error| format!("invalid JSON at line {}, column {}", error.line(), error.column()))
}

fn print(value: impl Serialize, compact: bool) -> CliResult<()> {
    let output = if compact {
        serde_json::to_string(&value)?
    } else {
        serde_json::to_string_pretty(&value)?
    };
    println!("{output}");
    Ok(())
}
