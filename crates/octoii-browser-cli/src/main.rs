//! Unified CLI, MCP and Chromium Native Messaging entry points.

mod setup;

use std::{env, error::Error, ffi::OsString, path::PathBuf, process::ExitCode, sync::Arc};

use clap::{Args, Parser, Subcommand, ValueEnum};
use octoii_browser_bridge::{BridgeClient, BridgeDaemon, socket_path};
use octoii_browser_cdp::{HostBackend, HostOptions, UploadPolicy, discover_chromium};
use octoii_browser_core::{
    BrowserAction, BrowserBackend, BrowserError, BrowserHandle, BrowserLocation, HandoffReason, HandoffRequest, ObserveRequest,
    OpenRequest, OriginMode, OriginPattern, OriginPolicy, ProfileMode, Viewport, eval_digest,
};
use octoii_browser_mcp::McpServer;
use serde::Serialize;
use serde_json::json;

type CliResult<T> = Result<T, Box<dyn Error>>;

#[derive(Parser)]
#[command(version, about, name = "octoii-browser")]
struct Cli {
    #[arg(long, global = true)]
    socket: Option<PathBuf>,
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
        /// Reuse a named isolated Host profile.
        #[arg(long)]
        profile: Option<String>,
        /// Authorize an exact BLAKE3 script digest for this Host session.
        #[arg(long = "approve-eval-digest")]
        approved_eval_digests: Vec<String>,
        #[command(flatten)]
        policy: Policy,
    },
    /// Run the Native Messaging host for Chromium.
    NativeHost {
        #[command(flatten)]
        policy: Policy,
    },
    /// Register this binary with a Chromium browser.
    Setup(setup::Setup),
    /// Report Chromium, Native Messaging and bridge status.
    Doctor,
    /// Open a tab in the connected user browser.
    Open {
        url: String,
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
    /// Ask the user to take over a tab, or wait for an existing handoff.
    Handoff {
        handle: String,
        #[arg(long, value_parser = parse_json::<HandoffReason>, default_value = "\"login\"")]
        reason: HandoffReason,
        #[arg(long, default_value = "Please complete this step in your browser.")]
        instructions: String,
        #[arg(long)]
        timeout_secs: Option<u64>,
        #[arg(long)]
        wait: Option<String>,
    },
    /// Close an agent tab or release a lent tab.
    Close { handle: String },
    /// List leased tabs in the connected user browser.
    List,
    /// Print the BLAKE3 digest of an Eval script for approval.
    EvalDigest { script: String },
}

#[derive(Copy, Clone, ValueEnum)]
enum Backend {
    Auto,
    Host,
    User,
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

#[tokio::main]
async fn main() -> ExitCode {
    match run(env::args_os().collect()).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("octoii-browser: {error}");
            ExitCode::FAILURE
        }
    }
}

async fn run(arguments: Vec<OsString>) -> CliResult<()> {
    if let Some(origin) = arguments.get(1).and_then(|arg| arg.to_str())
        && origin.starts_with("chrome-extension://")
    {
        setup::verify_chrome_origin(origin)?;
        let upload_dirs = env::var_os("OCTOII_BROWSER_UPLOAD_DIRS");
        let directories: Vec<_> = upload_dirs.as_ref().into_iter().flat_map(env::split_paths).collect();
        return native_host(None, OriginPolicy::default(), UploadPolicy::new(&directories)?).await;
    }
    let Cli { socket, json, command } = Cli::parse_from(arguments);
    match command {
        Command::Mcp {
            backend,
            profile,
            approved_eval_digests,
            policy,
        } => {
            let (policy, uploads) = policy.resolve()?;
            let options = HostOptions {
                profile: profile.map_or(ProfileMode::Ephemeral, ProfileMode::Named),
                approved_eval_digests: approved_eval_digests.into_iter().collect(),
                uploads,
                ..HostOptions::default()
            };
            mcp(socket, backend, policy, options).await
        }
        Command::NativeHost { policy } => {
            let (policy, uploads) = policy.resolve()?;
            native_host(socket, policy, uploads).await
        }
        Command::Setup(options) => print(setup::register(options)?, json),
        Command::Doctor => doctor(socket, json).await,
        Command::EvalDigest { script } => {
            if json {
                print(serde_json::json!({"approval_digest":eval_digest(&script)}), true)
            } else {
                println!("{}", eval_digest(&script));
                Ok(())
            }
        }
        command => direct(BridgeClient::new(socket_path(socket)?), command, json).await,
    }
}

async fn mcp(socket: Option<PathBuf>, backend: Backend, policy: OriginPolicy, options: HostOptions) -> CliResult<()> {
    let host_settings = options.profile != ProfileMode::Ephemeral
        || !options.approved_eval_digests.is_empty()
        || options.uploads.is_enabled()
        || policy.mode != OriginMode::AllowlistOnly
        || !policy.allowed_origins.is_empty()
        || !policy.allowed_loopback_ports.is_empty()
        || policy.allow_private_network;
    let user = match backend {
        Backend::User => {
            if host_settings {
                return Err(
                    BrowserError::PolicyDenied("configure UserBrowser origin and upload policies on the native host".into()).into(),
                );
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
    if let Some(client) = user {
        McpServer::new(Arc::new(client))
            .serve(tokio::io::stdin(), tokio::io::stdout())
            .await?;
    } else {
        let host = Arc::new(HostBackend::new(policy, options)?);
        let served = McpServer::new(host.clone()).serve(tokio::io::stdin(), tokio::io::stdout()).await;
        host.shutdown().await;
        served?;
    }
    Ok(())
}

async fn native_host(socket: Option<PathBuf>, policy: OriginPolicy, uploads: UploadPolicy) -> CliResult<()> {
    let socket = socket_path(socket)?;
    BridgeDaemon::bind(&socket, policy, uploads)?
        .serve(tokio::io::stdin(), tokio::io::stdout())
        .await?;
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
    print(
        serde_json::json!({"chromium":discover_chromium(),"manifests":setup::status(),"bridge":bridge}),
        json,
    )
}

async fn direct(backend: BridgeClient, command: Command, json: bool) -> CliResult<()> {
    match command {
        Command::Open {
            url,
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
                owner_session: None,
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
            handle,
            reason,
            instructions,
            timeout_secs,
            wait,
        } => {
            if let Some(handoff_id) = wait {
                let handle = parse_json::<BrowserHandle>(&handle)?;
                print(backend.wait_handoff(&handle, &handoff_id).await?, json)
            } else {
                let handle = lookup(&backend, &handle).await?;
                let request = HandoffRequest {
                    reason,
                    instructions,
                    timeout_secs,
                };
                print(backend.request_handoff(&handle, request).await?, json)
            }
        }
        Command::Close { handle } => {
            let handle = lookup(&backend, &handle).await?;
            backend.close(&handle).await?;
            print(json!({"closed":true}), json)
        }
        Command::List => print(backend.list(None).await?, json),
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
