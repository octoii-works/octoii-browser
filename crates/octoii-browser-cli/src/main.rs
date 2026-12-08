//! Unified CLI, MCP and Chromium Native Messaging entry points.

mod setup;

use std::{env, error::Error, ffi::OsString, path::PathBuf, process::ExitCode, sync::Arc};

use clap::{Args, Parser, Subcommand, ValueEnum};
use octoii_browser_bridge::{BridgeClient, BridgeDaemon, socket_path};
use octoii_browser_cdp::{HostBackend, HostOptions, discover_chromium};
use octoii_browser_core::{
    BrowserAction, BrowserBackend, BrowserError, BrowserHandle, BrowserLocation, HandoffReason, HandoffRequest, ObserveRequest,
    OpenRequest, OriginMode, OriginPattern, OriginPolicy, Viewport, eval_digest,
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
}

impl From<Policy> for OriginPolicy {
    fn from(policy: Policy) -> Self {
        Self {
            mode: if policy.allow_public_internet {
                OriginMode::PublicInternet
            } else {
                OriginMode::AllowlistOnly
            },
            allowed_origins: policy.origins,
            allowed_loopback_ports: policy.loopback_ports.into_iter().collect(),
            ..Self::default()
        }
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
        return native_host(None, OriginPolicy::default()).await;
    }
    let Cli { socket, json, command } = Cli::parse_from(arguments);
    match command {
        Command::Mcp { backend, policy } => mcp(socket, backend, policy.into()).await,
        Command::NativeHost { policy } => native_host(socket, policy.into()).await,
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

async fn mcp(socket: Option<PathBuf>, backend: Backend, policy: OriginPolicy) -> CliResult<()> {
    let selected: Arc<dyn BrowserBackend> = match backend {
        Backend::Host => Arc::new(HostBackend::new(policy, HostOptions::default())?),
        Backend::User => Arc::new(BridgeClient::new(socket_path(socket)?)),
        Backend::Auto => {
            if let Ok(path) = socket_path(socket)
                && let client = BridgeClient::new(path)
                && client.ready().await.is_ok()
            {
                Arc::new(client)
            } else {
                Arc::new(HostBackend::new(policy, HostOptions::default())?)
            }
        }
    };
    McpServer::new(selected).serve(tokio::io::stdin(), tokio::io::stdout()).await?;
    Ok(())
}

async fn native_host(socket: Option<PathBuf>, policy: OriginPolicy) -> CliResult<()> {
    let socket = socket_path(socket)?;
    BridgeDaemon::bind(&socket, policy)?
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
        Command::List => print(backend.list().await?, json),
        _ => unreachable!("standalone commands are handled before direct tab requests"),
    }
}

async fn lookup(backend: &BridgeClient, id: &str) -> Result<BrowserHandle, BrowserError> {
    if id.starts_with('{') {
        return parse_json(id).map_err(|_| BrowserError::HandleNotFound);
    }
    backend
        .list()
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
