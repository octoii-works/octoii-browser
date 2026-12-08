//! MCP JSON-RPC stdio service for a runtime-injected browser backend.

mod catalog;
mod idempotency;
mod observation;
mod private_fs;
mod response;
mod session;

use std::{fmt, io, path::PathBuf, sync::Arc};

use octoii_browser_core::{AuditSink, BrowserBackend, BrowserError, NoopAuditSink, SessionId};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader},
    sync::mpsc,
    task::JoinSet,
};

use crate::{idempotency::IdempotencyStore, observation::Screenshots, response::Budget};

const PROTOCOL: &str = "2025-11-25";
const MAX_REQUEST_BYTES: usize = 1_048_576;
const MAX_RESPONSE_BYTES: usize = 128 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// Controls screenshot delivery when an artifact directory is configured.
pub enum ScreenshotPolicy {
    /// Deliver screenshots as files and reject explicit inline requests.
    FileOnly,
    /// Deliver screenshots as files by default and accept explicit inline requests.
    PreferFile,
}

#[derive(Clone)]
/// Host configuration for a single MCP server.
pub struct McpOptions {
    pub artifact_dir: Option<PathBuf>,
    pub screenshot_policy: Option<ScreenshotPolicy>,
    /// Maximum JSON-RPC frame size, including the ID and trailing newline.
    pub max_response_bytes: usize,
    pub owner_session: Option<String>,
    /// Optional private file for durable open and act receipt metadata.
    pub idempotency_store: Option<PathBuf>,
    pub audit_sink: Arc<dyn AuditSink>,
}

impl Default for McpOptions {
    fn default() -> Self {
        Self {
            artifact_dir: None,
            screenshot_policy: None,
            max_response_bytes: MAX_RESPONSE_BYTES,
            owner_session: None,
            idempotency_store: None,
            audit_sink: Arc::new(NoopAuditSink),
        }
    }
}

impl fmt::Debug for McpOptions {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("McpOptions")
            .field("artifact_dir", &self.artifact_dir)
            .field("screenshot_policy", &self.screenshot_policy)
            .field("max_response_bytes", &self.max_response_bytes)
            .field("owner_session", &self.owner_session)
            .field("idempotency_store", &self.idempotency_store)
            .finish_non_exhaustive()
    }
}

#[derive(Clone)]
pub struct McpServer {
    backend: Arc<dyn BrowserBackend>,
    screenshots: Arc<Screenshots>,
    max_response_bytes: usize,
    owner_session: Option<String>,
    idempotency: Arc<IdempotencyStore>,
    audit: Arc<dyn AuditSink>,
}

impl fmt::Debug for McpServer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("McpServer")
            .field("location", &self.backend.location())
            .finish_non_exhaustive()
    }
}

impl McpServer {
    /// Configure a stdio session and validate its private storage before serving.
    ///
    /// # Errors
    /// Rejects invalid options or unavailable screenshot or receipt storage.
    pub fn new(backend: Arc<dyn BrowserBackend>, options: McpOptions) -> Result<Self, BrowserError> {
        if let Some(owner) = &options.owner_session {
            SessionId::validate(owner)?;
        }
        let minimum = oversized(Value::Null).to_string().len() + 1;
        if !(minimum..=MAX_RESPONSE_BYTES).contains(&options.max_response_bytes) {
            return Err(BrowserError::PolicyDenied(format!(
                "max_response_bytes must be between {minimum} and {MAX_RESPONSE_BYTES}"
            )));
        }
        Ok(Self {
            backend,
            screenshots: Arc::new(Screenshots::new(options.artifact_dir.as_deref(), options.screenshot_policy)?),
            max_response_bytes: options.max_response_bytes,
            owner_session: options.owner_session,
            idempotency: Arc::new(IdempotencyStore::new(options.idempotency_store.as_deref())?),
            audit: options.audit_sink,
        })
    }

    /// Serve newline-delimited MCP until the client closes its input.
    ///
    /// # Errors
    /// Returns an error for a failed transport read or write.
    pub async fn serve(self, input: impl AsyncRead + Unpin, output: impl AsyncWrite + Unpin) -> io::Result<()> {
        let (tx, rx) = mpsc::channel(32);
        tokio::try_join!(self.read(BufReader::new(input), tx), write(output, rx, self.max_response_bytes))?;
        Ok(())
    }

    async fn read(&self, mut reader: impl AsyncBufRead + Unpin, replies: mpsc::Sender<Value>) -> io::Result<()> {
        let mut phase = Phase::New;
        let mut commands = JoinSet::new();
        let mut waits = JoinSet::new();
        while let Some(line) = read_line(&mut reader).await? {
            let Ok(mut message) = serde_json::from_slice::<Value>(&line) else {
                send(&replies, rpc_error(Value::Null, -32700, "Parse error")).await?;
                continue;
            };
            let Some(method) = message["method"].as_str().map(str::to_owned) else {
                send(&replies, rpc_error(Value::Null, -32600, "Invalid request")).await?;
                continue;
            };
            let id = message.get("id").cloned();
            if message["jsonrpc"] != "2.0" || id.as_ref().is_some_and(|id| !id.is_number() && !id.is_string()) {
                send(&replies, rpc_error(Value::Null, -32600, "Invalid request")).await?;
                continue;
            }
            if method == "notifications/initialized" && id.is_none() && phase == Phase::Negotiated {
                phase = Phase::Ready;
            }
            let Some(id) = id else { continue };
            let params = message["params"].take();
            let reply = match method.as_str() {
                "initialize" if phase == Phase::New => {
                    if !params["protocolVersion"].is_string()
                        || !params["capabilities"].is_object()
                        || !params["clientInfo"]["name"].is_string()
                        || !params["clientInfo"]["version"].is_string()
                    {
                        rpc_error(id, -32602, "Invalid initialize parameters")
                    } else {
                        phase = Phase::Negotiated;
                        result(
                            id,
                            json!({
                                "protocolVersion": PROTOCOL,
                                "capabilities":{"tools":{"listChanged":false}},
                                "serverInfo":{"name":"octoii-browser","version":env!("CARGO_PKG_VERSION")},
                            }),
                        )
                    }
                }
                "ping" => result(id, json!({})),
                _ if phase != Phase::Ready => rpc_error(id, -32002, "Server is not initialized"),
                "tools/list" => result(id, json!({"tools":catalog::catalog()})),
                "tools/call" => {
                    let tasks = if params["name"] == "browser.handoff" && params["arguments"]["operation"] == "wait" {
                        &mut waits
                    } else {
                        &mut commands
                    };
                    while tasks.try_join_next().is_some() {}
                    if tasks.len() >= 32 {
                        rpc_error(id, -32001, "Too many outstanding tool calls")
                    } else {
                        let server = self.clone();
                        let replies = replies.clone();
                        tasks.spawn(async move {
                            let budget = Budget::for_result(server.max_response_bytes, &id);
                            let reply = match catalog::call(&server, params, budget).await {
                                Ok(output) => result(id, output),
                                Err(message) => rpc_error(id, -32602, message),
                            };
                            send(&replies, reply).await
                        });
                        continue;
                    }
                }
                _ => rpc_error(id, -32601, "Method not found"),
            };
            send(&replies, reply).await?;
        }
        waits.abort_all();
        while commands.join_next().await.is_some() {}
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    New,
    Negotiated,
    Ready,
}

async fn read_line(reader: &mut (impl AsyncBufRead + Unpin)) -> io::Result<Option<Vec<u8>>> {
    let mut line = Vec::new();
    loop {
        let bytes = reader.fill_buf().await?;
        if bytes.is_empty() {
            return Ok((!line.is_empty()).then_some(line));
        }
        let newline = bytes.iter().position(|byte| *byte == b'\n');
        let count = newline.unwrap_or(bytes.len());
        if count + line.len() > MAX_REQUEST_BYTES {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "MCP request too large"));
        }
        line.extend_from_slice(&bytes[..count]);
        reader.consume(count + usize::from(newline.is_some()));
        if newline.is_some() {
            return Ok(Some(line));
        }
    }
}

async fn write(mut writer: impl AsyncWrite + Unpin, mut replies: mpsc::Receiver<Value>, limit: usize) -> io::Result<()> {
    while let Some(mut reply) = replies.recv().await {
        let mut bytes = serde_json::to_vec(&reply)?;
        if bytes.len() >= limit {
            bytes = serde_json::to_vec(&oversized(reply["id"].take()))?;
            if bytes.len() >= limit {
                bytes = serde_json::to_vec(&oversized(Value::Null))?;
            }
        }
        bytes.push(b'\n');
        writer.write_all(&bytes).await?;
        writer.flush().await?;
    }
    Ok(())
}

async fn send(replies: &mpsc::Sender<Value>, value: Value) -> io::Result<()> {
    replies.send(value).await.map_err(|_| io::ErrorKind::BrokenPipe.into())
}

fn result(id: Value, data: Value) -> Value {
    let mut reply = json!({"jsonrpc":"2.0"});
    reply["id"] = id;
    reply["result"] = data;
    reply
}

fn rpc_error(id: Value, code: i32, message: &str) -> Value {
    let mut reply = json!({"jsonrpc":"2.0","error":{"code":code,"message":message}});
    reply["id"] = id;
    reply
}

fn oversized(id: Value) -> Value {
    rpc_error(id, -32003, "Response too large")
}
