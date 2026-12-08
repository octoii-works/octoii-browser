//! MCP JSON-RPC stdio service for a runtime-injected browser backend.

mod catalog;

use std::{fmt, io, sync::Arc};

use octoii_browser_core::BrowserBackend;
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader},
    sync::mpsc,
    task::JoinSet,
};

const PROTOCOL: &str = "2025-11-25";
const MAX_REQUEST_BYTES: usize = 1_048_576;

#[derive(Clone)]
pub struct McpServer {
    backend: Arc<dyn BrowserBackend>,
}

impl fmt::Debug for McpServer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("McpServer")
            .field("location", &self.backend.location())
            .finish()
    }
}

impl McpServer {
    #[must_use]
    pub fn new(backend: Arc<dyn BrowserBackend>) -> Self {
        Self { backend }
    }

    /// Serve newline-delimited MCP until the client closes its input.
    ///
    /// # Errors
    /// Returns an error for a failed transport read or write.
    pub async fn serve(self, input: impl AsyncRead + Unpin, output: impl AsyncWrite + Unpin) -> io::Result<()> {
        let (tx, rx) = mpsc::channel(32);
        tokio::try_join!(self.read(BufReader::new(input), tx), write(output, rx))?;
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
                        let backend = self.backend.clone();
                        let replies = replies.clone();
                        tasks.spawn(async move {
                            let reply = match catalog::call(backend.as_ref(), params).await {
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

async fn write(mut writer: impl AsyncWrite + Unpin, mut replies: mpsc::Receiver<Value>) -> io::Result<()> {
    while let Some(reply) = replies.recv().await {
        let mut bytes = serde_json::to_vec(&reply)?;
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
