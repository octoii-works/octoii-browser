# octoii-browser

Pure-Rust headless Chromium (CDP over private pipe fd 3/4) and zero-TCP-port real-browser bridge (Chromium Native Messaging + `0600` UDS) for AI coding agents.

`octoii-browser` is built both as **reusable Rust crates** (for native embedding in [Octoii](https://github.com/devxiyang/octoii) and other Rust agent runtimes) and as a **standalone single-binary CLI & MCP server** compatible with Claude Code, Codex, OpenCode, Cursor, Zed, and any MCP client.

## Highlights

- **Dual Engine, One Contract**: `open`, `observe`, `act`, `handoff`, `close`, and `list` across both headless sandboxed Chromium (`Host`) and your real daily Chromium browser (`UserBrowser`).
- **Zero TCP Debug / Relay Ports**:
  - Headless Chromium communicates over private pipe file descriptors (`--remote-debugging-pipe`, fd 3/4) with `env_clear()`, temporary `ProfileLease`, and process-group cleanup (`kill(-pid, SIGKILL)`).
  - The Chromium Manifest V3 extension connects via **Chrome Native Messaging** (OS stdin/stdout pipe) to a `0600` local Unix Domain Socket — never an unauthenticated `127.0.0.1` loopback port.
- **Zero Cookie & Auth Leakage**: The extension never requests the `cookies` permission, and every observation/network diagnostic strips `Cookie`, `Set-Cookie`, `Authorization`, and `Proxy-Authorization` headers.
- **Out-of-Your-Way & Human-in-the-Loop**:
  - Agent tabs live inside a collapsed `"Octoii Agents"` tab group with idle TTL auto-close; agents cannot see your other private tabs.
  - **Lend a Tab**: Explicitly lend a single already-open tab to an agent and reclaim it at any time.
  - **Handoff → Continue**: When an agent hits login, 2FA, Passkey, CAPTCHA, or payment, it pauses cleanly and hands control to you; click **Continue** to resume.

## Workspace Layout

| Component | Responsibility |
| --- | --- |
| `crates/octoii-browser-core` | Pure leaf contract: `BrowserBackend`, `PageView`, `BrowserAction`, `Handoff`, `OriginPolicy` (AllowedOrigins + SSRF guard), and `Sanitizer`. |
| `crates/octoii-browser-cdp` | Pure-Rust headless Chromium launcher and CDP client over private pipe fd 3/4. |
| `crates/octoii-browser-bridge` | Chromium Native Messaging host framing, `0600` UDS relay, tab leases (`Lend a Tab` / collapsed group), and `Handoff` state machine. |
| `crates/octoii-browser-mcp` | Standalone MCP server (`stdio`) exposing the unified browser tool surface. |
| `crates/octoii-browser-cli` | Single binary `octoii-browser` (`mcp`, `native-host`, `setup`, and `--json` CLI). |
| `extension/` | Minimal Manifest V3 Chromium extension (Chrome, Arc, Brave, Edge, Vivaldi, Chromium). |

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [RFC-0001](docs/rfcs/0001-octoii-browser-architecture.md) for the complete specification.

## License

MIT — see [LICENSE](LICENSE).
