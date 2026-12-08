# octoii-browser Architecture

`octoii-browser` provides a single, security-first browser automation substrate for AI agents across two execution environments:

1. **Headless Sandboxed Chromium (`Host`)**: Managed by `octoii-browser-cdp`. Launches system Chromium with `env_clear()`, a fresh temporary profile protected by `ProfileLease`, private pipe fd 3/4 (`--remote-debugging-pipe`, zero TCP ports), bounded PNG screenshot capture, and process-group teardown.
2. **Real Daily Browser (`UserBrowser`)**: Managed by `octoii-browser-bridge` + `extension/` (Manifest V3). Communicates via Chrome Native Messaging (OS pipe) and a `0600` Unix Domain Socket (`octoii-browser.sock`) with peer UID verification. Agents can only see tabs they opened in the collapsed `"Octoii Agents"` group (filtered by `OriginPolicy`) or a single tab explicitly lent by the user (`Lend a Tab`).

## Layering (Strict Unidirectional DAG)

```text
Layer 0 · Pure Leaf (zero I/O, zero Tokio, zero OS FFI)
  └── octoii-browser-core      Types, BrowserBackend trait, OriginPolicy, Sanitizer, Eval digest

Layer 1 · Execution Backends
  ├── octoii-browser-cdp       Headless Chromium launcher + pure-Rust pipe CDP client
  └── octoii-browser-bridge    Native Messaging framer + 0600 UDS daemon + Tab Lease + Handoff

Layer 2 · Standalone Surfaces
  ├── octoii-browser-mcp       MCP protocol server (stdio) wrapping any BrowserBackend
  └── octoii-browser-cli       Unified `octoii-browser` binary (mcp / native-host / setup / CLI)

Browser Companion
  └── extension/               Manifest V3 Chromium extension (zero `cookies` permission)
```

## Security Invariants

- **Zero unauthenticated TCP ports**: No `--remote-debugging-port` and no `127.0.0.1` loopback relay.
- **Zero credential exposure**: Extension omits `cookies` permission; `Sanitizer` strips cookies, authorization headers, and secret tokens on every observe/diagnostic boundary.
- **Default-zero tab visibility**: Unlent user tabs are never enumerated or accessible to agents.
- **Fail-closed origin & SSRF policy**: Blocks `file://`, `chrome://`, `javascript:`, link-local/metadata ranges (`169.254.0.0/16`, `fe80::/10`), and unauthorized loopback ports unless explicitly permitted by `OriginPolicy`.
- **Explicit human handoff**: Login, 2FA, Passkey, CAPTCHA, and payment walls trigger `Handoff`, returning focus to the user until explicit `Continue`.

For full wire formats, state machines, and implementation phases, see [RFC-0001](rfcs/0001-octoii-browser-architecture.md).
