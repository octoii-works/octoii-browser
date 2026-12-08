# octoii-browser Architecture

```text
octoii-browser-cli
  ├── octoii-browser-mcp ── octoii-browser-core
  ├── octoii-browser-bridge ── octoii-browser-cdp + octoii-browser-core
  ├── octoii-browser-cdp ── octoii-browser-core
  └── octoii-browser-core

octoii-browser-bridge ← Native Messaging → Chromium extension
```

The core crate owns the browser contracts, URL/address policy, accessibility compression, sanitization and CDP allowlists. CDP and bridge share `CdpPage<CdpTransport>`, which owns observations, element references, actions, screenshots and incremental diagnostics. The engine resolves accessibility handles with bounded concurrency and measures them in one call per document. The extension can forward context-bound handles and release runtime objects without polling the frame tree for each handle. Document-bound results and inputs still go through origin and document checks. The bridge depends on the CDP crate for this engine. MCP receives an injected `BrowserBackend` from the CLI.

## Host

The first open starts an isolated Chromium process with a cleared environment, a private profile and private descriptors 3/4. Ephemeral tabs each get their own browser context. Named profiles have a per-profile exclusive file lock and persist cookies and site state. A stale PID record alone cannot hold that lock. When the process has no tabs and reaches its idle threshold, Host closes Chromium and reclaims the process group. Partial profiles from dead processes are pruned at launch.

Chromium's proxy points to a listener on ephemeral IPv4 loopback. Every request must authenticate using per-launch random credentials. The credentials are delivered through private CDP in response to that proxy's authentication challenge. CDP Fetch checks URLs before continuation. The proxy checks the CONNECT authority or HTTP URL, resolves and checks every address, then dials a pinned socket. Chromium is configured to use the proxy even for loopback destinations. Its resolver permits the proxy listener's literal address and rejects other resolutions. HTTPS, HTTP/2, WebSocket tunnels and HTTP response streams retain Chromium's network semantics.

Downloads are bounded and stored in private application storage. Host pauses new targets at auto-attach, installs the Fetch gate, then resumes Chromium. It publishes eligible popups after their first navigation. Host can return an artifact or spawned handle from an action and report completed downloads on an observation. Explicit upload roots are resolved at startup. Both backends canonicalize requested files, require regular files inside a configured root, and check the sensitive form guard before supplying the path to Chromium.

## UserBrowser

Chrome launches the registered native binary with the extension origin as its first argument. Native Messaging and the local Unix socket share four-byte little-endian frames. Rust-to-extension requests are capped at 1 MiB, extension-to-Rust frames at 8 MiB, and Unix socket frames at 4 MiB. Both socket ends verify the peer UID, and the socket is published with mode `0600`.

Internal CDP commands and events stay on the native side. The Unix socket accepts the closed browser operations and a separately typed trusted control protocol. A leased tab uses `CdpPage<NativeTabTransport>` in the long-running daemon, so element epochs and diagnostic cursors survive individual CLI processes. The extension and Rust enforce the same CDP method/event sets. The extension projects network events to header-free metadata before sending them. Browser-level targets, cookie APIs, and raw response-body APIs are outside the tab transport.

The extension attaches a debugger to individual tabs already approved for the browser session. A lend grants the current exact HTTP(S) origin, including internal destinations that pass the lending policy. Opens require a local site grant or an expiring in-process approval from a trusted host. With the default native-host policy, exact granted loopback and internal origins pass the lending address checks. An explicit administrator policy still constrains those grants. Agent-owned tabs are grouped and expire when idle. Eligible popups are adopted only from an approved opener. An active cross-origin navigation releases the lease.

Handoff locks the lease and detaches the Chrome debugger. Browser navigation is under human control in this state. Continue requires the granted origin and a fresh debugger attachment. Reclaim, closure and timeout revoke the lease. Script injection in the extension is for the handoff banner and user-initiated element citation. Page automation stays in the shared engine. Arbitrary page Eval is limited to Host and requires prior authorization of its exact digest by the host operator.

## MCP and CLI

MCP exposes `browser.open`, `browser.observe`, `browser.act`, `browser.handoff`, `browser.close`, and `browser.list` over newline-delimited JSON-RPC. Input and output schemas come from the Rust contracts. Structured results have a short text summary. Observations expose one content representation and a cursor for diagnostics. The response budget trims diagnostics before content. Screenshots arrive as JPEG or PNG content blocks or private artifact files. Screenshot bytes and metadata are validated in core. The CLI registers Native Messaging hosts, reports readiness, and offers direct commands on active browser leases.

## Trusted control

Host and the Native Messaging daemon share an authenticated, same-UID Unix control protocol with a 4 MiB frame limit and a four-byte little-endian length prefix. The path-based listener uses `0600`. Inherited Host control takes a connected Unix stream from the launcher, checks the descriptor and peer credentials, and sets close-on-exec and nonblocking mode. This mode has no pathname socket or permission changes. A temporary profile uses `TMPDIR`, and an explicit download directory avoids resolving the default application data directory. MCP exposes only the six browser tools. Trusted peers can close an owner's tabs as a group.

Each connection accepts multiple in-flight requests. Requests and replies are correlated by `id`, and replies may arrive out of order. Subscription replies precede their events. Events share the stream with replies. The writer prioritizes replies and handoff changes between frames and drops excess screencast frames. Inherited control EOF, MCP stdin EOF, and shutdown signals cancel subscriptions and shut down Host Chromium.

A handoff suspends agent actions and metadata reads are limited to its state. The UserBrowser extension detaches by default. A remote action temporarily attaches on the granted origin using a distinct allowlist. The screencast stream retains at most four pending frames per receiver. Release stops streaming and, in UserBrowser, detaches the remote debugger. Secret input is zeroizing and outside agent RPC. Browser output is filtered against bounded secret fingerprints, and Agent screenshots are withheld on a document that received trusted secret input.

Host uses Chrome’s virtual authenticator only for credentials deliberately registered for the agent. The key material is stored in macOS Keychain through the vault abstraction. The first assertion triggers immediate removal and the vault stores the advanced counter. Approval replay is rejected within the daemon. Chrome does not guarantee an atomic cap of one signature before removal. Vault metadata, audit events, and control replies do not include private keys.

Durable idempotency receipts for MCP mutations are written before replies. JSONL audits use owner-only files, bounded rotation, and metadata fields to correlate effects and handoffs.

See the [README](../README.md) for commands and [RFC-0002](rfcs/0002-agent-os-interop.md) for the interop and handoff contracts.
