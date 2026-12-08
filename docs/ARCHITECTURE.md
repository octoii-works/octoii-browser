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

Chrome launches the registered native binary with the extension origin as its first argument. Native Messaging and the local Unix socket share four-byte little-endian frames. Rust-to-extension requests are capped at 1 MiB, extension-to-Rust and UDS frames at 8 MiB. Both socket ends verify the peer UID, and the socket is published with mode `0600`.

Only the native side accepts internal CDP commands and events. On UDS, the daemon accepts only the closed browser operations. A leased tab uses `CdpPage<NativeTabTransport>` in the long-running daemon, so element epochs and diagnostic cursors survive individual CLI processes. The extension and Rust enforce the same CDP method/event sets. The extension projects network events to header-free metadata before sending them. Browser-level targets, cookie APIs, and raw response-body APIs are outside the tab transport.

The extension attaches a debugger to individual tabs already approved for the browser session. A lend grants the current exact HTTP(S) origin, including internal destinations that pass the lending policy. Opens require a local site grant or an expiring in-process approval from a trusted host. With the default native-host policy, exact granted loopback and internal origins pass the lending address checks. An explicit administrator policy still constrains those grants. Agent-owned tabs are grouped and expire when idle. Eligible popups are adopted only from an approved opener. An active cross-origin navigation releases the lease.

Handoff locks the lease and detaches the Chrome debugger. Browser navigation is under human control in this state. Continue requires the granted origin and a fresh debugger attachment. Reclaim, closure and timeout revoke the lease. Script injection in the extension is for the handoff banner and user-initiated element citation. Page automation stays in the shared engine. Arbitrary page Eval is limited to Host and requires prior authorization of its exact digest by the host operator.

## MCP and CLI

MCP exposes `browser.open`, `browser.observe`, `browser.act`, `browser.handoff`, `browser.close`, and `browser.list` over newline-delimited JSON-RPC. Input schemas come from the Rust contracts. Screenshots are separate PNG content blocks with verified dimensions and digest. The CLI registers Native Messaging hosts, reports readiness, and offers direct commands on active browser leases.

See the [README](../README.md) for commands and [RFC-0001](rfcs/0001-octoii-browser-architecture.md) for the protocol and milestones.
