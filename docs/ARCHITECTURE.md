# octoii-browser Architecture

```text
                           octoii-browser-cli
                             /      |      \
                            /       |       \
                    browser-cdp  browser-mcp  browser-bridge ── Native Messaging ── MV3 extension
                            \       |       /
                             \      |      /
                           octoii-browser-core
```

The arrows represent crate dependencies except for the extension's wire connection. The core crate uses deterministic contracts and validation with no runtime, OS FFI, network, or filesystem dependency. CDP and bridge are independent. MCP receives an `Arc<dyn BrowserBackend>` from the CLI.

## Host

`HostBackend` launches Chromium with a private temporary profile, a cleared environment, and private descriptors 3/4 for NUL-delimited CDP. The process is isolated into its own session, and profile leases record the process ID and creation time for safe stale cleanup. Explicit shutdown requests browser close, kills remaining processes in the group and removes the profile.

The normal Chromium resolver and direct network path are disabled. `Fetch.requestPaused` routes HTTP(S) requests to the Rust HTTP broker. Each request checks its URL, resolves the host, rejects disallowed addresses, and pins the connection to the resolved set. The HTTP client preserves the original hostname for HTTP and TLS. The broker verifies each redirect and each following request, strips sensitive headers, and supplies bounded responses over the CDP pipe. The result is a scoped HTTP(S) browser. Protocols requiring Chromium's direct network path, such as WebSocket, are outside that scope.

The page state tracks accessibility references by observation epoch and invalidates them on navigation. Bounded diagnostics carry monotonic cursors. PNG captures are decoded and checked against size and dimension limits before leaving the backend.

## UserBrowser

Chrome launches the registered native binary with the extension origin as its first argument. The extension and daemon share bounded four-byte little-endian frames. The backend client uses the same format over a `0600` socket. Both ends verify the peer UID, and the daemon serializes socket binding and stale-file cleanup. TCP ports are unnecessary for either control plane.

An empty lease table exposes no tabs. Agent-opened tabs require a site granted through the popup, are created in a collapsed **Octoii Agents** group, and expire when idle. Active-tab access granted by a toolbar gesture can lend one existing tab. Every lease binds a single exact origin. The daemon verifies handles and policy before forwarding, and the extension binds DOM work to the active top-level document and checks the origin again inside the isolated world. A cross-origin navigation revokes the active lease. A handoff can temporarily visit a different site while agent access is suspended. **Continue** needs a return to the granted origin.

The site policy governs Agent access to documents and the destinations of explicit navigation requests. The user's browser remains responsible for network traffic initiated by loaded pages, including redirects and subresources. The MV3 permissions cover Native Messaging, tab group management, permission prompts, and isolated script injection. The extension requests host access in response to a user gesture and maintains exact origins separately from Chrome's host permission patterns.

A pending handoff locks agent input and exposes only its state. Continue restores the active lease. Reclaim, timeout, or tab closure revokes it and wakes waiting callers. The popup remains available when the current document cannot display the handoff banner. Closing a lent tab via the bridge releases the lease, leaving the tab open.

## MCP and CLI

MCP uses JSON-RPC 2.0 newline-delimited stdio, negotiates the protocol version, and exposes `browser.open`, `browser.observe`, `browser.act`, `browser.handoff`, `browser.close`, and `browser.list`. Input schemas derive from the same types used to deserialize tool arguments. An observation includes screenshot metadata in its structured result and image bytes in a separate PNG content block.

`octoii-browser setup` writes the selected browser's standard per-user Native Messaging manifest. `doctor` reports Chrome discovery, manifest installation, and socket readiness. Direct tab commands use the long-running UserBrowser bridge. See the [README](../README.md) for installation and local commands, and [RFC-0001](rfcs/0001-octoii-browser-architecture.md) for the wire format and milestone gates.
