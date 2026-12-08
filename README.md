# octoii-browser

Browser automation for agents on macOS and Linux. An isolated headless Chromium handles development and CI. A Chromium extension can lend individual tabs from your everyday browser with their existing login sessions. Both use the same Rust CDP page engine and six MCP tools.

## Build

```sh
cargo build --release -p octoii-browser-cli
target/release/octoii-browser doctor
```

Use Rust 1.100 or later. Install the official minimal Chromium build for Host with this command.

```sh
target/release/octoii-browser install-browser --if-missing
```

The installer defaults to stable Chrome for Testing `chrome-headless-shell` on arm64 and x86-64 macOS and Linux. Use `--flavor chrome` for the full build, `--version` to select an exact release, or `--dry-run` to resolve the artifact without writing files. To use a custom installation location, pass `--dest <dir>` and set `OCTOII_BROWSER_DIR` to that directory when running MCP. MCP discovers installed binaries locally.

## Host

```sh
target/release/octoii-browser mcp --backend host --allow-origin https://example.com
```

Add the command and arguments to your MCP client. Call `browser.open` with `{"url":"https://example.com"}`, then pass its handle to `browser.observe`, `browser.act`, or `browser.close`. The default `viewport` view returns a compact tree with clickable references. Use `full_page` for offscreen elements, `markdown` for rendered article content, `html` for sanitized markup, or `minimal` for metadata. For example, `{"view":"markdown","root_selector":"main"}` extracts a specific container. Request an annotated screenshot with `{"screenshot":{"annotate":true}}`. JPEG is the default.

Host checks `OCTOII_BROWSER_CHROME_BIN` first, then `--browser-bin <absolute-path>`, the managed installation, and system browsers. Use `doctor` to see the default selection.

For local sites, pass `--allow-loopback-port 3000`. Repeat `--allow-origin` for origins used by the page and its resources. `--allow-public-internet` opts in to public browsing with the normal address checks. `--allow-private-network` permits RFC1918/ULA addresses under the configured origin policy. Loopback still requires an explicit port.

File uploads are disabled by default. To allow files from a directory, pass `--allow-upload-dir /absolute/path` to the Host MCP server or the explicit `native-host` command. Repeat the flag for additional directories. A symlink to a file outside those directories is denied. For Native Messaging launched by Chrome, set `OCTOII_BROWSER_UPLOAD_DIRS` to a colon-separated directory list in Chrome's launch environment.

By default, each open creates an isolated Chromium browser context. Pass `--profile work` to reuse a separate named profile across restarts. On macOS, Host disables Chromium's APFS app-bundle code-sign cloning by default (`--disable-features=MacAppCodeSignClone`) to prevent orphaned clones; pass `--allow-mac-code-sign-clone` to restore Chromium's default behavior. Chromium can use ordinary session cookies, HTTP streaming, and WebSockets through the authenticated egress proxy. Downloads are written to private application storage and returned with size and BLAKE3 metadata. Use `--download-dir <dir>` to select private Host download storage.

## UserBrowser

1. Build the extension with Node.js 22 or later.

   ```sh
   npm ci --prefix extension
   npm run build --prefix extension
   ```

2. Open the browser's extension manager, enable Developer mode, and choose **Load unpacked**. Select `extension/`, copy the extension ID, and register the native host.

   ```sh
   target/release/octoii-browser setup --browser chrome --extension-id YOUR_EXTENSION_ID
   target/release/octoii-browser doctor --json
   ```

   Select `arc` (macOS), `brave`, `edge`, `chromium`, or `all` as appropriate. Add `--dry-run` to preview installation.

3. Open the Octoii toolbar popup and click **Lend this tab** to lend the current tab. To let an agent open a new background tab, add the exact origin under **Allowed sites**. An embedded trusted host can also grant a bounded origin approval through `OriginGrants`. On the standard Native Messaging host, exact approved loopback and internal origins are eligible. An explicit native-host origin policy can narrow these grants.

4. Connect your MCP client or run direct commands against the bridge.

   ```sh
   target/release/octoii-browser mcp --backend user
   target/release/octoii-browser list --json
   target/release/octoii-browser observe LEASE_ID --request '{"screenshot":{}}' --json
   ```

A Chrome debugging indicator is present while a tab is leased. The extension detaches its debugger during a handoff. Finish the login or other verification yourself, return to the granted origin, then click **Continue**. **Reclaim this tab** revokes the lease. Closing a lent tab through the API returns it to you. Agent-owned tabs live in a collapsed **Octoii Agents** group and close when idle.

Direct tab commands use the persistent UserBrowser bridge. MCP `--backend auto` chooses the connected UserBrowser at startup unless Host settings select Host.

## Session and response limits

Use `--owner-session <id>` to bind an MCP server to one agent session. Tabs and their popups share the owner’s quota, set by `--max-tabs-per-session`. The default is eight tabs.

`--max-response-bytes` caps MCP response lines at 128 KiB or a lower configured budget. With `--artifact-dir <dir>`, screenshots default to private content-addressed files. Explicit inline requests require `--screenshot-policy prefer-file` when an artifact directory is configured.

Use `idempotency_key` with `browser.open` and `browser.act` to coalesce retries. `--idempotency-store <path>` persists eligible receipts before replying. A trusted control peer can use `subscribe_audit` for live audit metadata. `--audit-log <path>` can also write that metadata to a private rotating JSONL log.

## Trusted remote handoff and passkeys

Host accepts `--control-socket <path>` or `--control-fd <fd>` on `mcp`. UserBrowser uses its authenticated Native Messaging socket. The trusted control peer can subscribe to handoff changes, stream a held tab, provide human input, or close a session’s tabs. The Agent continues to see only the handoff state while the tab is held.

For a sandboxed Host, have the launcher create an `AF_UNIX` `SOCK_STREAM` socket pair and pass one connected endpoint to the child. For example, if the launcher hands over fd 9, run `octoii-browser mcp --backend host --control-fd 9`. The launcher keeps the other endpoint and sends all privileged requests and receives all events on that connection. Host requires a peer with the same effective UID, sets close-on-exec, and leaves the control filesystem untouched. EOF on either the control stream or MCP stdin shuts down the session. For a temporary profile, set `TMPDIR` and provide `--download-dir` to keep Host browser storage in the sandbox's scratch area.

The path-based commands below connect to an existing Host listener.

```sh
target/release/octoii-browser --control-socket /private/path/browser.sock handoff secret-fill
target/release/octoii-browser --control-socket /private/path/browser.sock passkey list
target/release/octoii-browser --control-socket /private/path/browser.sock passkey revoke CREDENTIAL_ID
```

`handoff secret-fill` reads a trusted JSON request from stdin. Host defaults to `--passkey-vault platform` on macOS and `none` elsewhere. With `--passkey-vault external`, the trusted control peer saves the private key returned by registration and supplies it alongside metadata on each approved assertion. The peer persists the updated signing count from the reply. Approvals are single-use within the daemon. Host removes the virtual authenticator on the first assertion event. Chromium supplies no atomic signing-count limit during that approval window.

Host uses Chromium's internal sandbox by default. Set `--chromium-sandbox external` only when the launcher already provides OS isolation. For Chromium derivatives, register the Native Messaging host with `setup --manifest-dir <absolute-dir>`.


## Credentials from a trusted shell

Use `credential` while the tab is waiting in a handoff. Pass the tab's JSON handle, the handoff ID, and the authenticated control socket path. Inspect each same-origin step before filling it.

```sh
octoii-browser credential list --provider 1password --origin https://example.com
octoii-browser credential inspect --socket "$CONTROL_SOCKET" --handle-json "$HANDLE" --handoff-id "$HANDOFF"
octoii-browser credential fill --provider 1password --socket "$CONTROL_SOCKET" --handle-json "$HANDLE" \
  --handoff-id "$HANDOFF" --item-id "$ITEM" --approval-id "$APPROVAL" --submit
```

Use `--provider command --provider-bin /absolute/path/to/adapter` to connect another vault, such as Bitwarden. The adapter receives one JSON request and returns bounded JSON on stdout. Provider subprocesses run in the trusted CLI process. See [RFC-0004](docs/rfcs/0004-unified-credential-and-autofill-plane.md) for the provider protocol.

`credential submit-autofilled` submits a form after Chromium marks a populated field as autofilled. Passkey registration and assertion use their dedicated trusted control requests.

## Security boundaries

- **Host** uses a fresh or named isolated profile, private CDP pipes and an authenticated, loopback-only egress proxy. The proxy resolves destinations, rejects special-purpose addresses, and dials only checked socket addresses. Chromium owns HTTP sessions and TLS. Credentials stay out of agent observations and diagnostics.
- **UserBrowser** uses Native Messaging and a same-UID, `0600` Unix socket. The native daemon owns the shared page engine. Both sides allowlist CDP commands and events. The extension strips raw HTTP headers and body data before forwarding network events. Each browser tab is granted for one exact origin. Page-initiated traffic follows the browser's own network rules.
- Arbitrary page Eval is available through Host. The operator approves the exact script with `--approve-eval-digest <digest>` or `--approve-eval-file <path>`. The caller also supplies that digest with the Eval action. Use the closed actions and the sanitized observation on UserBrowser.

See [Architecture](docs/ARCHITECTURE.md) and [RFC-0002](docs/rfcs/0002-agent-os-interop.md).

## Verify

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
npm ci --prefix extension
npm run typecheck --prefix extension
npm run build --prefix extension
npm test --prefix extension
```

The real Chromium integration tests run when they find an executable. Use `cargo test -p octoii-browser-cdp --tests -- --nocapture` to see the browser discovery and skip messages.

## License

[MIT](LICENSE).
