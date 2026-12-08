# octoii-browser

Browser automation for agents on macOS and Linux. An isolated headless Chromium handles development and CI. A Chromium extension can lend individual tabs from your everyday browser with their existing login sessions. Both use the same Rust CDP page engine and six MCP tools.

## Build

```sh
cargo build --release -p octoii-browser-cli
target/release/octoii-browser doctor
```

Use Rust 1.100 or later. Set `OCTOII_BROWSER_CHROME_BIN` to an absolute executable path to select a specific Chromium installation.

## Host

```sh
target/release/octoii-browser mcp --backend host --allow-origin https://example.com
```

Add the command and arguments to your MCP client. Call `browser.open` with `{"url":"https://example.com"}`, then pass its handle to `browser.observe`, `browser.act`, or `browser.close`. For a screenshot with element references, set both `include_screenshot` and `annotate_screenshot` in the observation request.

For local sites, pass `--allow-loopback-port 3000`. Repeat `--allow-origin` for origins used by the page and its resources. `--allow-public-internet` opts in to public browsing with the normal address checks. `--allow-private-network` permits RFC1918/ULA addresses under the configured origin policy. Loopback still requires an explicit port.

File uploads are disabled by default. To allow files from a directory, pass `--allow-upload-dir /absolute/path` to the Host MCP server or the explicit `native-host` command. Repeat the flag for additional directories. A symlink to a file outside those directories is denied. For Native Messaging launched by Chrome, set `OCTOII_BROWSER_UPLOAD_DIRS` to a colon-separated directory list in Chrome's launch environment.

By default, each open creates an isolated Chromium browser context. Pass `--profile work` to reuse a separate named profile across restarts. Chromium can use ordinary session cookies, HTTP streaming, and WebSockets through the authenticated egress proxy. Downloads are written to private application storage and returned with size and BLAKE3 metadata.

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
   target/release/octoii-browser observe LEASE_ID --request '{"include_screenshot":true}' --json
   ```

A Chrome debugging indicator is present while a tab is leased. The extension detaches its debugger during a handoff. Finish the login or other verification yourself, return to the granted origin, then click **Continue**. **Reclaim this tab** revokes the lease. Closing a lent tab through the API returns it to you. Agent-owned tabs live in a collapsed **Octoii Agents** group and close when idle.

Direct tab commands use the persistent UserBrowser bridge. MCP `--backend auto` chooses the connected UserBrowser at startup unless Host settings select Host.

## Security boundaries

- **Host** uses a fresh or named isolated profile, private CDP pipes and an authenticated, loopback-only egress proxy. The proxy resolves destinations, rejects special-purpose addresses, and dials only checked socket addresses. Chromium owns HTTP sessions and TLS. Credentials stay out of agent observations and diagnostics.
- **UserBrowser** uses Native Messaging and a same-UID, `0600` Unix socket. The native daemon owns the shared page engine. Both sides allowlist CDP commands and events. The extension strips raw HTTP headers and body data before forwarding network events. Each browser tab is granted for one exact origin. Page-initiated traffic follows the browser's own network rules.
- Arbitrary page Eval is available through Host. The Host operator approves an exact script using `eval-digest` and `mcp --approve-eval-digest <digest>`. The caller also supplies that digest with the Eval action. Use the closed actions and the sanitized observation on UserBrowser.

See [Architecture](docs/ARCHITECTURE.md) and [RFC-0001](docs/rfcs/0001-octoii-browser-architecture.md).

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
