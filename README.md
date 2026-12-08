# octoii-browser

Browser automation for agents on macOS and Linux. Use an isolated headless Chromium for development and CI, or lend an explicitly selected tab from your everyday Chromium with its existing login session. Both backends use the same Rust contracts and six MCP tools.

## Build

From a checkout with Rust 1.100 or later:

```sh
cargo build --release -p octoii-browser-cli
target/release/octoii-browser doctor
```

Install Chromium or Chrome for the headless backend. Set `OCTOII_BROWSER_CHROME_BIN` to an absolute executable path to select a specific installation.

## Host

Run the binary as an MCP stdio server. Add the equivalent command and arguments to your MCP client's configuration.

```sh
target/release/octoii-browser mcp --backend host --allow-origin https://example.com
```

Call `browser.open` with `{"url":"https://example.com"}`. Pass the returned handle to `browser.observe` and `browser.close`. To capture a PNG, include `"request":{"include_screenshot":true}` in the observation. The response includes the screenshot as an MCP image block.

Pass `--allow-loopback-port 3000` to work with a local development server on that port. Repeat `--allow-origin` for additional origins used by a page and its resources. `--allow-public-internet` opts in to public web access when no origin patterns are configured. Explicit origins still restrict access when supplied. The Host lives for the MCP session.

## UserBrowser

1. Build the extension with Node.js 22 or later.

   ```sh
   npm ci --prefix extension
   npm run build --prefix extension
   ```

2. In your browser's extension manager, enable Developer mode, choose **Load unpacked**, and select the `extension/` directory. Copy the displayed extension ID and register the native host.

   ```sh
   target/release/octoii-browser setup --browser chrome --extension-id YOUR_EXTENSION_ID
   target/release/octoii-browser doctor --json
   ```

   Select `arc` (macOS), `brave`, `edge`, `chromium`, or `all` as appropriate. Add `--dry-run` to preview the manifest. If you install the CLI at a new path, run setup again.

3. Open the Octoii toolbar popup. Click **Lend this tab** to grant access to the current site in that single tab. To let an agent open additional background tabs for a site, add its exact origin under **Allowed sites** and approve Chrome's permission prompt.

4. Connect the MCP client or use the CLI against the running native host.

   ```sh
   target/release/octoii-browser mcp --backend user
   target/release/octoii-browser list --json
   target/release/octoii-browser open https://example.com --json
   ```

   The open command requires that origin in **Allowed sites**. Copy the lease ID from `list` into `observe <id>`, `act <id> '<action JSON>'`, or `close <id>`. Use the full handle JSON for `handoff '<handle JSON>' --wait <handoff-id>` so a completed reclaim can still be retrieved. For a manual screenshot, focus the leased tab, open the Octoii popup to grant capture permission, and request a screenshot before switching tabs.

**Continue** hands control back on the granted origin after login or verification. **Reclaim this tab** immediately revokes the lease. Closing a lent tab through the API returns it to its owner. Agent-owned tabs are grouped and closed after their idle timeout. The direct tab commands use the persistent UserBrowser bridge. MCP `--backend auto` chooses the connected UserBrowser at startup and otherwise starts Host.

## Security boundaries

- **Host** starts with an isolated temporary profile and a cleared environment. Chromium uses private CDP pipes and a Rust HTTP(S) broker that checks DNS results and pins the outbound connection. Redirects and subresources pass through the same policy. The broker strips credential headers and blocks direct browser network paths outside the broker.
- **UserBrowser** uses Native Messaging and a same-UID, `0600` Unix socket. Each lease is tied to one exact origin. The extension checks the top-level document before injecting a closed action or returning observation data. Page-initiated traffic uses the everyday browser's own network policy. File upload from disk, arbitrary page Eval, viewport emulation, and browser dialog automation are available through Host.
- The API strips sensitive URL parameters, credential headers, and recognizable inline credentials. Page content and screenshots can contain sensitive information that the site displays. Lend pages whose visible contents you intend to share. Host Eval verifies the BLAKE3 digest of the supplied script. The caller is responsible for obtaining approval for that digest.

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

The Chromium integration test runs when it finds an executable and prints a skip message otherwise. Run `cargo test -p octoii-browser-cdp --test chromium -- --nocapture` to see that result.

## License

[MIT](LICENSE).
