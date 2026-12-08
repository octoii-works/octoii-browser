# RFC-0001: `octoii-browser` — Security-First Unified Browser Substrate for AI Agents

- **Status**: Approved for Implementation (Rev 2 — Unified CDP Engine & Hardened Dual-Path Architecture)
- **Author**: octoii-works
- **Target Repository**: `https://github.com/octoii-works/octoii-browser`
- **Rust Edition / MSRV**: Rust 2024 / `1.100`

---

## §0 核心铁律（必须严格遵守）

1. **零兼容、零遗留、零垫片**：本项目为全新开源仓库，禁止编写任何历史兼容层、弃用别名、旧协议回退分支或过渡性 shim；发现抽象不合适时直接修改源头并同步全部调用点。
2. **零兼容、零遗留、零垫片**：禁止保留死代码、`#[allow(dead_code)]` 占位、空转开关或「先保留以后再删」的冗余字段；每条路径、每个错误变体、每个配置项都必须有真实语义与测试覆盖。
3. **单一引擎，拒绝重复**：遵循 `One concept, one place`——`Host` 与 `UserBrowser` 共用同一套 Rust CDP 页面引擎（`CdpPage`），严禁在扩展侧另起一套手搓 DOM 自动化引擎。
4. **安全红线不可突破**：
   - **控制面零 TCP**：`Host` 严禁 `--remote-debugging-port`（控制面仅走私有 Unix pipe fd 3/4）；`UserBrowser` 严禁 `127.0.0.1` TCP 中继服务（控制面仅走 Chrome Native Messaging + 同 UID 校验的 `0600` UDS）。
   - **零未授权出站端口**：`Host` 的本地出站代理仅绑定 `127.0.0.1:0`，强制校验每次启动随机生成的 256-bit `Proxy-Authorization` 凭据（经私有 CDP pipe 注入，不出现在命令行参数中），仅做 DNS 校验与 Pinned IP 转发，**不提供任何浏览器控制能力**。
   - **零 Cookie / 凭据暴露**：`extension/manifest.json` 严禁申请 `cookies`、`webRequest`、`webRequestBlocking`、`history`、`bookmarks`、`clipboardRead`、`management` 与 `<all_urls>`；`UserBrowser` 的 `chrome.debugger` 仅按需单 Tab 附着，且在 Rust 与扩展两侧实施**双层 CDP 方法/事件白名单**，原始 `Cookie`/`Set-Cookie`/`Authorization` 头永不离开浏览器；进入 `Handoff` 后**立即 `chrome.debugger.detach`**。
   - **默认 Fail-Closed**：所有安全边界默认拒绝，不允许添加绕过开关。

---

## §1 背景、目标与核心架构决策

AI Agent 驱动浏览器存在两类本质不同但互补的场景：

1. **隔离沙箱无头浏览器（`Host`）**：用于 CI 复现、本地开发服务器验收（含 Vite/Next.js HMR、WebSocket、SSE、登录态 Cookie/CSRF 表单）、文档抓取与自动化回归测试。要求冷启动快、零 Node/Playwright 依赖、多会话 `BrowserContext` 隔离、进程组级彻底清理、严格的连接前 SSRF / DNS-rebinding 封锁。
2. **用户日常已登录浏览器（`UserBrowser`）**：用于需要复用真实账号登录态（SSO、Passkey、2FA、企业内网会话）的协作任务。要求不窃取 Cookie、不窥探无关标签页、零本地 TCP 控制面、与 `Host` 同等可靠的页面观测与动作执行、在登录/验证/支付节点显式交还人工（`Handoff` 并断开 debugger）。

### 两条路径的安全承诺边界

| 维度 | `Host`（隔离无头 Chromium） | `UserBrowser`（日用 Chrome） |
| --- | --- | --- |
| **核心安全承诺** | 连接前全流量 SSRF / DNS Pinning / 重定向 / 子资源出站防火墙 | 严格限制 Agent 可见与可操作的标签页、CDP 能力边界、零凭据暴露与人工接管 |
| **控制面传输** | 私有 Unix pipe（`--remote-debugging-pipe` fd 3/4） | Chrome Native Messaging（stdio pipe）+ `0600` UDS（强制 `peer_cred().uid() == euid`） |
| **页面驱动方式** | Rust `CdpPage` 经 Pipe 驱动 | Rust `CdpPage` 经 UDS/Native Messaging 驱动扩展单 Tab `chrome.debugger`（受严格白名单约束） |
| **网络出站** | 禁用直连，经强认证本地 Egress Proxy（DNS Pinning）+ CDP `Fetch` URL/重定向校验；原生支持 TLS/HTTP2/Cookie/WS/SSE/HMR | 沿用用户日用 Chrome 自身网络栈；Agent 显式导航受 `OriginPolicy` 与租约 origin 约束，跨源跳转即 `detach` 并撤租 |
| **凭据与隐私** | 独立临时 profile + 每会话独立 `BrowserContext`；浏览器内部正常收发 Cookie，`Sanitizer` 在观测边界彻底脱敏 | 零 `cookies` 权限 + 双层 CDP 白名单禁止读 Cookie/Storage + 原始请求/响应头在扩展内直接剥离；`Handoff` 期间完全 `detach` debugger |

### 相对竞品的架构优势

- 相比 **OpenCode Browse**：吸收其「单 Tab `chrome.debugger` 驱动日用 Chrome」带来的高可靠性与功能完整性，但用 **Native Messaging + `0600` UID 校验 UDS** 取代本地 TCP/WebSocket 中继与手动配对，增加**双层 CDP 白名单 + 扩展内头剥离 + `Handoff` 自动 `detach` + 敏感输入框主动拦截**。
- 相比 **browser-use**：杜绝无认证 `--remote-debugging-port` 与浏览器级全量 CDP 连接；默认零标签页可见；无头 `Host` 具备真正的连接前 DNS Pinning + `CONNECT` 出站策略，而非仅靠事后重置。
- **零反向耦合**：`octoii-browser` 是完全独立的开源项目，不依赖 `octoii` 主仓库任何 crate；Octoii 宿主或其他 MCP 客户端通过 crate 依赖或 MCP stdio 接入。

---

## §2 严格单向 DAG 分层与目录结构

```text
octoii-browser/
├── Cargo.toml
├── AGENTS.md
├── README.md
├── docs/
│   ├── ARCHITECTURE.md
│   └── rfcs/0001-octoii-browser-architecture.md
├── crates/
│   ├── octoii-browser-core/     # L0 纯叶：契约类型、BrowserBackend、OriginPolicy、Sanitizer、CdpMethodPolicy、A11y 压缩
│   ├── octoii-browser-cdp/      # L1 统一 CdpPage 引擎（CdpTransport trait）+ Host 隔离启动器 & 强认证 Egress Proxy
│   ├── octoii-browser-bridge/   # L1.5 Native Messaging + 0600 UDS + TabLease + Handoff + 复用 CdpPage 的 BridgeDaemon/BridgeClient
│   ├── octoii-browser-mcp/      # L2 MCP JSON-RPC stdio 服务端
│   └── octoii-browser-cli/      # L2 统一二进制 `octoii-browser`（mcp / native-host / setup / doctor / CLI）
└── extension/                   # 极薄 Manifest V3 伴生扩展（单 Tab debugger 白名单转发 + Handoff/Cite Shadow DOM UI）
```

### 依赖约束表（严格单向无环 DAG）

| Crate | 允许依赖的内部 Crate | 禁止依赖 |
| --- | --- | --- |
| `octoii-browser-core` | 无 | `tokio`、网络/文件 I/O、OS FFI、其他任意内部 crate |
| `octoii-browser-cdp` | `octoii-browser-core` | `octoii-browser-bridge`、`octoii-browser-mcp`、`reqwest`（出站代理由纯 `tokio::net` 实现） |
| `octoii-browser-bridge` | `octoii-browser-core`、`octoii-browser-cdp`（仅复用 `CdpTransport`/`CdpPage`） | `octoii-browser-mcp` |
| `octoii-browser-mcp` | `octoii-browser-core` | 具体后端实现细节（通过 `Arc<dyn BrowserBackend>` 注入） |
| `octoii-browser-cli` | 全部 L0/L1/L2 crate | 无反向依赖 |

---

## §3 L0 `octoii-browser-core`：核心契约、安全策略与白名单引擎

`octoii-browser-core` 保持零异步运行时绑定、零 I/O、零 OS FFI，全部为纯确定性逻辑，便于单测和跨端复用。

### 3.1 标识与定位类型

- `BrowserLocation`: `Host` | `UserBrowser`
- `ProfileMode`（`Host` 专用）：`Ephemeral`（默认，每次独立临时目录、退出即删）| `Named(String)`（持久化具名隔离 Profile，存于 `0700` 应用数据目录并由 `ProfileLease` 互斥锁保护，适合无人值守工作登录态复用）
- `BrowserHandle`: `{ id: String, location: BrowserLocation, target_id: String, created_at_ms: u64 }`
- `Viewport`: `{ width: u32, height: u32, device_scale_factor: f32 }`（默认 `1280x800 @ 1.0`，强边界校验 `width/height: 320..=4096`, `device_scale_factor: 0.5..=2.0`）
- `ViewportMetrics`: `{ width: u32, height: u32, scroll_x: i32, scroll_y: i32, scroll_width: u32, scroll_height: u32 }`
- `DownloadArtifact`: `{ filename: String, mime_type: String, path: String, size_bytes: u64, blake3_hex: String }`（落盘于 `0700` 隔离下载目录，单文件大小硬上限默认 `32 MiB`，绝不自动执行）
- `OpenRequest`:
  - `url: String`
  - `location: BrowserLocation`
  - `viewport: Option<Viewport>`
  - `label: Option<String>`（用于 UI/Tab Group 标注）
  - `idle_ttl_secs: Option<u64>`（可选覆盖默认 900s）

### 3.2 高信噪比观测模型（`PageView`、`A11yNode`、增量诊断）

- `ObserveRequest`:
  - `include_text: bool`（默认 `true`）
  - `include_a11y: bool`（默认 `true`）
  - `include_screenshot: bool`（默认 `false`）
  - `annotate_screenshot: bool`（默认 `false`，仅在 `include_screenshot == true` 时生效：渲染临时 Set-of-Mark `ref_id` 角标供视觉模型精准定位，截图完成后立即无痕移除）
  - `diag_cursor: Option<u64>`（上次观测返回的 `next_diag_cursor`，仅拉取增量诊断）
  - `max_text_bytes: usize`（默认 `32_768`，硬上限 `256_000`）
  - `max_a11y_nodes: usize`（默认 `250`，硬上限 `1_000`）
  - `max_screenshot_bytes: usize`（默认 `1_048_576`，硬上限 `4_194_304`）
- `A11yNode`:
  - `ref_id: String`（当前 `epoch` 绑定的稳定短引用如 `"e1-1"`, `"e1-2"`）
  - `role: String`
  - `name: String`
  - `value: Option<String>`（仅对密码框/敏感凭据字段置 `None` 或脱敏；普通 `textbox`/`searchbox`/`combobox` 保留经 `Sanitizer` 清洗的当前值，方便 Agent 验证输入状态）
  - `description: Option<String>`
  - `focused: bool`
  - `disabled: bool`
  - `interactive: bool`
  - `in_viewport: bool`（标识元素当前是否处于可视视口内）
  - `parent_index: Option<usize>`（扁平数组索引，避免深层递归栈溢出）
- **A11y 语义压缩规则（纯函数，位于 `octoii-browser-core`）**：
  - 丢弃 `ignored`、无语义容器（`none`、`generic`、`InlineTextBox`、`LineBreak`）以及文本与父节点 `name` 完全重复的 `StaticText`；
  - 保留全部可交互元素、地标（`main`/`navigation`/`form`/`dialog`/`region`）、标题、表格/列表结构与独立文本节点；
  - 压缩后的树重映射 `parent_index`，使默认 `250` 节点预算的有效页面覆盖面扩大 5–10 倍。
- `DiagnosticsBatch`:
  - `console: Vec<ConsoleEntry>`（`seq`, `level`, `text`, `timestamp_ms`）
  - `page_errors: Vec<PageError>`（`seq`, `message`, `source`, `timestamp_ms`）
  - `network: Vec<NetworkEntry>`（`seq`, `method`, `url`, `status`, `resource_type`, `failed_reason`, `timestamp_ms`；绝不包含请求/响应头或响应体）
- `ScreenshotArtifact`:
  - `mime_type: String`（固定 `"image/png"`）
  - `width: u32`
  - `height: u32`
  - `png_bytes: Vec<u8>`（序列化时使用 base64 辅助模块，反序列化前强校验 PNG 解码与尺寸边界）
  - `blake3_hex: String`
- `PageView`:
  - `handle: BrowserHandle`
  - `url: String`（已脱敏）
  - `title: String`
  - `epoch: u64`（每次导航或 A11y 树刷新递增，`ref_id` 严格绑定当前 epoch）
  - `viewport: ViewportMetrics`
  - `text: Option<String>`
  - `text_truncated: bool`
  - `a11y: Vec<A11yNode>`
  - `a11y_truncated: bool`
  - `screenshot: Option<ScreenshotArtifact>`
  - `downloads: Vec<DownloadArtifact>`（自上次观测以来在该会话中完成的受控下载产物）
  - `diagnostics: DiagnosticsBatch`
  - `next_diag_cursor: u64`
  - `handoff: Option<HandoffState>`

### 3.3 封闭动作集（`BrowserAction`）

动作枚举封闭且可审计，禁止任意未分类原始协议直通；**两种后端使用同一个 `CdpPage` 实现封闭动作集。任意页面 Eval 仅限隔离 Host。**

- `Navigate { url: String }`
- `Back`
- `Forward`
- `Reload { ignore_cache: bool }`
- `Click { ref_id: String, button: MouseButton, click_count: u8 }`
- `Type { ref_id: String, text: String, clear_first: bool, submit: bool }`
- `Press { key: String, modifiers: BTreeSet<KeyModifier> }`
- `Select { ref_id: String, values: Vec<String> }`
- `Hover { ref_id: String }`
- `Scroll { delta_x: i32, delta_y: i32, ref_id: Option<String> }`
- `Upload { ref_id: String, paths: Vec<String> }`：默认拒绝。宿主配置上传目录后，逐路径 canonicalize，仅向 Chromium 传入允许目录内的普通文件，并执行敏感表单检查。
- `Resize { viewport: Viewport }`
- `Dialog { accept: bool, prompt_text: Option<String> }`
- `Wait { condition: WaitCondition, timeout_ms: Option<u64> }`（硬上限 `30_000` ms）
  - `WaitCondition`: `Text { text: String }` | `UrlContains { substring: String }` | `NetworkIdle { quiet_ms: u64 }` | `Load`
- `Eval { script: String, approval_digest: String }`

`Eval` 强约束：调用方必须提供 `approval_digest == eval_digest(&script)`（32 字节 BLAKE3 的小写 hex）。后端执行前必须再次核验摘要；不匹配则直接返回 `BrowserError::EvalApprovalMismatch`。BLAKE3 绑定脚本原文，审批由可信宿主单独授予。Host 实施启动方预批准的摘要白名单，UserBrowser 不执行任意页面脚本。

`ActionResult`: `{ value: Option<Value>, spawned_handle: Option<BrowserHandle>, download: Option<DownloadArtifact> }`——当点击或提交触发策略允许的弹窗/新标签页（`target="_blank"` / `window.open`）或完成文件下载时，自动纳管并在结果中返回对应句柄或下载产物。

### 3.4 人工接管模型（`Handoff`）

- `HandoffReason`: `Login` | `TwoFactor` | `Passkey` | `Captcha` | `Payment` | `Permission` | `Custom(String)`
- `HandoffRequest`: `{ reason: HandoffReason, instructions: String, timeout_secs: Option<u64> }`
- `HandoffState`:
  - `Active`
  - `WaitingForHuman { handoff_id: String, reason: HandoffReason, instructions: String, started_at_ms: u64 }`
  - `Resumed { handoff_id: String, resolved_at_ms: u64 }`
  - `Reclaimed { handoff_id: String, resolved_at_ms: u64 }`
- `HandoffResolution`: `Continue` | `Reclaim`

### 3.5 `OriginPolicy`（默认 Fail-Closed Origin & SSRF 防火墙）

`OriginPolicy` 用于两条路径的 URL 判定，以及 `Host` 的连接前 DNS Pinning / 隧道判定：

1. **Scheme 白名单**：`open` / `Navigate` 仅允许 `http` 与 `https`（可选 `allow_about_blank: bool`，默认 `false`）。一律拒绝 `file:`、`chrome:`、`chrome-extension:`、`edge:`、`javascript:`、`data:`、`blob:`、`ftp:`。
2. **SSRF 地址封锁**（同时检查 host 字面量与解析后的全部 `IpAddr`）：
   - 拒绝链路本地与云元数据网段：`169.254.0.0/16`、`fe80::/10`、`100.64.0.0/10`（CGNAT）。
   - 拒绝未指定/组播/文档/保留地址：`0.0.0.0/8`、`::/128`、multicast、IPv6 特殊前缀。云元数据的 IPv6 地址（如 EC2 的 `fd00:ec2::254`）独立硬拒。
   - 默认拒绝私网地址（RFC1918 `10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16` 与 IPv6 ULA `fc00::/7`），除非 `allow_private_network: true` 显式开启。
   - 回环地址（`localhost`、`*.localhost`、`127.0.0.0/8`、`::1` 及 IPv4-mapped IPv6 `::ffff:127.0.0.0/104`）：默认全部拒绝，**仅放行** `allowed_loopback_ports: BTreeSet<u16>` 中显式登记的端口（用于本地开发预览与 Octoii `HostPort`）。
   - 对 IPv4-mapped IPv6（`::ffff:a.b.c.d`）先解包为 IPv4 再执行上述全部规则；DNS 返回为空或混合公私网地址时一律拒绝。
3. **`AllowedOrigins` 与隧道判定**：
   - `check_url(raw)`：若 `allowed_origins` 非空，仅匹配列表内 origin（或命中 `allowed_loopback_ports` 的 loopback origin）才放行；默认 `OriginMode::AllowlistOnly` 且列表为空时 fail-closed；开放公网浏览须显式构造 `OriginPolicy::public_internet()`（仍保留全套 SSRF 与 scheme 防护）。
   - `check_tunnel_target(host, port)`：专供 `Host` Egress Proxy 的 HTTP `CONNECT`（承载 `https://`、`ws://`、`wss://`）使用，按 `host + port` 校验 `allowed_loopback_ports`、`allowed_origins` 与字面量 IP 规则，再结合 `check_resolved_ips` 做 Pinned IP 拨号。
4. **`UserLent` 显式借出规则（`check_user_lent_url(raw)`）**：
   - 当用户在日用 Chrome 弹窗主动点击 **`Lend this tab`** 时，该显式手势本身即构成对该单页精确 origin 的人工授权——允许借出企业内网（RFC1918）或本地管理台，**无需**提前在 CLI 预配 `--allow-origin` / `--allow-private-network`；
   - 但依然硬性拒绝非 `http`/`https` scheme、含内嵌凭据的 URL、以及云元数据/链路本地地址（`169.254.0.0/16`、`fe80::/10`、`0.0.0.0/8`、`::/128`）。
   - `AgentOwned` 须由扩展弹窗或可信宿主批准精确 origin。默认 Native Messaging 策略允许通过借出地址检查的本地和内网站点。管理员配置的外部策略继续约束此类授权。

### 3.6 `Sanitizer`（确定性观测脱敏与有界截断）

`Sanitizer` 作用于**所有离开浏览器进入 Agent 的观测/诊断/返回值边界**（绝不误用于破坏 `Host` 浏览器内部正常的 HTTP Cookie/CSRF 传输）：

- `sanitize_url(raw: &str) -> String`：剥离 `username`/`password`，敏感查询参数值替换为 `[REDACTED]`。
- `sanitize_headers(headers: &[(String, String)]) -> Vec<(String, String)>`：移除 `cookie`、`set-cookie`、`authorization`、`proxy-authorization`、`x-api-key`、`x-auth-token`、`x-csrf-token`、`x-xsrf-token`。
- `sanitize_text(input: &str, max_bytes: usize) -> (String, bool)`：移除非法控制字符（保留 `\n`、`\t`），剥离内联 `Bearer <token>` / `Basic <b64>` 凭据模式，并在 UTF-8 字符边界安全截断。
- `eval_digest(script: &str) -> String`：`blake3::hash(script.as_bytes()).to_hex().to_string()`。

### 3.7 `CdpMethodPolicy`（`UserBrowser` 双层 CDP 安全白名单）

在 `octoii-browser-core` 中以常量表定义 `UserBrowser` 允许的 CDP 方法与事件白名单（并在黄金测试中校验 `extension/src/cdp-policy.ts` 与其 1:1 完全一致）：

- **允许转发的 CDP 方法（Allowlist，未列出一律拒绝）**：
  - `Page`: `enable`, `getFrameTree`, `createIsolatedWorld`, `navigate`, `reload`, `getNavigationHistory`, `navigateToHistoryEntry`, `captureScreenshot`, `handleJavaScriptDialog`, `setLifecycleEventsEnabled`, `stopLoading`
  - `DOM`: `enable`, `getDocument`, `describeNode`, `resolveNode`, `focus`, `getNodeForLocation`, `setFileInputFiles`, `scrollIntoViewIfNeeded`
  - `Accessibility`: `enable`, `getFullAXTree`
  - `Runtime`: `enable`, `evaluate`, `callFunctionOn`, `releaseObject`, `releaseObjectGroup`
  - `Input`: `dispatchMouseEvent`, `dispatchKeyEvent`, `insertText`
  - `Network`: `enable`
  - `Emulation`: `setDeviceMetricsOverride`, `clearDeviceMetricsOverride`
- **明确封禁的高危方法（黄金测试强制断言拒绝）**：
  - `Network.getCookies`, `Network.getAllCookies`, `Network.setCookie`, `Network.deleteCookies`, `Network.getResponseBody`, `Network.getRequestPostData`, `Network.setExtraHTTPHeaders`
  - `Storage.*`, `DOMStorage.*`, `IndexedDB.*`, `CacheStorage.*`
  - `Browser.*`, `Target.*`, `Fetch.*`, `SystemInfo.*`, `Security.*`
- **允许回传的 CDP 事件（Allowlist，且扩展侧先剥离敏感字段）**：
  - `Page.frameNavigated`, `Page.navigatedWithinDocument`, `Page.lifecycleEvent`, `Page.javascriptDialogOpening`, `Page.javascriptDialogClosed`
  - `Runtime.executionContextsCleared`, `Runtime.consoleAPICalled`, `Runtime.exceptionThrown`
  - `Network.requestWillBeSent`（扩展内删除 `request.headers` 与 `request.postData` 后再回传）
  - `Network.responseReceived`（扩展内删除 `response.headers` 后再回传）
  - `Network.loadingFailed`
  - **永不转发**：`Network.requestWillBeSentExtraInfo`、`Network.responseReceivedExtraInfo` 等一切含原始 Cookie / Auth 头的事件。

### 3.8 `BrowserBackend` Trait 与错误体系

- 保持 `BoxFuture<'a, Result<T, BrowserError>>` 对象安全设计（零 `async-trait` 依赖）：
  - `location`, `open`, `observe`, `act`, `request_handoff`, `wait_handoff`, `close`, `list`
- `BrowserError`（`thiserror`）：
  - `PolicyDenied(String)`, `InvalidUrl`, `TabNotLeased`, `HandleNotFound`, `StaleElementRef`, `ElementObscured(String)`, `HandoffRequired(HandoffReason)`, `HandoffPending`, `HandoffReclaimed`, `EvalApprovalMismatch`, `PayloadTooLarge`, `Timeout`, `BackendUnavailable(String)`, `Protocol(String)`, `Io(String)`。

---

## §4 L1 `octoii-browser-cdp`：统一 CDP 页面引擎 + 最优无头 `Host`

### 4.1 统一页面引擎：`CdpTransport` 与 `CdpPage`

`octoii-browser-cdp` 将所有页面观测与交互逻辑收口到 `CdpPage<T: CdpTransport>`，供 `HostBackend` 与 `BridgeDaemon` 共同复用：

```rust
pub trait CdpTransport: Send + Sync {
    fn call(&self, method: &'static str, params: Value) -> BoxFuture<'_, Result<Value, BrowserError>>;
}
```

`CdpPage` 统一提供以下生产级能力：

1. **高信噪比观测与多帧/Shadow DOM 穿透**：
   - 通过 `Page.getFrameTree` 枚举顶层及同源/策略允许的 subframe，结合 `Accessibility.getFullAXTree(frameId)` 与 `DOM.describeNode(pierce: true)` 穿透 **Shadow DOM** 与允许源内的 **iframe**；
   - 调用 `octoii-browser-core` 的 A11y 语义压缩器裁剪结构噪声，并为每个节点计算 `in_viewport` 与唯一 `ref_id`（`e{epoch}-{n}`，映射到 `(frame_id, backend_node_id)`）；
   - 通过 `Page.createIsolatedWorld` 安全读取文档标题、正文文本与 `ViewportMetrics`（`scroll_x/y`, `scroll_width/height`），并校验 `location.href` 未发生 TOCTOU 跳转；
   - 按 frame 有界并发解析可访问性句柄，随后批量读取几何与敏感字段状态，并成组释放句柄。扩展保留页面读写命令的 origin 与 document 复核。
   - **精准敏感字段脱敏**：仅对 `input[type="password"]`、`autocomplete` 含 `current-password` / `new-password` / `one-time-code` / `cc-*` 的输入框隐藏 `value`，普通文本框保留脱敏后的当前值；
   - **可选 Set-of-Mark 截图**：当 `annotate_screenshot == true` 时，在隔离 world 注入临时无交互覆盖层绘制 `ref_id` 角标 → `Page.captureScreenshot` → `finally` 立即清除覆盖层 → `ScreenshotArtifact::from_png` 校验 PNG 头/尺寸/预算并计算 BLAKE3。
2. **高可靠动作执行与安全护栏**：
   - **敏感输入主动拦截**：`Click` / `Type` / `Press` 目标若命中 `password`、`one-time-code`、`cc-*` 或 CAPTCHA 表单，立即返回 `BrowserError::HandoffRequired(reason)`，引导 Agent 调用 `browser.handoff`；
   - **Actionability / Hit-test 校验**：`Click` / `Hover` 先滚动元素入视口，校验非零可见矩形，并用 `DOM.getNodeForLocation` 确认点击坐标落在该元素或其后代上；若被弹窗/遮罩阻挡则返回 `BrowserError::ElementObscured`，而非静默误点；
   - **原生可信输入**：`Input.dispatchMouseEvent`、`Input.insertText`、`Input.dispatchKeyEvent`、`DOM.setFileInputFiles`、`Page.handleJavaScriptDialog` 全走原生 CDP（`isTrusted: true`）；
   - **Post-action Settle**：`Click`、`Type(submit: true)`、`Press(Enter)` 执行后进行短上限（默认 250ms，可被新导航或 DOM/网络静默提前结束）的收敛等待，降低读到半渲染态的概率；
   - **显式 `Wait` 动作**：支持 `Text`、`UrlContains`、`NetworkIdle`、`Load`，硬上限 `30_000` ms，消除 Agent 反复轮询 `observe` 的空转；
   - **增量诊断**：环形缓冲（500 console / 200 pageerror / 500 network）分配单调 `seq: u64`，按 `diag_cursor` 增量输出并经 `Sanitizer` 清洗。

### 4.2 `HostBackend`：隔离无头 Chromium 启动器与生命周期

1. **可执行文件探测**：按顺序检查 `OCTOII_BROWSER_CHROME_BIN` 及平台常见路径（Chrome/Chromium/Brave/Edge）。
2. **`ProfileLease`、`ProfileMode` 与进程组清理**：
   - 支持 `ProfileMode::Ephemeral`（默认，在 `0700` 临时根目录下创建独立 `user-data-dir`，退出即删）与 `ProfileMode::Named(name)`（持久化隔离 Profile，存于 `0700` 用户数据目录，供无人值守工作登录态长期复用，避免干扰日用 Chrome）；
   - 两种模式均写入 `0600` `lease.json`（含 `pid` 与时间戳）防止双进程并发损坏同一 Profile，启动前清理已死亡 PID 残留的临时目录。Named Profile 以 `flock` 独占锁为准，陈旧 PID 记录不会阻止重新打开；
   - `shutdown` / `Drop` 先短超时发送 `Browser.close`，再向独立进程组发送 `kill(-pgid, SIGKILL)` 并回收进程；`Ephemeral` 模式额外删除临时目录。
3. **懒启动、单进程池、`BrowserContext` 隔离、受控下载与弹窗纳管**：
   - `HostBackend` 按需懒启动单个隔离 Chromium 进程，空载超过空闲阈值自动回收进程（平时零常驻内存）；
   - `Ephemeral` 模式下，每次 `open` 调用 `Target.createBrowserContext({ disposeOnDetach: true })` 创建独立隐身上下文，确保不同任务之间 **Cookie / LocalStorage / IndexedDB / Cache 完全隔离**，同时新建标签耗时 `< 50ms`；`Named` 模式下复用该具名 Profile 的默认持久化上下文；
   - **受控文件下载**：通过 `Browser.setDownloadBehavior({ behavior: "allowAndName", downloadPath: <0700_isolated_dir>, eventsEnabled: true })` 接收下载并校验单文件大小硬上限，完成后产出 `DownloadArtifact`（含 BLAKE3 摘要），绝不自动打开或执行；
   - **弹窗自动纳管**：通过 `Target.setAutoAttach` 暂停新 target，启用 `Fetch` 门禁后再恢复执行。由活跃目标派生的弹窗（`target="_blank"` / `window.open`）在首个文档通过 `OriginPolicy` 后注册句柄，经 `ActionResult.spawned_handle` 返回给 Agent；越界弹窗立即关闭。
4. **进程隔离参数**：
   - `env_clear()` 后仅注入最小安全变量（`PATH`, `HOME`, `TMPDIR`, `LANG`）；
   - `pre_exec` 中 `setsid()` + `dup2` 两条私有匿名管道至 fd 3/4；
   - 启动参数包含 `--headless=new`, `--remote-debugging-pipe`, `--user-data-dir=<dir>`, `--proxy-server=http://127.0.0.1:<ephemeral_port>`, `--proxy-bypass-list=<-loopback>`, `--host-resolver-rules=EXCLUDE 127.0.0.1, MAP * ~NOTFOUND`, `--force-webrtc-ip-handling-policy=disable_non_proxied_udp`, `--disable-quic`, `--no-first-run`, `--disable-background-networking`, `--disable-sync`, `--disable-extensions`, `--password-store=basic`, `--use-mock-keychain`, `--mute-audio`。**严禁**出现 `--remote-debugging-port`。

### 4.3 `Host` 强认证本地 Egress Proxy + CDP `Fetch` 双层出站防火墙

为同时获得 **100% 原生 Chromium 网络能力**（真实 TLS 指纹、HTTP/2、CookieJar、CSRF、WebSocket、SSE、Vite/Next.js HMR、大流式响应）与 **100% 连接前 SSRF / DNS-rebinding 封锁**，`Host` 采用双层出站架构（零 `reqwest` 依赖，纯 `tokio::net` 实现）：

1. **强认证纯出站代理（`EgressProxy`）**：
   - 绑定 `127.0.0.1:0`（临时随机端口），仅负责出站转发，不暴露任何控制 API；
   - 每次启动通过 `getrandom` 生成 256-bit 随机 `username:password` 凭据；所有未携带匹配 `Proxy-Authorization`（常量时间比较）的连接立即返回 `407 Proxy Authentication Required` 并断开；
   - 凭据**绝不写入命令行参数**，而是通过私有 CDP pipe 响应 `Fetch.authRequired`（`source == "Proxy"`）以 `Fetch.continueWithAuth` 注入 Chromium；
   - **`CONNECT host:port` 隧道**（承载 `https://`、`ws://`、`wss://`）：校验 `OriginPolicy::check_tunnel_target(host, port)` → 异步 DNS 解析 → `OriginPolicy::check_resolved_ips` → **直接拨号已校验的 Pinned `SocketAddr`** → `tokio::io::copy_bidirectional` 透传原生字节流；
   - **明文 `http://` 代理请求**（如本地开发预览 `http://127.0.0.1:5173`）：校验 `OriginPolicy::check_url` → DNS 解析校验 → 拨号 Pinned `SocketAddr` → 剥离 `Proxy-Authorization`/`Proxy-Connection` 并将 `Connection: close` 转发至目标（消除 HTTP 请求走私面），**完整保留 `Cookie`、`Set-Cookie`、`Authorization`、`X-CSRF-Token` 等浏览器自身会话头**。
2. **CDP `Fetch` URL 与重定向门禁**：
   - 每个 target 启用 `Fetch.enable({ patterns: [{ urlPattern: "*", requestStage: "Request" }], handleAuthRequests: true })`；
   - 收到 `Fetch.requestPaused` 时快速校验精确 URL（scheme、origin、重定向目标）：合法则调用 `Fetch.continueRequest`（由 Chromium 原生发往 `EgressProxy`，零响应体 base64 搬运），违规则调用 `Fetch.failRequest(BlockedByClient)`；
   - 收到 `Fetch.authRequired` 且 `source == "Proxy"` 时，仅在校验目标属于当前 Egress Proxy 时响应随机凭据；其他认证质询一律取消，防止凭据泄露。

---

## §5 L1.5 `octoii-browser-bridge`：Native Messaging + `0600` UDS + Tab Lease + 共享 `CdpPage`

### 5.1 统一帧协议（Native Messaging 与 UDS 共用编解码）

- 帧格式：`[4-byte little-endian u32 length][UTF-8 JSON bytes]`。
- 长度硬上限：
  - Host → Extension（stdout）：`1_048_576` 字节（1 MiB，严格遵守 Chromium Native Messaging 上限；Host 发给扩展的仅为轻量 CDP 指令与控制消息）。
  - Extension → Host（stdin）与 UDS 双向：`8_388_608` 字节（8 MiB，确保 4 MiB PNG 经 base64 编码 + JSON 包装后完整传输且防止 OOM）。
- 顶层消息结构 `BridgeFrame`：
  - `Request { id: u64, method: BridgeMethod, params: serde_json::Value }`
  - `Response { id: u64, ok: bool, result: Option<serde_json::Value>, error: Option<BridgeErrorPayload> }`
  - `Event { event: BridgeEvent }`（`ExtensionHello`, `PolicyChanged`, `TabLent`, `TabNavigated`, `TabReclaimed`, `TabClosed`, `HandoffResolved`, `CiteSelected`, `CdpEvent`）

### 5.2 `0600` UDS 守护与 Peer UID 认证

- 默认路径解析：显式 `--socket` / `OCTOII_BROWSER_SOCKET` 优先；Linux 使用 `$XDG_RUNTIME_DIR/octoii-browser/bridge.sock`，macOS 使用 `$TMPDIR/octoii-browser-<uid>/bridge.sock`（`0o700` 目录，启动前校验 owner == 当前 UID 且无 group/other 写权限）。
- 仅在确认旧 socket 无活跃监听者时清理陈旧文件，绑定后立即 `chmod 0o600`。
- 每个新接入的 `UnixStream` 立即执行 `peer_cred()` 校验 `cred.uid() == current_euid()`，不匹配直接断开。

### 5.3 守护进程承载 `CdpPage` 与 `TabLeaseTable`

**关键设计**：`CdpPage<NativeTabTransport>` 运行在长驻的 `BridgeDaemon` 内部，而不是短命的 CLI 进程中：
- UDS 客户端（`BridgeClient` / MCP / 直连 CLI）**只能调用封闭的 `BrowserBackend` RPC**（`open` / `observe` / `act` / `handoff` / `close` / `list`），绝不能向守护进程发送原始 CDP 指令；
- 跨多次 CLI 调用时，`epoch`、`ref_map`、增量诊断缓冲与 `Handoff` 状态全部在 `BridgeDaemon` 内保持连贯。

`TabLeaseTable` 是访问控制的唯一真相源：
- 每个租约绑定一个精确 Origin，并持有一个 `CdpPage<NativeTabTransport>` 实例：
  - `AgentOwned { idle_ttl: Duration }`：由 `open` 创建，放入折叠的 `"Octoii Agents"` Tab Group，受 `OriginPolicy` 约束（支持本地弹窗预授权，也支持经受信任宿主发起的**远程站点临时放行 Remote Origin Grant**——因单 Tab `chrome.debugger` 不依赖物理点击扩展弹窗，人在外也可通过手机审批让 Agent 在折叠组中打开新标签并继承日用 Chrome 登录态），空闲超时自动 `detach` 并关闭标签页；
  - `UserLent`：由用户在扩展弹窗点击 `Lend this tab` 显式授予，经 `OriginPolicy::check_user_lent_url` 校验安全边界后**动态放行该单页精确 Origin**（支持企业内网与本地后台），跨源跳转自动 `detach` 并撤租，`close` 时仅归还租约不关闭用户标签页；
  - **弹窗自动纳管**：监听由已租用标签页派生的子标签（`openerTabId` 命中租约）；若新页落在允许的 origin 内，自动并入 `"Octoii Agents"` 组、附着 `debugger` 并通过 `ActionResult.spawned_handle` 返回。
- **核心不变量**：
  - 扩展严禁上报未授权标签页列表；
  - `BridgeDaemon` 在执行任何操作前先查 `TabLeaseTable`，未命中返回 `BrowserError::TabNotLeased`；
  - `NativeTabTransport::call` 发送指令前先过 `CdpMethodPolicy::is_allowed_method(method)`。

### 5.4 Handoff 状态机（含自动 `debugger.detach`）

```text
Active (debugger attached)
   │
   ├── request_handoff ──▶ WaitingForHuman (chrome.debugger.detach 立即断开!)
   │                              │
   │                              ├── Continue (回到租约 origin + re-attach) ──▶ Active (Resumed)
   │                              └── Reclaim / TabClosed / Timeout ───────────▶ Reclaimed (lease revoked)
```

- 进入 `WaitingForHuman` 后：
  - 守护进程向扩展发送 `handoff.begin`，扩展**立刻执行 `chrome.debugger.detach({ tabId })`**，置顶窗口激活该标签页，并通过 `chrome.scripting` 挂载 Shadow DOM 顶部状态条（展示原因、说明与 `Continue` / `Reclaim` 按钮；若当前页不允许注入则弹窗仍可操作）；
  - 等待期间浏览器侧完全没有 debugger 附着（用户输密码/Passkey/过 Cloudflare CAPTCHA 零窥探、零反爬干扰），同时 `BridgeDaemon` 拒绝一切 `act` 请求（返回 `BrowserError::HandoffPending`），`observe` 仅返回 `HandoffState`；
  - 人工可在接管期间跳转到第三方 IdP 登录页；只有回到租约 Origin 并点击 `Continue` 后，扩展重新 `chrome.debugger.attach({ tabId })` 并唤醒 `wait_handoff`（`tokio::sync::watch`）。

### 5.5 `BridgeClient`

实现 `octoii_browser_core::BrowserBackend`（`location() == BrowserLocation::UserBrowser`），作为极薄 UDS 客户端连接 `BridgeDaemon`，自动处理连接超时与错误映射。

---

## §6 L2 `octoii-browser-mcp` & `octoii-browser-cli`

### 6.1 `octoii-browser-mcp`（MCP JSON-RPC 2.0 over stdio）

标准换行分隔 JSON-RPC 2.0：
- 生命周期：`initialize`、`notifications/initialized`、`ping`、`tools/list`、`tools/call`。
- 暴露 6 个工具（JSON Schema 由 `octoii-browser-core` 类型自动派生，严格与反序列化一致）：
  1. `browser.open`
  2. `browser.observe`（含 `viewport` 滚动摘要、压缩 `a11y`、增量 `diagnostics`、可选 `annotate_screenshot`；带截图时返回结构化文本块 + `{ type: "image", data, mimeType: "image/png" }`）
  3. `browser.act`（封闭动作含 `Wait`；Host 的 `Eval` 核对 `approval_digest` 与宿主批准；命中密码/验证/支付字段时返回 `HandoffRequired` 引导调用 `browser.handoff`）
  4. `browser.handoff`
  5. `browser.close`
  6. `browser.list`

### 6.2 `octoii-browser-cli`（统一二进制 `octoii-browser`）

- `octoii-browser mcp [--backend host|user|auto] [--profile <name>] [--approve-eval-digest <digest>]... [--allow-origin <pattern>]... [--allow-loopback-port <port>]... [--allow-public-internet] [--allow-private-network] [--allow-upload-dir <dir>]... [--socket <path>]`
- `octoii-browser native-host [--socket <path>] [--allow-origin <pattern>]... [--allow-loopback-port <port>]... [--allow-public-internet] [--allow-private-network] [--allow-upload-dir <dir>]...`（同时支持 Chrome 唤起时通过 `argv[1]` 以 `chrome-extension://` 开头自动路由进入 `native-host` 模式。Chrome 唤起时可通过其启动环境的 `OCTOII_BROWSER_UPLOAD_DIRS` 指定按冒号分隔的上传目录。）
- `octoii-browser setup [--browser chrome|arc|brave|edge|chromium|all] --extension-id <32-char-id> [--dry-run] [--binary <path>]`
- `octoii-browser doctor [--socket <path>] [--json]`
- 直连子命令（支持 `--json`）：`open`、`observe`、`act`、`handoff`、`close`、`list`。

---

## §7 `extension/`：极薄 Manifest V3 Chromium 伴生扩展

### 7.1 权限红线

`extension/manifest.json`（`manifest_version: 3`）**严格仅申请以下权限**：

```json
{
  "manifest_version": 3,
  "name": "Octoii Browser Bridge",
  "version": "0.1.0",
  "permissions": [
    "nativeMessaging",
    "tabs",
    "tabGroups",
    "debugger",
    "scripting",
    "storage"
  ],
  "optional_host_permissions": [
    "http://*/*",
    "https://*/*"
  ],
  "background": {
    "service_worker": "dist/background.js",
    "type": "module"
  },
  "action": {
    "default_popup": "popup.html"
  }
}
```

- **绝对禁止**：`cookies`、`webRequest`、`webRequestBlocking`、`history`、`bookmarks`、`clipboardRead`、`management`、`host_permissions`（含 `<all_urls>`）。
- `debugger` 权限仅按需对已租用的单个 `tabId` 调用 `chrome.debugger.attach({ tabId }, "1.3")`；未租用标签页永不 attach。
- `scripting` 权限仅用于挂载极薄的 Shadow DOM `Handoff Banner` 与 `Cite` 元素拾取器，不再承担任何页面自动化操作。

### 7.2 模块组成（极致精简）

- `extension/src/cdp-policy.ts`：与 Rust `octoii-browser-core::CdpMethodPolicy` 逐项一致的 CDP 方法白名单、事件白名单与事件敏感字段剥离函数（`Network.requestWillBeSent` / `Network.responseReceived` 在发送前直接删除 `headers` 与 `postData`）。
- `extension/src/protocol.ts` & `extension/src/native.ts`：Native Messaging 帧通信与指数退避重连。
- `extension/src/background.ts`：
  - 维护 `leasedTabs: Map<number, LeaseMeta>`，启动仅上报 `ExtensionHello`，绝不枚举未授权标签页；
  - `open`：校验 `AllowedOrigins` → 在折叠 `"Octoii Agents"` Tab Group 中创建后台标签页 → 等待导航落定同源 → `chrome.debugger.attach({ tabId }, "1.3")`；
  - `lend`（来自 popup）：校验当前激活标签页为合法 HTTP(S) 页 → `chrome.debugger.attach({ tabId }, "1.3")` → 上报 `TabLent`；
  - `cdp.call`：校验 `tabId` 在 `leasedTabs` 且未处于 `handoff` + 校验 `cdp-policy.ts` 方法白名单 + 校验顶层 URL 仍属租约 origin → 调用 `chrome.debugger.sendCommand`；
  - `chrome.debugger.onEvent`：仅转发在白名单内且已剥离敏感头的事件为 `CdpEvent`；
  - `chrome.debugger.onDetach`（用户手动点 Chrome 顶部取消调试条或标签关闭）：立即撤销租约并上报 `TabReclaimed` / `TabClosed`；
  - `handoff.begin`：**立即 `chrome.debugger.detach({ tabId })`**，激活聚焦该标签页，挂载 Shadow DOM Handoff Banner；用户点 `Continue` 且页面回到租约 origin 时重新 `attach` 并上报 `HandoffResolved`；
  - 跨源跳转监测：非 `Handoff` 期间顶层导航离开租约 origin 时，立即 `detach` + 撤销租约并上报 `TabReclaimed`。
- `extension/src/overlay.ts`：仅包含 Shadow DOM 隔离的顶部 Handoff Banner 与 `Cite` 元素拾取器（彻底删除原手搓 DOM 自动化逻辑）。
- `extension/popup.html` & `extension/src/popup.ts`：连接状态、活跃 Agent 标签计数、`Lend this tab` / `Reclaim` / `Continue`、`Cite` 与 `AllowedOrigins` 管理。

---

## §8 远程无人值守与零知识凭据架构（Phase 2：已合并纳入 `v0.0.2` / [RFC-0002](0002-agent-os-interop.md)）

> 本节规划的 `SecretFill`、`HandoffScreencast`、Agent 专用 Passkey 代理与 `AuditSink` 已与 Octoii Agent-OS 互通契约一并细化并纳入 [RFC-0002: `v0.0.2`](0002-agent-os-interop.md) 统一落地。当前线协议、接管控制面和软件 Passkey 审批边界以 RFC-0002 为准。

为支持「人在外通过手机指挥本机 Agent 完成需登录/2FA/Passkey/CAPTCHA 流程的任务」，在 Phase 1 底座稳定后按以下零知识、显式审批架构演进，不破坏 §0 的任何安全红线：

### 8.1 双模 Handoff（本地 + 远程）

1. **本地模式（人在电脑前）**：保持 §5.4 行为——进入 `WaitingForHuman` 立刻 `chrome.debugger.detach`，聚焦 Chrome 标签，由用户本地操作后点 `Continue`。
2. **远程模式（人在手机端）**：
   - **零知识凭据 / OTP 注入（`SecretFill`）**：
     - 浏览器已由 Chrome Password Manager 自动填充表单时，经用户远程审批确认后允许提交（`password` 字段值仍对 Agent 屏蔽）；
     - 未自动填充或需要 6 位 OTP / 密码时，支持从受信任密钥源（1Password CLI `op`、Bitwarden `bw`、macOS Keychain 或手机端 `request_secret`）直接向 Rust 守护进程提供密文 → Rust 通过 CDP `Input.insertText` 填入指定元素并提交。**明文永不进入 LLM 上下文、日志、诊断或 `PageView`**。
   - **远程实时画面接管（`HandoffScreencast`）**：
     - 遇到需要视觉交互的 CAPTCHA / 滑块 / OAuth 勾选时，守护进程在 `WaitingForHuman` 状态下提供受控的 `Page.startScreencast` 帧流与**仅限人类终端来源**的坐标点击/滚轮/按键通道（经 Octoii / T3 认证加密通道承载，绝不裸露 TCP 端口）；期间 Agent 的 `act` 依然保持 `HandoffPending` 锁定，用户操作完毕点 `Continue` 恢复 Agent。

### 8.2 可撤销的 Agent 专用 Passkey 代理（CDP `WebAuthn`）

- **明确边界**：绝不尝试绕过 macOS Secure Enclave / 个人 iCloud Touch ID Passkey，也绝不读取用户硬件密钥。
- **可选专用 Passkey 机制**：面向支持绑定多把 Passkey 的现代站点（GitHub、Google、Stripe、Cloudflare、Linear 等），允许用户显式注册一把独立可吊销的 **Octoii Agent Key**（私钥加密存于本机 OS Keychain，LLM 不可读）。
- 当站点发起 WebAuthn 登录质询时：
  1. 后端暂停并向用户手机发起明确审批（展示目标站点与账号）；
  2. 用户在手机端生物识别确认后，Rust 后端单次解锁该站点凭据，通过 CDP `WebAuthn.enable` + `WebAuthn.addVirtualAuthenticator` + `WebAuthn.addCredential` 完成该次加密签名；
  3. 签名完成立即卸载虚拟认证器并清空内存密钥。*(强制要求硬件厂商 AAGUID 证明的高敏站点自动回落至远程 Handoff。)*

### 8.3 全链路脱敏审计流（`AuditSink`）

每次 `open`、`act`、`handoff`、`SecretFill`、`PasskeyAssert` 与 `download` 均产出一条结构化脱敏审计记录（`timestamp_ms`, `location`, `origin`, `action_kind`, `approval_source`, `artifact_blake3`），严禁落盘密码、OTP 或 Cookie，供宿主（如 Octoii 时间线）事后完整回溯。

---

## §9 与 Octoii 宿主的集成契约（供后续接入）

本仓库不修改也不依赖 `/Users/devxiyang/code/devxiyang/octoii`。未来 Octoii 接入只需在 `octoii-daemon` 中编写薄适配层：

1. 将 Octoii 的 `HostPort` 列表注入 `OriginPolicy.allowed_loopback_ports`；
2. 将 `BrowserAction::Eval` 的 `eval_digest` 与 `UserBrowser` 的远程站点放行（Remote Origin Grant）接入 Octoii `Gate` 审批流；
3. 将 `HandoffState::WaitingForHuman` 与 `BrowserError::HandoffRequired` 映射为 Octoii `ProcState::Blocked` 并在桌面/手机 UI 展示引导卡片（Phase 2 接入 `SecretFill` / `HandoffScreencast` / `PasskeyAssert`）；
4. 将 `ScreenshotArtifact` 与 `DownloadArtifact` 落盘到 Octoii Session Artifact 存储；
5. 将 `browser.*` 注册到 RFC-0012 `CommandRegistry`，并将 `AuditSink` 接入活动时间线。

---

## §10 架构升级落地里程碑（Phase 1: R1–R4 · Phase 2: R5–R6）与验收门禁

基于初始骨架（`557493f`），按以下原子里程碑直接重构与演进（零旧分支残留），每个里程碑全部通过质量门禁后在本地 `main` 提交一个干净的原子 commit：

### Phase 1 — 底座重构（R1–R4）

#### R1: `octoii-browser-core` 契约升级与统一安全策略

- **范围**：
  - 新增 `CdpMethodPolicy`（允许/封禁方法表与允许事件表）、`ProfileMode`、`ViewportMetrics`、`DownloadArtifact`、`A11yNode.in_viewport`、A11y 语义压缩纯函数、`ObserveRequest.annotate_screenshot`、`BrowserAction::Wait` + `WaitCondition`、`ActionResult.{spawned_handle, download}`、`BrowserError::ElementObscured` + `BrowserError::HandoffRequired`；
  - 扩展 `OriginPolicy`：`check_tunnel_target(host, port)` 与 `check_user_lent_url(raw)`。
- **验证**：
  - 单元测试覆盖 A11y 树压缩与 `parent_index` 重映射、全部 `CdpMethodPolicy` 允许/拒绝项、`check_tunnel_target` 与 `check_user_lent_url`（允许内网/本地同时拦截 `file://`/`chrome://`/`169.254.169.254`/`fe80::1`）。

#### R2: `octoii-browser-cdp` 统一 `CdpPage` 引擎 + 最优无头 `Host`

- **范围**：
  - 抽离 `CdpTransport` trait 与可复用的 `CdpPage` 引擎（A11y 压缩、精准敏感字段脱敏、Shadow DOM & 允许源 iframe 穿透、Hit-test Actionability、Post-action Settle、`Wait`、Set-of-Mark 截图、敏感输入 `HandoffRequired` 拦截）；
  - 移除 `reqwest` 与 `Fetch.fulfillRequest` 全量代发，落地纯 `tokio::net` 强认证本地 `EgressProxy`（256-bit 随机 `Proxy-Authorization` 经 `Fetch.authRequired` 注入 + DNS Pinning + `CONNECT`/HTTP 转发）+ `Fetch.enable` URL/重定向门禁；
  - 落地 `ProfileMode::Ephemeral | Named`、`Target.createBrowserContext` 每会话独立隔离上下文、懒启动与空闲回收、受控文件下载（`DownloadArtifact`）与弹窗自动纳管（`spawned_handle`）。
- **验证**：
  - 真实 headless Chromium 集成测试验证：
    1. `Set-Cookie` → 后续请求 `Cookie` 往返正常，但 `PageView` 与 `DiagnosticsBatch` 零凭据泄露；
    2. 允许的本地端口上 WebSocket / SSE 正常通信；
    3. 被拒绝的重定向、子资源与未认证直连代理请求全部被拦截且未触达目标端口；
    4. `Ephemeral` 下两个 `BrowserContext` 之间 Cookie/LocalStorage 互相不可见，`Named` Profile 重启后登录态持久保留；
    5. 受控下载产出合法 `DownloadArtifact`、`target="_blank"` 同源弹窗自动返回 `spawned_handle`；
    6. 遮挡元素返回 `ElementObscured`、`Wait` 动作生效、Set-of-Mark 截图产出合法 PNG。

#### R3: `octoii-browser-bridge` + `extension/` 接入共享 `CdpPage` 与单 Tab `debugger`

- **范围**：
  - `octoii-browser-bridge` 复用 `octoii_browser_cdp::CdpPage`；升级 Extension → Host / UDS 帧上限至 8 MiB；`UserLent` 改走 `OriginPolicy::check_user_lent_url` 动态放行单页精确 origin；支持受信任宿主触发的 Remote Origin Grant 与弹窗子标签自动纳管；`Handoff` 流程与扩展 `debugger.detach` / `re-attach` 完整闭环；
  - 删除 `extension/src/content-driver.ts` 的全部 DOM 模拟代码，替换为 `extension/src/cdp-policy.ts` + 极薄 `extension/src/overlay.ts`（Shadow DOM Banner & Cite Picker）+ 基于单 Tab `chrome.debugger` 的 `extension/src/background.ts`；同步更新 `extension/manifest.json`。
- **验证**：
  - 模拟扩展 ↔ `BridgeDaemon` ↔ `0600` UDS ↔ `BridgeClient` 端到端测试：验证 14 个 UserBrowser 动作、Eval 拒绝、后台截图、增量诊断、借出内网/本地标签页、远程站点放行、弹窗自动纳管、跨源自动 `detach` 撤租、`Handoff` 期间立刻 `detach` 且拒绝 `act`、`Continue` 后重新 `attach`。

#### R4: `octoii-browser-mcp` + `octoii-browser-cli` + 跨仓安全黄金测试 + 文档同步

- **范围**：
  - 同步 MCP 工具 Schema 与 CLI 子命令（`Wait`、`annotate_screenshot`、`ViewportMetrics`、`DownloadArtifact`、`spawned_handle`、新错误码映射、`--profile`、`--allow-private-network`）；
  - 跨仓安全黄金测试：解析并断言 `extension/manifest.json` 严禁 `cookies`/`webRequest`/`webRequestBlocking`/`history`/`<all_urls>`；校验 Rust `CdpMethodPolicy` 与 TypeScript `extension/src/cdp-policy.ts` 允许/封禁列表 1:1 一致；校验 `Host` 启动参数不含 `--remote-debugging-port` 且代理凭据不出现在 argv；
  - 同步更新 `docs/ARCHITECTURE.md` 与 `README.md`，确保文档与代码完全一致。

### Phase 2 — 远程无人值守专项（R5–R6）

#### R5: 远程 Handoff（零知识 `SecretFill` + `HandoffScreencast`）与审计流

- **范围**：落地 `SecretFill` 零知识凭据/OTP 注入（对接外部密钥源/远程审批，明文零暴露于 LLM）、`HandoffScreencast` 实时帧流与人类专属输入通道、以及全链路脱敏 `AuditSink`。
- **验证**：端到端测试验证密文注入后 `PageView`/诊断/审计日志均不含明文；验证 `HandoffScreencast` 期间 Agent `act` 仍持续返回 `HandoffPending`。

#### R6: 可撤销 Agent 专用 Passkey 代理（CDP `WebAuthn`）

- **范围**：落地本机 OS Keychain 加密凭据库 + 单次审批触发的 CDP `WebAuthn` 虚拟认证器注册/签名/即时销毁闭环。
- **验证**：真实 headless Chromium 针对本地 WebAuthn Relying Party 测试完成「注册 Agent Passkey → 远程批准 → 单次断言登录 → 卸载认证器 → 未审批拒绝」全链路验证。

### 全局质量门禁（每个里程碑必过）

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

R3 / R4 及涉及扩展的里程碑额外通过：

```bash
cd extension && npm ci && npm run typecheck && npm run build && npm test
```
