# RFC-0001: `octoii-browser` — Security-First Browser Substrate for AI Agents

- **Status**: Approved for Implementation
- **Author**: octoii-works
- **Target Repository**: `https://github.com/octoii-works/octoii-browser`
- **Rust Edition / MSRV**: Rust 2024 / `1.100`

---

## §0 核心铁律（必须严格遵守）

1. **零兼容、零遗留、零垫片**：本项目为全新开源仓库，禁止编写任何历史兼容层、弃用别名、旧协议回退分支或过渡性 shim；发现抽象不合适时直接修改源头并同步全部调用点。
2. **零兼容、零遗留、零垫片**：禁止保留死代码、`#[allow(dead_code)]` 占位、空转开关或「先保留以后再删」的冗余字段；每条路径、每个错误变体、每个配置项都必须有真实语义与测试覆盖。
3. **零兼容、零遗留、零垫片**：禁止引入未授权 TCP 调试端口（`--remote-debugging-port`）、禁止引入 `127.0.0.1` 回环中继服务、禁止在扩展中申请 `cookies` 权限；所有安全边界默认 fail-closed，不允许添加绕过开关。

---

## §1 背景、目标与架构取舍

AI Agent 驱动浏览器存在两类本质不同但互补的场景：

1. **隔离沙箱无头浏览器（`Host`）**：用于 CI 复现、本地开发服务器验收、文档抓取与自动化回归测试。要求冷启动快、零外部运行时依赖（无 Node / Playwright / Selenium）、进程组级彻底清理、零 TCP 暴露面。
2. **用户日常已登录浏览器（`UserBrowser`）**：用于需要复用真实账号登录态（SSO、Passkey、2FA、企业内网会话）的协作任务。要求不窃取 Cookie、不窥探无关标签页、零本地 TCP 监听端口、在登录/验证/支付节点显式交还人工（`Handoff`）。

### 核心设计决策

- **纯 Rust 最小底座**：Rust workspace 覆盖契约、Pipe CDP、Native Messaging / UDS 桥接、MCP Server 与统一 CLI；Chromium 扩展仅包含轻量 Manifest V3 TypeScript 代码。
- **双路径统一抽象**：`Host` 与 `UserBrowser` 共享同一套 `BrowserBackend` trait、`PageView` 观测模型、封闭 `BrowserAction` 集合、`OriginPolicy` 地址判定与 `Sanitizer` 脱敏管道。Host 在出站连接前执行策略，UserBrowser 在授予和使用 Agent 标签租约时执行策略。
- **零 TCP 监听端口**：
  - `Host` 路径使用 Chromium `--remote-debugging-pipe`（私有 Unix pipe fd 3/4），无任何 TCP 监听套接字。
  - `UserBrowser` 路径使用 Chrome Native Messaging（OS stdio pipe）+ `0600` Unix Domain Socket（强制 peer UID 校验），彻底消除本地任意进程可连接的 `127.0.0.1` 控制面。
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
│   ├── octoii-browser-core/     # L0 纯叶：类型、BrowserBackend、OriginPolicy、Sanitizer、Eval 摘要
│   ├── octoii-browser-cdp/      # L1 隔离 Headless Chromium 启动器 + 纯 Rust Pipe CDP 客户端
│   ├── octoii-browser-bridge/   # L1 Native Messaging 帧编解码 + 0600 UDS 守护/客户端 + Tab Lease + Handoff
│   ├── octoii-browser-mcp/      # L2 MCP JSON-RPC stdio 服务端
│   └── octoii-browser-cli/      # L2 统一二进制 `octoii-browser`（mcp / native-host / setup / doctor / CLI）
└── extension/                   # Manifest V3 Chromium 伴生扩展（无 cookies 权限）
```

### 依赖约束表

| Crate | 允许依赖的内部 Crate | 禁止依赖 |
| --- | --- | --- |
| `octoii-browser-core` | 无 | `tokio`、网络/文件 I/O、OS FFI、其他任意内部 crate |
| `octoii-browser-cdp` | `octoii-browser-core` | `octoii-browser-bridge`、`octoii-browser-mcp` |
| `octoii-browser-bridge` | `octoii-browser-core` | `octoii-browser-cdp`、`octoii-browser-mcp` |
| `octoii-browser-mcp` | `octoii-browser-core` | 具体后端实现细节（通过 `Arc<dyn BrowserBackend>` 注入） |
| `octoii-browser-cli` | 全部 L0/L1/L2 crate | 无反向依赖 |

---

## §3 L0 `octoii-browser-core`：核心契约与安全引擎

`octoii-browser-core` 保持零异步运行时绑定、零 I/O，纯确定性逻辑，便于单测和跨端复用。

### 3.1 标识与定位类型

- `BrowserLocation`: `Host` | `UserBrowser`
- `BrowserHandle`: `{ id: String, location: BrowserLocation, target_id: String, created_at_ms: u64 }`
- `Viewport`: `{ width: u32, height: u32, device_scale_factor: f32 }`（默认 `1280x800 @ 1.0`，强边界校验 `320..=4096`）
- `OpenRequest`:
  - `url: String`
  - `location: BrowserLocation`
  - `viewport: Option<Viewport>`
  - `label: Option<String>`（用于 UI/Tab Group 标注）
  - `idle_ttl_secs: Option<u64>`（可选覆盖默认 900s）

### 3.2 观测模型（`PageView`、`A11yNode`、增量诊断）

- `ObserveRequest`:
  - `include_text: bool`（默认 `true`）
  - `include_a11y: bool`（默认 `true`）
  - `include_screenshot: bool`（默认 `false`）
  - `diag_cursor: Option<u64>`（上次观测返回的 `next_diag_cursor`，仅拉取增量诊断）
  - `max_text_bytes: usize`（默认 `32_768`，硬上限 `256_000`）
  - `max_a11y_nodes: usize`（默认 `250`，硬上限 `1_000`）
  - `max_screenshot_bytes: usize`（默认 `1_048_576`，硬上限 `4_194_304`）
- `A11yNode`:
  - `ref_id: String`（稳定短引用如 `"e1"`, `"e2"`，供 `Click`/`Type`/`Select`/`Hover` 直接定位）
  - `role: String`
  - `name: String`
  - `value: Option<String>`
  - `description: Option<String>`
  - `focused: bool`
  - `disabled: bool`
  - `interactive: bool`
  - `parent_index: Option<usize>`（扁平数组索引，避免深层递归栈溢出）
- `DiagnosticsBatch`:
  - `console: Vec<ConsoleEntry>`（`seq`, `level`, `text`, `timestamp_ms`）
  - `page_errors: Vec<PageError>`（`seq`, `message`, `source`, `timestamp_ms`）
  - `network: Vec<NetworkEntry>`（`seq`, `method`, `url`, `status`, `resource_type`, `failed_reason`, `timestamp_ms`；绝不包含原始请求/响应头中的凭据）
- `ScreenshotArtifact`:
  - `mime_type: String`（固定 `"image/png"`）
  - `width: u32`
  - `height: u32`
  - `png_bytes: Vec<u8>`（序列化时使用 base64 辅助模块，或单独结构表示）
  - `blake3_hex: String`
- `PageView`:
  - `handle: BrowserHandle`
  - `url: String`（已脱敏）
  - `title: String`
  - `epoch: u64`（每次导航或观测树刷新递增，`ref_id` 绑定到当前 epoch）
  - `text: Option<String>`
  - `text_truncated: bool`
  - `a11y: Vec<A11yNode>`
  - `a11y_truncated: bool`
  - `screenshot: Option<ScreenshotArtifact>`
  - `diagnostics: DiagnosticsBatch`
  - `next_diag_cursor: u64`
  - `handoff: Option<HandoffState>`

### 3.3 封闭动作集（`BrowserAction`）

动作枚举封闭且可审计，禁止任意未分类原始协议直通：

- `Navigate { url: String }`
- `Back`
- `Forward`
- `Reload { ignore_cache: bool }`
- `Click { ref_id: String, button: MouseButton, click_count: u8 }`
- `Type { ref_id: String, text: String, clear_first: bool, submit: bool }`
- `Press { key: String, modifiers: KeyModifiers }`
- `Select { ref_id: String, values: Vec<String> }`
- `Hover { ref_id: String }`
- `Scroll { delta_x: i32, delta_y: i32, ref_id: Option<String> }`
- `Upload { ref_id: String, paths: Vec<String> }`
- `Resize { viewport: Viewport }`
- `Dialog { accept: bool, prompt_text: Option<String> }`
- `Eval { script: String, approval_digest: String }`

`Eval` 强约束：调用方必须提供 `approval_digest == eval_digest(&script)`（32 字节 BLAKE3 的小写 hex）。后端执行前必须再次核验摘要；不匹配则直接返回 `BrowserError::EvalApprovalMismatch`。宿主或上层 Gate 可基于该摘要实施一次性或缓存审批。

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

`OriginPolicy` 用于两条路径的 `open` 和 `Navigate`。Host 在每次 HTTP(S) 请求发出前检查目的 IP，重定向与子资源逐次检查。UserBrowser 还在借出、读取、操作和 Continue 时校验顶层文档，越界时撤销租约。用户授权操作后，页面仍由日用 Chromium 发起自己的网络请求，沿用该浏览器的网络策略。Native Messaging 与 MV3 六项权限只能约束 Agent 与标签页的交互。

1. **Scheme 白名单**：仅允许 `http` 与 `https`（可选 `allow_about_blank: bool`，默认 `false`）。一律拒绝 `file:`、`chrome:`、`chrome-extension:`、`edge:`、`javascript:`、`data:`、`blob:`、`ftp:`、`ws:`、`wss:`。
2. **SSRF 地址封锁**（同时检查 URL host 字面量与解析后的 `IpAddr`）：
   - 拒绝链路本地与云元数据网段：`169.254.0.0/16`、`fe80::/10`、`100.64.0.0/10`（CGNAT）。
   - 拒绝未指定/组播/保留地址：`0.0.0.0/8`、`::/128`、multicast。
   - 默认拒绝私网地址（RFC1918 `10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16` 与 IPv6 ULA `fc00::/7`），除非 `allow_private_network: true` 显式开启。
   - 回环地址（`localhost`、`*.localhost`、`127.0.0.0/8`、`::1` 及 IPv4-mapped IPv6 `::ffff:127.0.0.0/104`）：默认全部拒绝，**仅放行** `allowed_loopback_ports: BTreeSet<u16>` 中显式登记的端口（用于本地开发预览与 Octoii `HostPort`）。
   - 对 IPv4-mapped IPv6（`::ffff:a.b.c.d`）先解包为 IPv4 再执行上述全部规则，防止绕过。
3. **`AllowedOrigins` 匹配**：
   - 支持配置 `allowed_origins: Vec<OriginPattern>`（如精确 origin `https://github.com` 或子域通配 `https://*.example.com`）。
   - 若 `allowed_origins` 非空，则仅匹配列表内的 origin（或命中 `allowed_loopback_ports` 的 loopback origin）才放行；若未显式设置允许模式（默认 `OriginMode::AllowlistOnly` 且列表为空），则除显式放行的 loopback 端口外一律 fail-closed。需要开放公网浏览时必须显式构造 `OriginPolicy::public_internet()`（仍保留全套 SSRF 与 scheme 防护）。

### 3.6 `Sanitizer`（确定性脱敏与有界截断）

- `sanitize_url(raw: &str) -> String`：
  - 剥离 URL `username` / `password`（`https://user:pass@host` → `https://host`）。
  - 对敏感查询参数键名（大小写不敏感：`token`, `access_token`, `id_token`, `refresh_token`, `code`, `api_key`, `apikey`, `key`, `secret`, `password`, `passwd`, `sig`, `signature`, `auth`, `session`, `jwt`, `x-amz-signature`, `x-amz-security-token`, `x-goog-signature`）将值替换为 `[REDACTED]`。
- `sanitize_headers(headers: &[(String, String)]) -> Vec<(String, String)>`：
  - 彻底移除 `cookie`、`set-cookie`、`authorization`、`proxy-authorization`、`x-api-key`、`x-auth-token`、`x-csrf-token`、`x-xsrf-token`（大小写不敏感）。
- `sanitize_text(input: &str, max_bytes: usize) -> (String, bool)`：
  - 移除非法控制字符（保留 `\n`、`\t`），剥离内联 `Bearer <token>` / `Basic <b64>` 凭据模式，并在 UTF-8 字符边界安全截断。
- `eval_digest(script: &str) -> String`：返回 `blake3::hash(script.as_bytes()).to_hex().to_string()`。

### 3.7 `BrowserBackend` Trait 与错误体系

- 统一使用 `BoxFuture<'a, Result<T, BrowserError>>`（手写轻量别名 `Pin<Box<dyn Future<Output = T> + Send + 'a>>`，无需 `async-trait` 宏依赖），确保 `Arc<dyn BrowserBackend>` 对象安全：
  - `location(&self) -> BrowserLocation`
  - `open(&self, req: OpenRequest) -> BoxFuture<'_, Result<BrowserHandle, BrowserError>>`
  - `observe(&self, handle: &BrowserHandle, req: ObserveRequest) -> BoxFuture<'_, Result<PageView, BrowserError>>`
  - `act(&self, handle: &BrowserHandle, action: BrowserAction) -> BoxFuture<'_, Result<ActionResult, BrowserError>>`
  - `request_handoff(&self, handle: &BrowserHandle, req: HandoffRequest) -> BoxFuture<'_, Result<HandoffState, BrowserError>>`
  - `wait_handoff(&self, handle: &BrowserHandle, handoff_id: &str) -> BoxFuture<'_, Result<HandoffState, BrowserError>>`
  - `close(&self, handle: &BrowserHandle) -> BoxFuture<'_, Result<(), BrowserError>>`
  - `list(&self) -> BoxFuture<'_, Result<Vec<BrowserHandle>, BrowserError>>`
- `BrowserError`（`thiserror`）：`PolicyDenied`, `InvalidUrl`, `TabNotLeased`, `HandleNotFound`, `StaleElementRef`, `HandoffPending`, `HandoffReclaimed`, `EvalApprovalMismatch`, `PayloadTooLarge`, `Timeout`, `BackendUnavailable`, `Protocol`, `Io`。

---

## §4 L1 `octoii-browser-cdp`：隔离 Headless Chromium + 纯 Rust Pipe CDP

> 只读参考：`/Users/devxiyang/code/devxiyang/octoii/crates/octoii-daemon/src/manager/host_chrome.rs` 与 `host_chrome/` 中已有的隔离启动思路（`env_clear`、`ProfileLease`、pipe fd 3/4、进程组清理）可作为设计参考，但本 crate 完全重写并保持零外部耦合、零冗余。

### 4.1 隔离启动与生命周期

1. **可执行文件探测**：按顺序检查 `OCTOII_BROWSER_CHROME_BIN` 环境变量、平台常见安装路径（macOS `/Applications/Google Chrome.app/...`、Chromium、Brave、Edge；Linux `chromium` / `chromium-browser` / `google-chrome`）。找不到时返回清晰可操作的 `BrowserError::BackendUnavailable`。
2. **临时配置目录与 `ProfileLease`**：
   - 在受限目录（`0700`）下创建独立临时 `user-data-dir`，写入含 `pid` 和启动时间戳的 `lease.json` 锁文件。
   - 启动前扫描同根目录下已死亡 PID 残留的过期临时目录并清理。
   - `Drop` / `shutdown` 时先发送 `Browser.close`（短超时），随后向进程组发送 `SIGKILL`（`kill(-pgid, SIGKILL)`），回收子进程并删除临时目录。
3. **进程隔离参数**：
   - `env_clear()` 后仅注入最小安全环境变量（`PATH`, `HOME=<temp_dir>`, `TMPDIR=<temp_dir>`, `LANG=en_US.UTF-8`）。
   - Unix `pre_exec` 中调用 `setsid()` 创建独立进程组，并将两条私有 `pipe()` 精确 `dup2` 到 fd 3（Chromium 读取）和 fd 4（Chromium 写入），关闭多余描述符。
   - 启动参数包含 `--headless=new`, `--remote-debugging-pipe`, `--user-data-dir=<dir>`, `--no-first-run`, `--no-default-browser-check`, `--disable-background-networking`, `--disable-sync`, `--disable-extensions`, `--disable-component-update`, `--metrics-recording-only`, `--password-store=basic`, `--use-mock-keychain`, `--mute-audio`, `--disable-gpu-sandbox`（仅必要平台）。**严禁**出现 `--remote-debugging-port`。

### 4.2 纯 Rust Pipe CDP 客户端

- 帧格式：Chromium `--remote-debugging-pipe` 使用 NUL 字节（`\0`）分隔 UTF-8 JSON 消息。
- 独立读写任务：
  - Writer task：接收带 `id` 的命令序列化并写入 fd 3 + `\0`。
  - Reader task：按 `\0` 切帧（单帧硬上限 `16 MiB` 防止 OOM），带 `id` 路由到对应 `oneshot` 响应通道，无 `id` 作为事件按 `sessionId` 分发到页面状态机。
- 每个 Tab（`Target`）维护：
  - `session_id`、`target_id`、`epoch`
  - `ref_map: HashMap<String, BackendNodeRef>`（当前 epoch 的 `ref_id` → `backendDOMNodeId`）
  - 环形诊断缓冲区（默认最多保留 500 条 console / 200 条 pageerror / 500 条 network，分配单调 `seq: u64`），观测时按 `diag_cursor` 增量吐出并经 `Sanitizer` 清洗。
- 重定向与导航防护：
  - `open` / `Navigate` 前先过 `OriginPolicy::check_url` 与异步 DNS 解析后的 `OriginPolicy::check_resolved_ip`。
  - Chromium 的直接网络请求关闭。通过 `Fetch.enable` 拦截 HTTP(S) 请求，由 Rust 在解析并校验 DNS 后使用选中的地址建立连接，再通过私有 CDP pipe 提交响应。HTTP 客户端禁用自动重定向；校验 30x 目标后，Chromium 发起的下一跳再次走上述检查。拒绝通过 `Fetch.failRequest(BlockedByClient)` 返回。
- 截图边界：
  - 调用 `Page.captureScreenshot(format="png")`，使用 `png` crate 校验合法 PNG 头与尺寸，若字节数超过 `max_screenshot_bytes`，返回明确 `BrowserError::PayloadTooLarge` 或按视口比例裁剪/重编码控制在预算内，并计算 `blake3_hex`。

---

## §5 L1 `octoii-browser-bridge`：Native Messaging + `0600` UDS + Tab Lease + Handoff

### 5.1 统一帧协议（Native Messaging 与 UDS 共用一套编解码）

- 采用 Chrome Native Messaging 原生帧格式：`[4-byte little-endian u32 length][UTF-8 JSON bytes]`。
- 长度硬上限：
  - Host → Extension（stdout）：`1_048_576` 字节（1 MiB，严格遵守 Chromium Native Messaging 上限）；超限数据（如截图）拒绝或压缩。
  - Extension → Host / UDS：`4_194_304` 字节（4 MiB）。
- 顶层消息结构 `BridgeFrame`：
  - `Request { id: u64, method: BridgeMethod, params: serde_json::Value }`
  - `Response { id: u64, ok: bool, result: Option<serde_json::Value>, error: Option<BridgeErrorPayload> }`
  - `Event { event: BridgeEvent }`（如 `ExtensionHello`, `TabLent`, `TabReclaimed`, `TabClosed`, `HandoffResolved`, `CiteSelected`）

### 5.2 `0600` UDS 守护与 Peer UID 认证

- 默认路径解析：
  - 显式 `--socket` 或 `OCTOII_BROWSER_SOCKET` 优先；
  - 否则 Linux 使用 `$XDG_RUNTIME_DIR/octoii-browser/bridge.sock`，macOS 使用 `$TMPDIR/octoii-browser-<uid>/bridge.sock`（若目录不存在则以 `0o700` 创建，启动前校验父目录 owner == 当前 UID 且无 group/other 写权限）。
- 绑定 socket 前仅在确认旧 socket 无活跃监听者时清理陈旧文件，绑定后立即 `chmod 0o600`。
- 每个新接入的 `UnixStream` 立即执行 `stream.peer_cred()` 校验 `cred.uid() == current_euid()`；不匹配直接断开并记录告警日志。

### 5.3 Tab Lease 安全表（默认零可见）

`TabLeaseTable` 是桥接层的唯一访问控制真相源：

- 每个租约绑定一个精确 Origin。
- `TabLeaseKind`:
  - `AgentOwned { idle_ttl: Duration }`：由 `open` 创建，放入折叠的 `"Octoii Agents"` Tab Group，受 `OriginPolicy` 持续约束，超时空闲自动关闭。
  - `UserLent`：由用户在扩展 popup 点击 `Lend this tab` 显式授予，**单标签页 + 单 Origin 锁定**（若页面跨出该 origin，则自动撤销租约，由用户按需重新借出）。
- **核心不变量**：
  - 扩展严禁上报未授权标签页列表；
  - `BridgeDaemon` 在转发任何 `observe` / `act` / `handoff` / `close` 前先查 `TabLeaseTable`，未命中一律返回 `BrowserError::TabNotLeased`；
  - `list()` 仅返回当前 `TabLeaseTable` 中的活跃租约句柄。

### 5.4 Handoff 状态机

```text
Active ──request_handoff──▶ WaitingForHuman ──Continue──▶ Active (Resumed)
                                   │
                                   └──Reclaim / TabClosed──▶ Reclaimed (lease revoked)
```

- 进入 `WaitingForHuman` 后：
  - 守护进程向扩展发送 `handoff.begin`，扩展置顶对应窗口并激活该标签页，在页面顶部挂载状态条（展示原因、简短说明以及 `Continue` / `Reclaim` 按钮）。
  - 在 `WaitingForHuman` 期间，任何 Agent 发起的 `act` 请求均被 `BridgeDaemon` 立即拒绝（`BrowserError::HandoffPending`），`observe` 可返回当前 `HandoffState`。
  - 人工可以在接管期间跳转到登录提供方，只有回到租约的 Origin 后才能 Continue。
  - `wait_handoff` 通过 `tokio::sync::watch` 挂起等待，用户点击 `Continue` 或 `Reclaim` 时即时唤醒。

### 5.5 `BridgeClient`

实现 `octoii_browser_core::BrowserBackend`（`location() == BrowserLocation::UserBrowser`），通过 UDS 连接到运行中的 `BridgeDaemon`（由 Chrome 启动的 `octoii-browser native-host` 承载），自动处理重连/超时与错误映射。

---

## §6 L2 `octoii-browser-mcp` & `octoii-browser-cli`

### 6.1 `octoii-browser-mcp`（MCP JSON-RPC 2.0 over stdio）

实现标准换行分隔 JSON-RPC 2.0（兼容 `Content-Length` framing 非必要，遵循主流 MCP stdio newline-delimited JSON-RPC 规范）：

- 生命周期方法：`initialize`、`notifications/initialized`、`ping`、`tools/list`、`tools/call`。
- 暴露 6 个清晰工具（统一 `browser.*` 命名，输入参数严格 JSON Schema 校验）：
  1. `browser.open`: 打开新标签页并返回 `BrowserHandle`
  2. `browser.observe`: 获取 `PageView`（脱敏文本、A11y 树、增量诊断、可选 PNG 截图）
  3. `browser.act`: 执行封闭 `BrowserAction`（`Eval` 必须携带 `approval_digest`）
  4. `browser.handoff`: 发起或等待人工接管（`Login`/`TwoFactor`/`Passkey`/`Captcha`/`Payment`）
  5. `browser.close`: 关闭并归还/销毁标签页
  6. `browser.list`: 列出当前会话可见的已租用标签页
- 当 `browser.observe` 包含截图时，在 MCP `content` 数组中同时返回结构化 JSON 文本块与标准 `{ type: "image", data: "<base64>", mimeType: "image/png" }` 块。

### 6.2 `octoii-browser-cli`（统一二进制 `octoii-browser`）

子命令设计：

- `octoii-browser mcp [--backend host|user|auto] [--allow-origin <pattern>]... [--allow-loopback-port <port>]... [--allow-public-internet] [--socket <path>]`
- `octoii-browser native-host [--socket <path>] [--allow-origin <pattern>]... [--allow-loopback-port <port>]... [--allow-public-internet]`
- `octoii-browser setup [--browser chrome|arc|brave|edge|chromium|all] --extension-id <32-char-id> [--dry-run] [--binary <path>]`
  - 自动定位 macOS（`~/Library/Application Support/<Browser>/NativeMessagingHosts/dev.octoii.browser.json`）与 Linux（`~/.config/<browser>/NativeMessagingHosts/dev.octoii.browser.json`）清单路径。
  - 写入标准 Native Messaging Host 清单：
    ```json
    {
      "name": "dev.octoii.browser",
      "description": "octoii-browser native messaging bridge",
      "path": "/abs/path/to/octoii-browser-native-host-wrapper-or-bin",
      "type": "stdio",
      "allowed_origins": ["chrome-extension://<extension-id>/"]
    }
    ```
  - 注意：Chrome 启动 Native Messaging host 时不会传递自定义子命令参数，因此 `setup` 要么生成极简 `0700` wrapper 脚本（`exec /abs/path/to/octoii-browser native-host "$@"`），要么在 `octoii-browser` 检测到 Chrome 传入的 `chrome-extension://` 首参数时自动进入 `native-host` 模式！**设计优选后者**：在 `main()` 中检测到 `argv[1]` 以 `chrome-extension://` 开头（Chromium/Chrome 在 macOS/Linux 上唤起 Native Messaging host 的标准行为）时直接派发到 `native-host` 模式，无需额外 shell wrapper 脚本，跨平台更干净；同时保留 `octoii-browser native-host` 显式子命令用于调试与测试。
- `octoii-browser doctor [--socket <path>] [--json]`：检查 Chromium 可执行文件、Native Messaging 清单与 UDS 连接状态。
- 直连子命令（支持 `--json`）：`open`、`observe`、`act`、`handoff`、`close`、`list`。

---

## §7 `extension/`：Manifest V3 Chromium 伴生扩展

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
    "scripting",
    "activeTab",
    "storage"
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

- **绝对禁止**：`cookies`、`webRequest`、`webRequestBlocking`、`debugger`、`history`、`bookmarks`、`clipboardRead`、`management`。
- 主机权限仅采用按需用户操作（`activeTab`）与 `optional_host_permissions`（在 popup 中按 `AllowedOrigins` 显式授权），确保零静默全域读取。

### 7.2 模块组成

- `extension/package.json` & `tsconfig.json`：仅使用 TypeScript + 轻量打包（`esbuild` 或 `tsc`），无 React/Vue 等重框架。
- `extension/src/protocol.ts`：与 `octoii-browser-bridge` 完全一致的请求/响应/事件类型定义。
- `extension/src/background.ts`：
  - 连接 `chrome.runtime.connectNative("dev.octoii.browser")`，断线指数退避重连。
  - 维护 `leasedTabs: Map<number, LeaseMeta>`；启动时仅上报 `ExtensionHello`，**绝不**调用 `chrome.tabs.query({})` 向宿主张贴未授权标签页。
  - 处理 `open`：创建非激活标签页，将其归入折叠的 `"Octoii Agents"` Tab Group（`color: "blue"`, `collapsed: true`），并在该 tab 注册租约。
  - 处理 `observe` / `act`：校验 `tabId` 的租约、顶层文档的当前和待提交 URL，并将脚本操作约束到该文档 → 通过 `chrome.scripting.executeScript` 调用 `content-driver` 执行；截图通过 `chrome.tabs.captureVisibleTab` 在已由工具栏授予 `activeTab` 且仍保持聚焦的租约标签中采集并控大小。
  - 处理 `handoff.begin`：激活目标 tab、聚焦所在窗口、向页面注入顶部 Handoff Banner，并将用户点击的 `Continue` / `Reclaim` 回传给 `native-host`。
  - 监听 `chrome.tabs.onRemoved`：租约标签页关闭时立即上报 `TabClosed` 并撤销租约。
- `extension/src/content-driver.ts`：
  - 为当前文档生成确定性 `A11yNode` 列表与稳定 `ref_id`（`e1..eN`），缓存 `Map<ref_id, WeakRef<Element>>`。
  - 支持 `Click`、`Type`、`Press`、`Select`、`Hover`、`Scroll`、只读安全文本抽取。磁盘上传、任意脚本、视口模拟和浏览器弹窗操作由 Host 提供。
  - 挂载 Shadow DOM 隔离的顶部 Handoff Banner（防页面 CSS 污染或遮挡）与 `Cite` 元素拾取器（悬停高亮，点击回传选择器、标签名、裁剪文本与边界框）。
- `extension/popup.html` & `extension/src/popup.ts`：
  - 显示 `native-host` 连接状态与当前活跃的 Agent 标签页计数。
  - 当前标签页操作按钮：`Lend this tab` / `Reclaim this tab`。
  - `AllowedOrigins` 列表查看、添加与移除（写入 `chrome.storage.local` 并通知 `background.ts`）。

---

## §8 与 Octoii 宿主的集成契约（供后续接入）

本仓库不修改也不依赖 `/Users/devxiyang/code/devxiyang/octoii`。未来 Octoii 接入只需在 `octoii-daemon` 中编写薄适配层：

1. 将 Octoii 的 `HostPort` 列表注入 `OriginPolicy.allowed_loopback_ports`；
2. 将 `BrowserAction::Eval` 的 `eval_digest` 接入 Octoii `Gate` 审批流；
3. 将 `HandoffState::WaitingForHuman` 映射为 Octoii `ProcState::Blocked` 并在 UI 展示引导卡片；
4. 将 `ScreenshotArtifact` 落盘到 Octoii Session Artifact 存储；
5. 将 `browser.*` 注册到 RFC-0012 `CommandRegistry`。

---

## §9 分阶段落地里程碑（M1–M4）与验收门禁

每个里程碑完成并全部通过门禁检查后，在本地提交一个原子 commit：

### M1: `octoii-browser-core` + `octoii-browser-cdp`

- **范围**：
  - 完成 `octoii-browser-core` 全部契约类型、`BrowserBackend` trait、`OriginPolicy`（scheme + IPv4/IPv6/mapped-IPv6 SSRF + loopback 端口白名单 + `AllowedOrigins`）、`Sanitizer`（URL/Header/Text 脱敏 + `eval_digest`）。
  - 完成 `octoii-browser-cdp` 隔离 Chromium 启动器（`env_clear`、`ProfileLease`、pipe fd 3/4、`setsid` + `kill(-pgid, SIGKILL)`、陈旧 profile 清理）、纯 Rust NUL 帧 CDP 客户端、导航重定向 `OriginPolicy` 拦截、A11y 树构建与 `ref_id` 映射、完整动作执行、增量诊断缓冲、PNG 截图校验。
- **验证**：
  - `octoii-browser-core` 单元测试覆盖全部 SSRF 边界、URL/Header 脱敏、UTF-8 截断、Eval 摘要校验。
  - `octoii-browser-cdp` 单元测试覆盖 NUL 帧解析/分包/超限保护、`ProfileLease` 清理、CDP 协议模拟管道测试；若本机存在 Chromium 可执行文件，额外运行真实 headless Chromium 打开本地 `127.0.0.1` 临时 HTTP 测试页的端到端测试（`open` → `observe` → `act` → `screenshot` → `close` + 拦截 `file://` 与未授权端口）。

### M2: `octoii-browser-bridge`

- **范围**：
  - 完成 4 字节 LE 帧读写器（严格 1 MiB / 4 MiB 上限）。
  - 完成 `BridgeDaemon`（Native Messaging stdio ↔ `0600` UDS，强制 `peer_cred().uid() == euid` 校验）、`TabLeaseTable`（`AgentOwned` 闲置回收 + `UserLent` 单页单源锁定 + 默认零可见）、`Handoff` 状态机。
  - 完成 `BridgeClient`（实现 `BrowserBackend`）。
- **验证**：
  - 使用内存/匿名管道模拟 Chromium Native Messaging 端，与真实 `0600` UDS 配合测试完整链路：`open`、`Lend a Tab`、`TabNotLeased` 拒绝、idle TTL 清理、`Handoff` 锁定与 `Continue`/`Reclaim` 唤醒、以及 socket 权限 `0600` 断言。

### M3: `octoii-browser-mcp` + `octoii-browser-cli`

- **范围**：
  - 完成 `octoii-browser-mcp` MCP JSON-RPC 2.0 stdio 服务与 6 个 `browser.*` 工具（含 JSON Schema 与截图 `image` content block）。
  - 完成 `octoii-browser-cli` 全部子命令：`mcp`、`native-host`（含 `chrome-extension://` 首参数自动识别）、`setup`（支持 macOS/Linux 多浏览器清单生成与 `--dry-run`）、`doctor` 以及直连 CLI 子命令。
- **验证**：
  - MCP stdio 端到端集成测试（通过 mock `BrowserBackend` 测试 `initialize`、`tools/list`、`browser.open/observe/act/handoff/close/list` 及错误映射）。
  - `setup --dry-run` 与临时 `$HOME` 下的清单写入/校验测试；`argv[1] = "chrome-extension://..."` 自动路由测试。

### M4: `extension/` Manifest V3 + 全局安全回归测试

- **范围**：
  - 完成 `extension/` 全部 TypeScript 源码（`manifest.json`, `protocol.ts`, `background.ts`, `content-driver.ts`, `popup.html`, `popup.ts`）与构建配置，产出可加载的 `extension/dist/`（确保构建脚本干净可复现）。
  - 添加跨仓安全黄金测试（在 Rust 测试中直接解析并断言 `extension/manifest.json` 不含 `cookies`/`debugger`/`webRequestBlocking` 等高危权限、验证与 Rust 桥接协议事件名一致、汇总全量 SSRF/脱敏/租约隔离/Handoff 回归用例）。
  - 更新 `README.md` 与 `docs/ARCHITECTURE.md` 中的构建、安装与使用说明，确保与实际 CLI 和扩展完全一致。

### 全局质量门禁（每个里程碑必过）

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

M4 额外通过：

```bash
cd extension && npm ci && npm run build && npm run typecheck && npm test
```
