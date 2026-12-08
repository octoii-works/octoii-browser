# RFC-0002: `octoii-browser` v0.0.2 — Agent-OS 深度互通、多会话隔离与远程无人值守闭环

- **Status**: Aligned with Octoii Agent-OS (Ready for Implementation — Target Release: `v0.0.2`)
- **Author**: octoii-works
- **Depends On**: [RFC-0001: `octoii-browser` Architecture](0001-octoii-browser-architecture.md)（`v0.0.1` 底座）
- **Target Repository**: `https://github.com/octoii-works/octoii-browser`
- **Rust Edition / MSRV**: Rust 2024 / `1.100`

---

## §0 设计原则与范围边界

本 RFC 承接 `v0.0.1` 已发布底座，将 **Octoii Agent-OS 深度互通需求**与 **RFC-0001 §8（Phase 2 远程无人值守 / 零知识凭据 / 专用 Passkey / 审计流）** 统一收口进 **`v0.0.2`**，严格恪守 `AGENTS.md` 与 `RFC-0001 §0` 的核心约束：

1. **零兼容、零垫片**：直接演进类型契约与全部调用点，不保留弃用字段或双轨分支。
2. **安全红线不变**：控制面继续保持**零未认证 TCP 端口**、**零 Cookie/Authorization 暴露**、**默认 Fail-Closed**、**明文凭据永不进入 LLM 上下文/日志/诊断/审计**。
3. **One concept, one place**：每个新能力只落在最合适的单一层级，避免内核膨胀。
4. **零反向耦合**：`octoii-browser` 不依赖 `octoii` 任何 crate；所有宿主集成均通过标准 MCP `2025-11-25` 或 `octoii-browser-core` 的纯 trait 注入完成。

### 明确不纳入 `octoii-browser` 内核的边界决策

| 外部诉求 | 边界决策 | 替代方案（已纳入本 RFC） |
| --- | --- | --- |
| 声明式 Site Recipes JSON DSL + 动态 `tools.listChanged` | **不进 Rust 内核**（避免选择器 DSL 膨胀、文件篡改攻击面与动态工具表漂移；站点编排属于 Agent-OS CodeMode / Skill 层职责） | `ObserveRequest.root_selector` 极简容器裁剪原语，用最小代码获得 80% 降噪与省 Token 收益 |
| 外部子进程 / WASM Hook 插件协议 | **不造插件协议**（通过 MCP 接入时，宿主 `ToolRegistry`/`PolicyRules` 已包在调用前后） | `octoii-browser-core` 提供纯 Rust 进程内 `BrowserHook` 装饰器 + `AuditSink`，供第三方 Rust 宿主零开销挂载（Octoii 主仓保持进程隔离，仅经 stdio / `0600` UDS 对接） |
| PKI 签名只读 Inspector Bundle | **不引入签名体系**（CDP `Runtime.evaluate` 无浏览器级只读 JS 沙箱，元数据标注无法阻断 DOM 修改或 `fetch`） | CLI 新增 `--approve-eval-file <path>`，启动时计算文件 BLAKE3 复用现有 `Host` `approved_eval_digests` 白名单 |
| Mac `UserBrowser` 裸露 Streamable HTTP TCP 服务 | **不内置无代理 HTTP 控制面**（与控制面零 TCP 原则冲突，且会引入 TLS/Token 轮换/DNS Rebinding 攻击面） | 跨机协同（如 VPS → Mac）直接复用 Octoii 已加密认证的 **`peer_mesh`** 承载 `octoii-browser mcp`（stdio）或 `0600` UDS；如未来确有非 Octoii 独立远程客户端刚需，另立安全 RFC |

---

## §1 模块一：高压缩观测表示与 MCP `2025-11-25` 深度互通

### 1.1 紧凑观测表示（借鉴 `browser-use`，降体积 15×–50×）

彻底消除 `v0.0.1` 中「`Vec<A11yNode>` 冗长 JSON 对象数组 + `innerText` 重复传正文 + 非交互节点全量编 `ref_id` + 先截断再测视口 + MCP 双倍 JSON 序列化」五大体积黑洞，用单一枚举 `ObserveView` 取代所有布尔开关（遵守 `AGENTS.md` 零布尔标志原则，移除 `ObserveRequest` 上的 `struct_excessive_bools`）：

```rust
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ObserveView {
    /// 默认交互视图：视口优先的紧凑缩进语义与交互树（单页通常 3–10 KiB）。
    #[default]
    Viewport,
    /// 整页紧凑缩进树（视口外可交互节点标注 `(offscreen)`）。
    FullPage,
    /// 正文抓取默认模式：从实时渲染 DOM 提取干净的 GFM Markdown（剔除脚本/样式/导航噪音）。
    Markdown,
    /// 正文抓取可选模式：返回脱敏后的完整 DOM HTML（移除 script/style/敏感输入框值）。
    Html,
    /// 极简模式：仅返回元数据、视口、下载与增量诊断（< 1 KiB，可单独配合截图）。
    Minimal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "format", rename_all = "snake_case", deny_unknown_fields)]
pub enum ScreenshotFormat {
    /// 默认格式：较 PNG 体积缩减 4–8×（质量强边界校验 30..=95，默认 75）。
    Jpeg {
        #[serde(default = "default_jpeg_quality")]
        quality: u8,
    },
    Png,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct ScreenshotRequest {
    pub format: ScreenshotFormat,         // 默认 Jpeg { quality: 75 }
    pub mode: Option<ScreenshotMode>,     // Inline | File（None 时由服务端 ScreenshotPolicy 决定）
    pub annotate: bool,                   // 仅标注可见交互节点 [e{epoch}-{n}] 角标
    pub max_bytes: usize,                 // 默认 524_288，硬上限 4_194_304
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct ObserveRequest {
    pub view: ObserveView,                     // 默认 Viewport
    pub root_selector: Option<String>,         // 可选 CSS 容器裁剪，对 Viewport/FullPage/Markdown/Html 均生效
    pub screenshot: Option<ScreenshotRequest>, // None 不截图；Some(...) 时才附带截图参数（杜绝非法组合）
    pub diag_cursor: Option<u64>,
    pub max_content_bytes: usize,              // 默认 16_384，硬上限 128_000
    pub max_nodes: usize,                      // 默认 200，硬上限 1_000（仅 Viewport/FullPage 生效）
}
```

#### 核心压缩规则（`octoii-browser-core` + `octoii-browser-cdp`）

1. **紧凑缩进文本树（`ObserveView::Viewport` / `FullPage`）**：
   - 取代 `PageView.a11y: Vec<A11yNode>` 与重复的 `PageView.text`，统一由 `PageView` 返回 `view: ObserveView`、`content: Option<String>`、`content_truncated: bool`、`diagnostics_truncated: bool`；
   - **纯缩进表达层级**（2 空格缩进取代 `parent_index`），仅输出非默认状态（`focused`、`disabled`、`checked`、`offscreen`、`value="..."`）：
     ```text
     main "Issues · octoii-browser"
       [e1-1] textbox "Search" value="handoff" focused
       [e1-2] button "New issue"
       heading "Open (12)"
       [e1-3] select "Sort" options=Newest|Oldest|Most commented (count=5)
       list
         [e1-4] link "Add artifact-dir support"
     ```
   - **仅可交互元素分配 `ref_id`**：非交互节点（`StaticText`、`heading`、`list` 等）不生成 `ref_id`，也不再做 `DOM.resolveNode` 往返，大幅降低 CDP 耗时与传输字节；
   - **先裁剪可见性/视口，再做节点预算截断**：过滤 `display:none` / `0×0` / `opacity:0` / 不可见节点；`Viewport` 模式优先保留视口内节点（及当前打开的 `role="dialog"` / `aria-modal="true"` 顶层弹窗子树），避免页面顶部大导航栏吃光节点预算；
   - **复合容器折叠**：交互元素内部纯装饰/重复文本子节点直接合并入父节点名称，`<select>` 选项压缩为单行摘要（最多预览前 6 项 + 总数）。
2. **正文抓取：默认 `Markdown`，可选完整 `Html`**：
   - **`ObserveView::Markdown`（正文抓取默认）**：在隔离 world 中直接遍历实时渲染 DOM（若指定 `root_selector` 则以该容器为根，否则自动优先匹配 `<main>` / `<article>` / `[role="main"]` 再回退 `document.body` 并剥离 `<nav>`/`<header>`/`<footer>`/`<aside>`/`<script>`/`<style>`/`<noscript>`/`<svg>` 及隐藏节点），保留 GFM 标题（`#`–`######`）、段落、列表、围栏代码块、引用、GFM 表格与链接 `[text](url)`；链接经 `Sanitizer::sanitize_url` 剔除凭据并丢弃 `javascript:`；严禁提取 `password` / `one-time-code` / `cc-*` 输入框值；最终经 `Sanitizer::sanitize_text(md, max_content_bytes)` 脱敏并在 UTF-8 边界安全截断。
   - **`ObserveView::Html`（正文抓取可选完整 HTML）**：提取 `root_selector` 节点或 `document.documentElement.outerHTML`，在隔离 world 克隆清洗移除 `<script>`、`<style>`、`<noscript>`、`on*` 内联事件属性以及敏感表单字段的 `value` 属性，再经 `Sanitizer::sanitize_text(html, max_content_bytes)` 脱敏与安全截断。

### 1.2 `tools/list` 补齐 `outputSchema`、标准 `annotations` 与单帧防爆护栏

`octoii-browser-mcp` 现有 6 个工具均已在 `tools/call` 中返回 `structuredContent`。`v0.0.2` 为全部 6 个工具补齐 `schemars` 派生的 `outputSchema` 与 MCP 标准 `annotations`，确保宿主可直接做静态 Schema 校验、风险分级与并行调度：

| 工具 | `outputSchema` 根类型 | `readOnlyHint` | `destructiveHint` | `idempotentHint` | `openWorldHint` |
| --- | --- | :---: | :---: | :---: | :---: |
| `browser.open` | `BrowserHandle` | `false` | `false` | `false` | `true` |
| `browser.observe` | `ObserveOutput`（`PageView` 的 MCP 线协议投影） | `true` | `false` | `true` | `true` |
| `browser.act` | `ActionResult` | `false` | `true` | `false` | `true` |
| `browser.handoff` | `HandoffState` | `false` | `false` | `false` | `false` |
| `browser.close` | `CloseOutput { closed: bool }` | `false` | `true` | `true` | `false` |
| `browser.list` | `ListOutput { handles: Vec<BrowserHandle> }` | `true` | `false` | `true` | `false` |

- `octoii-browser-core` 为输出类型（`ObserveView`、`ViewportMetrics`、`DownloadArtifact`、`DiagnosticsBatch`、`ConsoleEntry`、`PageError`、`NetworkEntry`、`ActionResult`、`HandoffState`）派生 `JsonSchema`；
- **消除 JSON 双倍序列化（单帧防爆护栏）**：
  - `tools/call` 成功返回 `structuredContent` 时，`content[0].text` 改为单行简短可读摘要（不再重复拼接整份 `structured.to_string()`，立即削减 50% NDJSON 帧体积）；
  - `octoii-browser mcp` 新增可选 `--max-response-bytes <n>`（如宿主传入 `114688` / `112 KiB` 为 `128 KiB` 单帧留足封套余量）：对 `browser.observe` 响应超限时按确定性顺序裁剪——先裁 `diagnostics`（置 `diagnostics_truncated: true`）→ 再裁 `content` 尾部（置 `content_truncated: true`），确保绝不输出超限 NDJSON 帧；
- 单元测试强制校验每个工具的成功返回 `structuredContent` 符合其声明的 `outputSchema` 且严格遵守 `--max-response-bytes`。

### 1.3 截图内容寻址外置落盘（`--artifact-dir` + `ScreenshotFormat` / `ScreenshotMode`）

为避免大图 Base64 在 MCP stdio 与 LLM 上下文中反复膨胀（同时满足宿主的严格小帧限制，例如 `128 KiB` 单帧预算），并严防路径穿越与文件名注入：

- **核心类型（`octoii-browser-core`）**：
  - `ScreenshotMode` 枚举：`Inline` | `File`。
  - `ScreenshotArtifact` 升级为通用图像产物：`{ format: ScreenshotFormat, mime_type: String /* "image/jpeg" | "image/png" */, width: u32, height: u32, image_bytes: Vec<u8>, blake3_hex: String }`；反序列化与构造时同时校验 PNG/JPEG 魔数、解码尺寸（`<= 8192×8192`）与体积上限（`<= 4 MiB`）。
  - MCP 输出投影 `ScreenshotMeta`：
    - `Inline` 模式：`{ mime_type, width, height, byte_len, blake3_hex }` + `content` 附带 `{ type: "image", data, mimeType }`；
    - `File` 模式：`{ path, mime_type, width, height, byte_len, blake3_hex }`，**不再**向 `content` 塞 Base64 `image` 块。
- **落盘策略（`octoii-browser-mcp` + `octoii-browser-cli`）**：
  - CLI `octoii-browser mcp` 新增 `--artifact-dir <dir>` 与可选 `--screenshot-policy file-only|prefer-file`（对应 `McpOptions.artifact_dir: Option<PathBuf>` 与 `ScreenshotPolicy` 枚举，无布尔标志）：
    - 未配置 `--artifact-dir` 时，服务端策略为 `InlineOnly`（省略 `screenshot.mode` 默认走 `Inline`；请求 `File` 时 **Fail-Closed** 返回 `BrowserError::PolicyDenied("artifact_dir is not configured")`）；
    - 配置 `--artifact-dir` 时，服务端默认策略为 **`FileOnly`**（省略 `screenshot.mode` 自动走 `File`；即使 LLM 硬传 `mode: "inline"` 亦 **Fail-Closed** 拒绝，彻底杜绝误打爆 `128 KiB` 帧上限）；仅当宿主显式传入 `--screenshot-policy prefer-file` 时才允许省略默认 `File` 且放行显式 `Inline`。
  - 启动时校验 `--artifact-dir` 为宿主传入的路径（无硬编码 `$HOME` 假设），创建并确保 `0700` 权限且属主为当前 UID。
  - 文件名严格采用内容寻址 `<blake3_hex>.jpg` 或 `<blake3_hex>.png`（64 位小写 hex + 按 `ScreenshotFormat` 固定后缀），通过同目录临时文件 + `0600` 权限 + 原子落盘（若目标文件已存在且大小/哈希校验一致则直接复用，天然去重）。

### 1.4 对称暴露 `--download-dir <dir>`

`v0.0.1` 的 `HostBackend` 已实现完整的受控下载管线（`crates/octoii-browser-cdp/src/downloads.rs`，32 MiB 单文件硬上限、BLAKE3 校验、禁止自动执行、产出 `DownloadArtifact`），当前默认落盘在 `<data_dir>/downloads/session-*`。

- `HostOptions` 新增 `pub download_directory: Option<PathBuf>`；
- CLI `octoii-browser mcp` 新增 `--download-dir <dir>`（与 `--allow-upload-dir` 语义对称，无硬编码 `$HOME` 假设）；
- 若配置 `--download-dir`，校验并确保其为当前 UID 拥有的 `0700` 私有目录，下载文件落入该目录并设置 `0600` 权限；未配置时沿用 `<data_dir>/downloads/session-*`；
- `UserBrowser` 下载由用户日用 Chrome 自身下载策略管理，本参数仅作用于 `Host`（在 CLI help 与文档中明确标注）。

### 1.5 极简容器裁剪原语（`ObserveRequest.root_selector`）

以最小原语替代复杂站点配方 DSL：

- `ObserveRequest.root_selector: Option<String>`：
  - 长度上限 `512` 字节，禁止空字符串与控制字符（超限或非法直接返回 `BrowserError::PolicyDenied`）；
  - 当设置时，`CdpPage::observe` 在顶层文档隔离 world 中执行 `document.querySelector(selector)`（支持常见 CSS 容器选择器，如 `main`, `[role="main"]`, `#app-content`）：
    - 未命中目标节点时返回 `BrowserError::SelectorNotFound(String)`（脱敏且截断），绝不静默退回整页；
    - 命中时：`Viewport` / `FullPage` 仅输出该容器子树并重新压缩；`Markdown` / `Html` 仅转换/提取该容器子树；
    - `screenshot.annotate` 同步只标注位于该子树内且可见的 `ref_id`。

### 1.6 写操作幂等去重（`idempotency_key` 与崩溃重放边界）

支持对 `browser.open` 与 `browser.act` 传入可选 `idempotency_key: Option<String>`：

- **键校验**：长度 `1..=128`，仅允许 ASCII `[A-Za-z0-9._:-]`，非法直接拒绝（`-32602` / `PolicyDenied`）。
- **分层归属**：完全收口在 `octoii-browser-mcp` 的 `IdempotencyStore` 中，**不侵入 `BrowserBackend` trait**。
- **执行语义**：
  1. **指纹绑定**：每条幂等记录绑定 `(tool_name, idempotency_key, request_blake3)`。若相同 `idempotency_key` 被复用于不同请求体，立即返回 `BrowserError::PolicyDenied("idempotency_key reused with different parameters")`，防止误重放。
  2. **并发合并（Single-flight）**：同一 key 正在执行时，并发重复请求挂起等待首个执行结果，绝不触发两次 `open`/`act`。
  3. **可缓存结果范围**：仅缓存成功响应（`isError: false`）与确定性业务拒绝（如 `PolicyDenied`）；**不缓存** `HandoffRequired`、`HandoffPending`、`Timeout`、`BackendUnavailable` 等瞬态/待人工状态，确保人工接管或恢复后可原样重试。
  4. **有界内存 + 可选持久回执（明确跨进程崩溃边界与 Write-Before-Reply）**：
     - 默认为进程内有界 LRU + TTL 缓存（默认上限 `1024` 条、TTL `900s`），适用于同一 MCP 进程内的网络重试/并发去重；
     - 为支持 `octoii-daemon` 崩溃重启并拉起新 MCP 子进程后的**跨进程幂等重放**，CLI `octoii-browser mcp` 提供可选 `--idempotency-store <path>`（无硬编码 `$HOME` 假设）：使用当前 UID 独占的 `0600` 原子持久化回执文件（仅保存脱敏后的 `structuredContent` 摘要、请求指纹与过期时间戳，启动时加载未过期条目并自动裁剪过期项，绝不落盘截图字节或敏感凭据）；
     - **Write-Before-Reply 硬性写序**：开启 `--idempotency-store` 时，必须在 `open`/`act` 完成后、**向 stdio 写出 MCP 响应行之前**完成临时文件 + `0600` + `fsync`/`rename` 原子落盘，防止回包瞬间宿主崩溃丢失回执。

---

## §2 模块二：多 Agent Tab 隔离与进程内扩展机制

### 2.1 `owner_session` 多 Agent Tab 归属隔离与配额

当多个子 Agent / 并发会话共用同一个 `HostBackend` 或 `UserBrowser` 守护进程时，防止互相误看、误操作或误关对方标签页：

- **契约升级（`octoii-browser-core`）**：
  - 新增 `SessionId` 校验规则：`1..=64` 字节，仅允许 ASCII `[A-Za-z0-9._:-]`。
  - `OpenRequest` 新增 `pub owner_session: Option<String>`。
  - `BrowserHandle` 新增 `pub owner_session: Option<String>`（反映该标签当前归属）。
  - `BrowserBackend` 签名为零歧义直改（无兼容垫片）：
    - `list(&self, owner_session: Option<&str>) -> BoxFuture<'_, Result<Vec<BrowserHandle>, BrowserError>>`
    - `observe` / `act` / `request_handoff` / `wait_handoff` / `close` 均在后端严格核验 `handle.owner_session` 与后端记录的真实归属一致；若该 Tab 已被某个 `owner_session` 拥有，则任何不同的 `owner_session`（包括 `None`）调用一律返回 `BrowserError::PolicyDenied("tab belongs to another session")`。
- **MCP 与 CLI 接线**：
  - `octoii-browser mcp` 支持可选 `--owner-session <session_id>`（为整条 stdio 会话绑定默认归属，绑定后拒绝调用方伪造其他 `owner_session`）；未绑定时允许每次工具调用在 `browser.open` / `browser.list` 中显式传入 `owner_session`（供单进程多路复用宿主使用）。
  - `browser.list` 支持可选 `{ owner_session?: string }` 参数：传入时仅返回归属该会话的标签页（外加 `UserBrowser` 中尚未声明归属的 `UserLent` 标签页）；未传入时在未锁定进程下返回全部可见标签页。
- **弹窗继承与每会话配额**：
  - 由某标签页派生的弹窗（`target="_blank"` / `window.open`）自动继承父标签页的 `owner_session` 并计入同一会话配额；
  - `HostOptions` 与 `BridgeDaemon` 新增 `max_tabs_per_session: usize`（默认 `8`，CLI `--max-tabs-per-session <n>`，硬上限 `32`），超限时 `open` 返回 `BrowserError::PolicyDenied("session tab quota exceeded")`，超限弹窗直接关闭不纳管。

### 2.2 进程内 Rust `BrowserHook` 中间件与 `AuditSink`

为选择直接内嵌 `octoii-browser-*` crate 的第三方 Rust 宿主提供零进程开销的策略与观测扩展点（进程隔离宿主如 `octoii-daemon` 则继续通过 stdio / `0600` UDS 对接，零 Cargo 依赖），全部定义在纯叶 `octoii-browser-core`：

```rust
pub enum PreActDecision {
    Allow,
    Deny(String),
    RequireHandoff(HandoffReason),
}

pub trait BrowserHook: Send + Sync {
    fn before_open<'a>(&'a self, _request: &'a OpenRequest) -> BoxFuture<'a, Result<(), BrowserError>> {
        Box::pin(async { Ok(()) })
    }
    fn before_act<'a>(&'a self, _handle: &'a BrowserHandle, _action: &'a BrowserAction) -> BoxFuture<'a, PreActDecision> {
        Box::pin(async { PreActDecision::Allow })
    }
    fn after_observe<'a>(&'a self, _view: &'a mut PageView) -> BoxFuture<'a, ()> {
        Box::pin(async {})
    }
}
```

- `HookedBackend`（位于 `octoii-browser-core`）：组合 `Arc<dyn BrowserBackend>` + `Vec<Arc<dyn BrowserHook>>` + `Arc<dyn AuditSink>`，本身实现 `BrowserBackend`：
  - `open` 先按序执行全部 `before_open`，任一失败即短路；
  - `act` 先按序执行全部 `before_act`，遇 `Deny(reason)` 返回 `BrowserError::PolicyDenied(reason)`，遇 `RequireHandoff(reason)` 返回 `BrowserError::HandoffRequired(reason)`；
  - `observe` 在底层 `PageView` 经默认 `Sanitizer` 脱敏后再按序执行 `after_observe`，允许宿主叠加企业级 PII 脱敏或自定义裁剪（且不得恢复被内置 `Sanitizer` 移除的凭据）。

### 2.3 `--approve-eval-file <path>`（复用现有 BLAKE3 白名单）

- CLI `octoii-browser mcp` 新增可重复参数 `--approve-eval-file <path>`；
- 启动时校验每个路径为存在的普通文件（拒绝目录/FIFO/设备文件）且大小 `<= 256 KiB`、合法 UTF-8，读取内容计算 `eval_digest(&script)` 后合入 `HostOptions.approved_eval_digests`；
- 与 `--approve-eval-digest` 共用同一条校验路径，仍然**严格仅限 `Host` 后端**，`UserBrowser` 继续全面禁止任意页面 `Eval`。

---

## §3 模块三：全链路脱敏审计流（`AuditSink`）

在 `octoii-browser-core` 定义统一的脱敏审计契约，并贯穿 `HostBackend`、`BridgeDaemon` 与远程 Handoff / Passkey 执行路径：

```rust
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AuditActionKind {
    Open,
    Observe,
    Act(String),          // 仅记录动作变体名，如 "click" / "type" / "eval"，绝不记录 Type.text 或脚本全文
    HandoffBegin,
    HandoffResolve,
    SecretFill,
    HandoffScreencastStart,
    HandoffScreencastStop,
    PasskeyRegister,
    PasskeyAssert,
    Download,
    Close,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AuditEvent {
    pub timestamp_ms: u64,
    pub location: BrowserLocation,
    pub owner_session: Option<String>,
    pub handle_id: Option<String>,
    pub idempotency_key: Option<String>, // 1:1 关联宿主 effect_id
    pub handoff_id: Option<String>,      // 串联 HandoffBegin -> SecretFill/Screencast -> HandoffResolve
    pub origin: Option<String>,          // 仅 scheme://host[:port]，绝不含路径查询参数或凭据
    pub action_kind: AuditActionKind,
    pub outcome: AuditOutcome,           // Ok | Denied(code) | Error(code)
    pub approval_source: Option<String>, // e.g. "host_eval_digest", "human_local", "remote_approval:<id>"
    pub artifact_blake3: Option<String>, // 截图、下载、Eval 脚本或 Passkey 凭据 ID 摘要
}

pub trait AuditSink: Send + Sync {
    fn record(&self, event: AuditEvent);
}
```

- 默认实现：`NoopAuditSink`（零开销）与 `JsonlAuditSink`（以 `0600` 权限追加写入 `--audit-log <path>`，内置简单有界轮转：单文件上限 `16 MiB`、保留最近 `2` 份归档，均维持 `0600`，防止 24×7 VPS 写爆磁盘）；
- **安全不变量**：`AuditEvent` 结构上不包含 `Type.text`、`SecretText`、密码、OTP、Cookie、Authorization 头或完整查询串；单测通过金丝雀密钥字符串断言所有审计输出零泄露。

---

## §4 模块四：远程无人值守闭环（双模 Handoff、`SecretFill`、`HandoffScreencast` 与 Agent 专用 Passkey）

本模块将 `RFC-0001 §8` 全面落地进 `v0.0.2`，并严格隔离 **Agent 控制面（MCP）** 与 **人类/受信任宿主特权控制面（Rust API / `0600` UDS / CLI stdin）**。

### 4.1 特权面隔离铁律（核心架构决策）

| 能力 | Agent（MCP `browser.*`）能否调用 | 允许的调用面 |
| --- | :---: | --- |
| `browser.handoff(begin / wait)` | **是** | MCP / CLI / Rust API |
| `SecretFill`（零知识凭据/OTP 注入 & 自动填充确认提交） | **绝对禁止** | 受信任宿主经同 UID 控制连接或进程内 Rust API 注入。路径模式的 CLI 从 stdin 读取密文，严禁经 argv 传递 |
| `HandoffScreencast`（实时画面流 + 人类专属坐标/按键输入） | **绝对禁止** | 受信任宿主经同 UID 控制连接（可由 Octoii `peer_mesh` 等加密认证通道承载）或进程内 Rust API |
| `Passkey` 注册与单次断言（CDP `WebAuthn`） | **绝对禁止** | 受信任宿主经 Host 控制连接或 Rust API 在持有单次人类审批令牌时调用 |

> **带外控制面**。Host MCP 支持使用 `--control-socket <path>` 监听 `0600` Unix socket，或使用 `--control-fd <fd>` 接收已连接的 Unix 流。两项互斥，默认关闭。`--control-fd` 仅用于 Host，`auto` 选中 Host，`user` 拒绝。`UserBrowser` 复用 `BridgeDaemon --socket`。两种传输共用同 UID 校验、帧协议与特权 RPC。
> 1. **显式存储路径**。`--control-socket`、`--artifact-dir`、`--download-dir`、`--idempotency-store` 和 `--audit-log` 尊重宿主传入的路径。临时 profile 使用 `TMPDIR`。显式下载目录与临时 profile 组合使用时无需访问 `$HOME` 下的应用数据目录。
> 2. **Stale Socket 安全接管与退出清理**：绑定 `--control-socket` 前先尝试 `connect()`——仅返回 `ECONNREFUSED` 时才 `unlink` 重绑，连通则报错拒绝覆盖活实例；进程退出 / `SIGTERM` / stdio EOF 时必先发 `Page.stopScreencast` + `detach` 再 `unlink` 套接字；
> 3. **帧上限、状态推送与级联清理**：控制面 UDS 帧上限设为 **`4 MiB`**（覆盖 `2 MiB` `HandoffScreencast` 单帧，与 Agent MCP `128 KiB` 彻底隔离）；支持向控制面订阅连接单向推送轻量 `HandoffStateChanged` 事件；提供带外 `CloseSessionTabs { owner_session }` 原语（永不暴露给 LLM MCP），供宿主在级联停机或归档会话时一次性回收残留标签页；
> 4. **稳定 Handoff 载荷与精准错误码**：`HandoffState::WaitingForHuman` 稳定携带 `handoff_id`、`handle_id`、`origin`、`reason`、`instructions`、`started_at_ms`、`expires_at_ms: Option<u64>`；控制面与 `BrowserError` 显式区分 `HandoffNotActive`（`handoff_not_active`）、`ApprovalExpiredOrReplayed`（`approval_expired_or_replayed`）、`OriginOrRpMismatch`（`origin_or_rp_mismatch`）与 `PasskeyHardwareRequired`（`passkey_hardware_required`），避免宿主解析错误文案。

#### 继承控制连接（`--control-fd`）

宿主创建 `socketpair(AF_UNIX, SOCK_STREAM)`，保留一端并把另一端的 fd 编号传给子进程。子进程接管 fd，拒绝 `0`、`1`、`2`、文件、管道、监听 socket 和未连接的流。两端地址为 `AF_UNIX`，对端有效 UID 与当前进程一致。接管后设置 `FD_CLOEXEC` 和非阻塞。此路径不会绑定、监听、接受或清理 pathname socket，也无需 pathname `chmod`。

单连接上的每条消息使用四字节小端长度和 JSON 正文，最大 `4 MiB`。宿主以 `{"type":"control","id":1,"request":{"method":"subscribe_handoffs"}}` 发送请求。并发请求使用各自的 `id`，回复格式保持 `{"type":"control_reply","id":1,"ok":true,"result":{"subscribed":true}}`。订阅确认之后，服务端在同一连接推送 `ControlEvent` JSON。命令执行和订阅各有 32 个并发槽位。慢接收端会丢失部分截图帧。已开始发送的帧结束后，回复和接管状态变更优先于新的截图帧。控制连接 EOF、MCP stdin EOF 或 `SIGTERM` 结束订阅并关闭隔离 Chromium。

### 4.2 零知识凭据 / OTP 注入（`SecretFill`）

- **内存安全类型（`octoii-browser-core`，引入 `zeroize`）**：
  - `SecretText`：内部封装 `Zeroizing<String>`，自定义 `Debug` 固定输出 `"[REDACTED]"`，不实现 `Display` 与 `Serialize`（仅在受控边界反序列化接收后立即消费并擦除内存）。
  - `SecretFillOperation`（无布尔标志参数，清晰表达两种场景）：
    - `InjectAndSubmit { fields: Vec<SecretField>, submit_ref_id: Option<String> }`（`SecretField { ref_id: String, value: SecretText, clear_first: bool }`）
    - `SubmitAutofilled { submit_ref_id: String }`（Chrome Password Manager 已自动填充时，仅在人类明确审批后点击/提交，密码值永不被读取）
  - `SecretFillRequest { handle: BrowserHandle, handoff_id: String, approval_id: String, expires_at_ms: Option<u64>, operation: SecretFillOperation }`
- **执行语义与安全闭环**：
  1. 必须校验 `handle` 当前正处于 `HandoffState::WaitingForHuman { handoff_id, .. }`（否则返回 `BrowserError::HandoffNotActive`），且 `approval_id` 非空、未过期且**未被消费过**（单次消费 Single-Use：执行时立即记入有界已用集合，重放直接返回 `BrowserError::ApprovalExpiredOrReplayed`）；
  2. **Host**：经私有 CDP pipe 聚焦目标元素 → 可选清空 → `Input.insertText` 注入密文 → 可选触发 `submit_ref_id`；操作完毕立即 `drop` 并 zeroize `SecretText`；
  3. **UserBrowser**：
     - 本地 Handoff 默认仍保持 `chrome.debugger.detach`；
     - 仅当人类通过远程审批显式触发 `SecretFill` 时，`BridgeDaemon` 向扩展发送单次特权 `handoff.remote_attach` → 校验页面仍属合法 origin → 仅执行 `DOM.focus` / `Input.insertText` / `Click`（全程受 `CdpMethodPolicy` 约束，**绝不读取输入框 `value`**）→ 完成后**立即 `chrome.debugger.detach`** 退回无 debugger 状态，等待人类决定 `Continue` 或继续操作；
  4. **零泄露保障**：不向 `Console`/`Network`/诊断缓冲写入任何明文，不回显填入值，`AuditSink` 仅记录 `AuditActionKind::SecretFill` + `approval_id` + `origin`。

### 4.3 远程实时画面接管（`HandoffScreencast`）

面向人在外通过手机处理 CAPTCHA / 滑块 / OAuth 勾选等视觉交互场景：

- **特权双层 CDP 门禁（扩展 `CdpMethodPolicy`）**：
  - 在 `octoii-browser-core::CdpMethodPolicy` 与 `extension/src/cdp-policy.ts` 中新增独立常量表（与黄金测试 1:1 绑定，且与 `METHODS` / `DENIED_METHODS` 严格不相交）：
    - `HANDOFF_SCREENCAST_METHODS`: `["Page.startScreencast", "Page.stopScreencast", "Page.screencastFrameAck"]`
    - `HANDOFF_SCREENCAST_EVENTS`: `["Page.screencastFrame"]`
  - **硬约束**：普通 Agent `CdpPage` 路径永远无权调用上述方法；仅当某标签页处于 `WaitingForHuman` 且拥有活跃的人类远程接管会话（`ScreencastSession`）时，才允许在扩展与 `BridgeDaemon` 双侧放行。
- **帧流与人类输入通道**：
  - `ScreencastConfig { format: ScreencastFormat /* Jpeg { quality: u8 } | Png */, max_width: u32, max_height: u32, every_nth_frame: u8 }`（强边界校验：宽/高 `<= 1920`、`quality: 30..=90`、单帧解码体积上限 `2 MiB`、有界背压通道容量 `4`，丢弃旧帧防 OOM）。
  - `HumanInputEvent`：
    - `MouseMove { x: f64, y: f64 }`
    - `MouseDown { x: f64, y: f64, button: MouseButton }`
    - `MouseUp { x: f64, y: f64, button: MouseButton }`
    - `Wheel { x: f64, y: f64, delta_x: f64, delta_y: f64 }`
    - `Key { key: String, modifiers: BTreeSet<KeyModifier> }`
    - `InsertText(SecretText)`（仅人类端输入，zeroize）
  - **严格并发隔离**：
    - `ScreencastSession` 存活期间，Agent 对该标签页的任何 `act` 请求持续返回 `BrowserError::HandoffPending`，`observe` 仅返回 `HandoffState`；
    - 会话结束（`stop_screencast`、`Continue`、`Reclaim`、断连或超时）时，`Drop` / 清理路径必发 `Page.stopScreencast`；在 `UserBrowser` 上若尚未 `Continue` 则立即 `detach`，确保不残留附着态；
    - 远程传输由宿主（如 Octoii `peer_mesh`）承载 `0600` UDS 帧或 crate 异步流，`octoii-browser` 自身**不监听任何 TCP 端口**。

### 4.4 可撤销的 Agent 专用 Passkey 代理（CDP `WebAuthn`）

面向支持绑定多把 Passkey 的现代站点（GitHub、Google、Stripe、Cloudflare、Linear 等），为 `Host`（尤其是 `ProfileMode::Named` 无人值守工作上下文）提供受控、可吊销的专用软件 Passkey：

- **明确安全边界**：
  - **绝不**读取或绕过 macOS Secure Enclave / iCloud Touch ID / Windows Hello 等个人硬件 Passkey；
  - 严格限定为由用户显式为 Agent 注册并绑定到站点的独立凭据（可随时在目标站点后台单独吊销）；
  - 强制要求硬件厂商 AAGUID 证明的高敏站点，自动返回 `BrowserError::PasskeyHardwareRequired`（引导回落至人工 Handoff）。
- **抽象与存储（依赖反转，保持 `core` 零 OS FFI）**：
  - 在 `octoii-browser-core` 定义纯契约：
    - `PasskeyRecordMeta { credential_id_b64url: String, rp_id: String, user_handle_b64url: String, label: String, created_at_ms: u64, sign_count: u32 }`
    - `PasskeyApproval { approval_id: String, rp_id: String, credential_id_b64url: String, expires_at_ms: u64 }`（强校验未过期、**单次消费 Single-Use** 且 `rp_id` 与当前页面精确匹配）
    - `PasskeyVault` trait（位于 `octoii-browser-cdp` 或 `core` 异步 trait）：`store_key`, `load_key`（返回 `Zeroizing<Vec<u8>>` PKCS#8 ES256 私钥）, `increment_sign_count`, `list_meta`, `revoke`。
  - 默认本机实现（`octoii-browser-cdp::webauthn`）：
    - macOS：调用系统 Keychain（服务名 `io.octoii.browser.agent-passkey`，仅当前登录用户可访问）；
    - Linux：本期默认 fail-closed，进程内集成可通过 `PasskeyVault` 注入平台密钥存储；
    - 测试环境：内存 `MemoryPasskeyVault`，保证 CI 100% 可复现、不污染宿主机 Keychain。
- **单次审批闭环（RAII 卸载守卫）**：
  1. **注册（`register_agent_passkey`）**：在活跃 `Host` 页面（已通过人类审批）调用 `WebAuthn.enable` → `WebAuthn.addVirtualAuthenticator({ protocol: "ctap2", transport: "internal", hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true })` → 执行站点注册流程 → `WebAuthn.getCredential` 读取新生成的 PKCS#8 私钥与元数据 → 卸载虚拟认证器并禁用 WebAuthn → 存入 `PasskeyVault` 并擦除内存私钥。取消时由 `Drop` 守卫清理。
  2. **单次登录断言（`assert_agent_passkey`）**：
     - 校验 `PasskeyApproval` 未过期且未被重放（否则返回 `BrowserError::ApprovalExpiredOrReplayed`）、与当前页面 `rp_id` 精确匹配（严格拒绝子域/跨源错配，返回 `BrowserError::OriginOrRpMismatch`），立即将 `approval_id` 标记为已消费；无审批直接返回 `BrowserError::HandoffRequired(HandoffReason::Passkey)`；
     - 临时创建虚拟认证器 → 仅注入该单条凭据（`WebAuthn.addCredential`）→ 收到首次 `credentialAsserted` 事件后立即移除虚拟认证器并关闭 `WebAuthn`，再回写递增后的 `signCount`。以 `Drop` 守卫补齐失败和取消清理。审批在当前守护进程内严格单次消费。Chromium 在认证器移除前不提供原子签名次数上限。
     - 向 `AuditSink` 写入 `AuditActionKind::PasskeyAssert`（含 `rp_id`、`approval_id`、凭据摘要，绝不含私钥）。

---

## §5 严格单向 DAG 与 Crate 变更总览

保持 `RFC-0001 §2` 的单向无环依赖图不变：

| Crate | `v0.0.2` 核心变更 | 依赖新增约束 |
| --- | --- | --- |
| `octoii-browser-core` | `ObserveView`（`Viewport` / `FullPage` / `Markdown` / `Html` / `Minimal`）、`ScreenshotFormat`（`Jpeg { quality }` / `Png`）、`ScreenshotMode`、`ScreenshotRequest`、`ScreenshotArtifact`（通用 JPEG/PNG 校验）、紧凑缩进树渲染器（取代 `PageView.a11y` 与重复 `text`，输出 `PageView.{view, content, content_truncated, diagnostics_truncated}`）、`OpenRequest.owner_session`、`BrowserHandle.owner_session`、`BrowserBackend::list(owner_session)`、`HandoffState::WaitingForHuman.{handle_id, origin, expires_at_ms}`、`BrowserError::{SelectorNotFound, HandoffNotActive, ApprovalExpiredOrReplayed, OriginOrRpMismatch, PasskeyHardwareRequired}`、全量输出 `JsonSchema`、`BrowserHook` + `HookedBackend`、`AuditSink` + `AuditEvent.{idempotency_key, handoff_id}`、`SecretText` (`zeroize`)、`SecretFillRequest`、`ScreencastConfig` / `HumanInputEvent`、`PasskeyRecordMeta` / `PasskeyApproval`、`CdpMethodPolicy::HANDOFF_SCREENCAST_*` | 新增纯内存的 `zeroize` 与 JPEG 解码器。继续**禁止** `tokio`/网络/文件 I/O/OS FFI |
| `octoii-browser-cdp` | `CdpPage::observe` 落地紧凑缩进树（先视口/可见性裁剪与弹窗优先、仅交互节点分配 `ref_id`、复合容器与 `<select>` 折叠）、`Markdown`（实时 DOM 转 GFM Markdown）与 `Html`（脱敏清洗 HTML）抽取、`root_selector` 容器裁剪、JPEG/PNG 截图；`HostOptions.{download_directory, max_tabs_per_session, audit_sink}`；`HostBackend` 多会话 `owner_session` 隔离、弹窗继承/配额与 `close_session_tabs`；`Host` 侧 `SecretFill`（单次 `approval_id` 防重放）、`HandoffScreencast`、`webauthn`（虚拟认证器 RAII + `PasskeyVault`）与 `AuditSink` 打点 | 零新 TCP 监听端口；`reqwest` 继续禁用 |
| `octoii-browser-bridge` | `TabLeaseTable` 增加 `owner_session` 隔离、`max_tabs_per_session` 配额与 `close_session_tabs`；UDS 协议（`4 MiB` 控制面帧上限）新增特权 `HandoffSecretFill`、`HandoffScreencastStart/Input/Stop`、`HandoffRemoteAttach`、`Passkey*`、`CloseSessionTabs` 与 `HandoffStateChanged` 推送，并提供可复用的 `ControlServer`（`connect()` 探测安全接管 + 退出清理，供 `Host` MCP 的 `--control-socket`、`--control-fd` 与 `BridgeDaemon` 共用）；对接 `AuditSink` | 仍仅走 `0600` UDS（Peer UID 校验）+ Native Messaging |
| `octoii-browser-mcp` | 6 工具补齐 `outputSchema` + `annotations`；`content[0].text` 单行摘要瘦身 + `--max-response-bytes` 确定性裁剪（`diagnostics` → `content`）；`McpOptions.{artifact_dir, screenshot_policy, max_response_bytes, owner_session, idempotency_store}`；内容寻址 `<blake3_hex>.jpg|.png` 落盘；`IdempotencyStore`（single-flight + LRU/TTL + Write-Before-Reply `0600` 持久回执）；拒绝伪造 `owner_session` | 仍通过 `Arc<dyn BrowserBackend>` 注入，零具体后端耦合 |
| `octoii-browser-cli` | `mcp` 新增 `--artifact-dir`, `--screenshot-policy`, `--max-response-bytes`, `--download-dir`, `--owner-session`, `--max-tabs-per-session`, `--approve-eval-file`, `--idempotency-store`, `--audit-log`（含 `16 MiB × 2` 有界轮转）, `--control-socket` 与 `--control-fd`；`handoff` 新增 `secret-fill`（仅 stdin 读取密文，支持连接 `--socket` 或 `--control-socket`）；`passkey` 管理子命令（`list`/`revoke`） | 严禁通过 argv 传递任何密码/OTP；全部路径参数无 `$HOME` 硬编码 |
| `extension/` | `cdp-policy.ts` 同步 `HANDOFF_SCREENCAST_METHODS` / `HANDOFF_SCREENCAST_EVENTS`；`background.ts` 增加仅在 `WaitingForHuman` 远程接管期间生效的 `handoff.remote_attach` / `handoff.screencast` 门禁（结束立即 `detach`） | `manifest.json` 权限**零新增**（仍严禁 `cookies`/`webRequest`/`<all_urls>` 等） |

---

## §6 实施里程碑（`V2-M1` – `V2-M4`）与验收门禁

所有里程碑均在 `main` 上以干净的原子 commit 依次推进，每阶段必须全部通过全局门禁。

### `V2-M1`：`octoii-browser-core` 契约升级、紧凑树渲染、Hook / AuditSink 与安全类型

- **范围**：
  - 升级 `ObserveRequest`（`ObserveView`、`root_selector`、`ScreenshotRequest` + `ScreenshotFormat::Jpeg | Png`、`max_content_bytes`、`max_nodes`，彻底移除布尔标志组合）、`PageView`（`view`、`content`、`content_truncated`、`diagnostics_truncated`）、`ScreenshotArtifact`（PNG/JPEG 双格式解码校验）、`OpenRequest` / `BrowserHandle`（`owner_session`）、`BrowserBackend::list(owner_session)`、`HandoffState::WaitingForHuman`（`handle_id`、`origin`、`expires_at_ms`）、`BrowserError` 新错误码，为全部 MCP 输出结构补齐 `JsonSchema`；
  - 落地紧凑缩进树压缩与渲染纯函数（仅交互节点保留 `ref_id`、复合包装与 `<select>` 选项折叠、弹窗优先、`Viewport` / `FullPage` 输出）；
  - 落地 `BrowserHook` / `HookedBackend`、`AuditSink` / `AuditEvent`（含 `idempotency_key` 与 `handoff_id`）、`SecretText`（`zeroize`）、`SecretFillRequest`、`ScreencastConfig` / `HumanInputEvent`、`PasskeyRecordMeta` / `PasskeyApproval`；
  - 在 `CdpMethodPolicy` 增补 `HANDOFF_SCREENCAST_METHODS` / `HANDOFF_SCREENCAST_EVENTS` 并验证与 `METHODS` / `DENIED_METHODS` 严格不相交。
- **验证**：
  - 单元测试覆盖紧凑树渲染与复合折叠、`ScreenshotArtifact` PNG/JPEG 双格式头/尺寸校验、`SessionId` / `root_selector` 校验、`HookedBackend` 拦截顺序（`Deny` / `RequireHandoff` / `after_observe`）、`SecretText` `Debug` 脱敏、`CdpMethodPolicy` 不相交性断言。

### `V2-M2`：高压缩观测引擎 + Markdown/HTML 抓取 + MCP 深度互通 + 多会话隔离

- **范围**：
  - `octoii-browser-cdp`：`CdpPage::observe` 实现紧凑缩进树（先测可见性/视口并支持弹窗优先、仅交互节点分配 `ref_id`）、`ObserveView::Markdown`（实时 DOM 转 GFM Markdown，剥离脚本/样式/导航 chrome 并脱敏链接与凭据）、`ObserveView::Html`（脱敏清洗完整 HTML）、`ObserveView::Minimal`、`root_selector` 容器裁剪与 JPEG/PNG 截图；`HostBackend` 实现 `owner_session` 隔离、弹窗归属继承、`max_tabs_per_session` 配额、`close_session_tabs`、`--download-dir` 对称挂载；
  - `octoii-browser-bridge`：`TabLeaseTable` 实现 `owner_session` 隔离、配额与 `close_session_tabs`；
  - `octoii-browser-mcp`：`outputSchema` + `annotations`、`content[0].text` 单行摘要瘦身、`--max-response-bytes` 确定性裁剪（`diagnostics` → `content`）、`--artifact-dir` + `--screenshot-policy`（默认 `file-only` 强制落盘 `<blake3_hex>.jpg|.png` `0600` 并拒绝 `inline`）、`IdempotencyStore`（指纹校验、并发合并、瞬态错误不缓存、Write-Before-Reply `0600` 持久回执）、`owner_session` 透传与会话锁定；
  - `octoii-browser-cli`：落地 `--artifact-dir`、`--screenshot-policy`、`--max-response-bytes`、`--download-dir`、`--owner-session`、`--max-tabs-per-session`、`--approve-eval-file`、`--idempotency-store`、`--audit-log`（`JsonlAuditSink` 含 `16 MiB × 2` 有界轮转）。
- **验证**：
  - MCP 集成测试：校验全部 6 个工具的 `outputSchema` 与 `structuredContent` 吻合、`annotations` 精确；验证 `content[0].text` 不再重复整份 JSON 且 `--max-response-bytes 114688` 严格封顶；验证配置 `--artifact-dir` 后省略 `screenshot.mode` 自动落盘 `<blake3_hex>.jpg|.png` 且硬传 `inline` 被 fail-closed 拒绝；验证 `idempotency_key` 并发单次执行、参数冲突拒绝、Write-Before-Reply 持久重启重放、`HandoffRequired` 不被缓存；
  - 真实 headless Chromium 集成测试：验证 `Viewport` 紧凑树仅给交互元素分配 `ref_id` 且弹窗/视口优先；验证 `Markdown` 正确转换标题/列表/代码块/表格/脱敏链接并剥离导航与密码值；验证 `Html` 移除 `<script>`/`on*`/密码值；验证 `root_selector` 裁剪及未命中返回 `SelectorNotFound`；验证 JPEG/PNG 截图、多 `owner_session` 隔离与配额、`--download-dir` 与 `--approve-eval-file` 端到端生效。

### `V2-M3`：远程双模 Handoff（`SecretFill` + `HandoffScreencast`）、统一带外控制面与扩展门禁

- **范围**：
  - `octoii-browser-cdp` + `octoii-browser-bridge` + `extension/`：实现 `SecretFill`（`InjectAndSubmit` / `SubmitAutofilled` + 单次消费 `approval_id` 防重放）与 `HandoffScreencast`（有界帧流 + `HumanInputEvent` + RAII 停流/卸载）；
  - `octoii-browser-bridge` + `octoii-browser-cli`：提供可复用的 `0600` Peer-UID 校验 `ControlServer`（`4 MiB` 帧上限、`connect()` 探测安全接管与退出清理、`CloseSessionTabs` 级联清理、`HandoffStateChanged` 单向推送），由 `octoii-browser mcp --control-socket <path>` 暴露给进程隔离的受信任宿主（`Host` 与 `UserBrowser` 共用同一套带外特权 RPC，不向 MCP stdio 暴露）；
  - `extension/src/cdp-policy.ts` 与 `extension/src/background.ts` 接入 `HANDOFF_SCREENCAST_*` 特权门禁（仅 `WaitingForHuman` 远程会话期间放行，结束即 `detach`）；
  - 同步更新跨仓安全黄金测试（校验 `HANDOFF_SCREENCAST_*` Rust/TS 1:1 一致，且 `manifest.json` 权限零新增）；
  - 全路径接入 `AuditSink` 打点，CLI 新增 `handoff secret-fill`（强制仅从 stdin 读取密文）。
- **验证**：
  - 金丝雀密文端到端测试：注入唯一密文字符串后，断言 `PageView`、`DiagnosticsBatch`、`AuditEvent` / JSONL 日志与错误文本中均**零出现**明文；验证同一 `approval_id` 二次重放返回 `ApprovalExpiredOrReplayed`；
  - `ControlServer` 测试：验证 `CloseSessionTabs` 回收目标会话全部标签页、活实例 socket 拒绝被覆盖、退出自动 `unlink`、`HandoffStateChanged` 推送；
  - `UserBrowser` 模拟扩展端到端测试：验证本地 Handoff 保持 `detach`、远程 `SecretFill` 完成后自动 `detach`、`HandoffScreencast` 期间 Agent `act` 持续返回 `HandoffPending`、非 Handoff 态调用 `Page.startScreencast` 被 Rust 与扩展双侧硬拒。

### `V2-M4`：可撤销 Agent 专用 Passkey 代理（CDP `WebAuthn`）与发布收口

- **范围**：
  - `octoii-browser-cdp::webauthn`：落地 `PasskeyVault`（macOS Keychain + 内存测试后端）与 `HostBackend` 单次审批虚拟认证器闭环（`register_agent_passkey` / `assert_agent_passkey` + `approval_id` 单次消费防重放 + `rp_id` 精确匹配 + RAII 卸载守卫 + `AuditSink`）；经 `ControlServer` 对进程隔离宿主暴露；
  - `octoii-browser-cli`：`passkey list` / `passkey revoke` 管理子命令；
  - 同步更新 `docs/ARCHITECTURE.md`、`README.md`、`docs/rfcs/0001-octoii-browser-architecture.md`（交叉引用 RFC-0002），准备 `v0.0.2` 发布。
- **验证**：
  - 真实 headless Chromium 对本地 WebAuthn Relying Party 测试：完整跑通「注册 Agent Passkey → 凭证落库 → 未审批断言被拒（返回 `HandoffRequired(Passkey)`）→ 持有有效 `PasskeyApproval` 完成单次断言登录 → 虚拟认证器立即卸载 → `signCount` 递增 → 同一 `approval_id` 重放返回 `ApprovalExpiredOrReplayed` → 错配 `rp_id` 返回 `OriginOrRpMismatch` → 吊销后拒绝」全链路；
  - `AuditSink` 验证所有注册/断言记录均零私钥泄露。

### 全局质量门禁（每个里程碑必过）

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cd extension && npm run typecheck && npm run build && npm test
```
