# RFC-0003: `octoii-browser` — 通用平台化与可插拔架构（长期演进与 `v0.0.4` 实施规范）

- **Status**: Approved for Implementation (Target Release: `v0.0.4`)
- **Author**: octoii-works
- **Depends On**: [RFC-0001](0001-octoii-browser-architecture.md)（`v0.0.1` 底座）、[RFC-0002](0002-agent-os-interop.md)（`v0.0.2` 紧凑观测与远程接管）
- **Target Repository**: `https://github.com/octoii-works/octoii-browser`
- **Rust Edition / MSRV**: Rust 2024 / `1.100`

---

## §0 架构哲学：极小可信内核 + 正交插槽

`octoii-browser` 定位为**独立、通用、安全第一的开源 AI 浏览器底座**，服务任意 Agent-OS、IDE、CLI、CI 与云端沙箱宿主（不耦合任何特定宿主）。

为避免围绕单点宿主问题不断堆叠特例开关，本 RFC 确立长期演进的三大原则：

1. **Design, not patches**：任何新环境/宿主诉求必须抽象进正交的平台概念（Transport / Provider / RuntimeProfile / Driver），绝不打临时补丁。
2. **双形态插件化，拒绝重型动态插件加载器**：
   - **进程内插件（Rust SDK）**：通过 L0/L1 纯对象安全 Trait（`BrowserBackend`、`CdpTransport`、`BrowserHook`、`AuditSink`、`PasskeyVault`）组合；
   - **跨进程插件（语言无关 Sidecar）**：通过两条严格隔离的标准线协议——**Agent 面（MCP `2025-11-25`）**与**特权宿主控制面（`ControlProtocol` over UDS / Inherited FD）**——让任意语言宿主自由挂载策略、密钥库、人类接管 UI 与审计采集；
   - 不在内核引入 `.so` / WASM 动态插件运行时，维持极小可信计算基（TCB）。
3. **浏览器内核策略**：L0 `BrowserBackend` 保持 100% 内核无关（未来社区可零侵入以独立 crate 实现 `WebDriver BiDi` 等驱动）；官方内置实现聚焦打透 **Chromium 生态全覆盖**（含 `chrome-headless-shell` 最小核心、`Chrome for Testing` 与任意 Chromium 衍生日用浏览器），不在内核维护协议残缺的 Firefox/Safari 异构引擎。

---

## §1 长期四层架构与 6 个正交平台插槽

```text
┌─────────────────────────────────────────────────────────────────────────┐
│ L3 生态适配层（仓库外，任意语言：Agent-OS / IDE / CI / 外部密钥库 / UI） │
└──────────────────┬───────────────────────────────────┬──────────────────┘
                   │ ① Agent 面（不可信/受限）          │ ② 特权控制面（受信任宿主）
                   │    MCP 2025-11-25 (stdio)         │    ControlProtocol (FD/UDS)
                   ▼                                   ▼
┌─────────────────────────────────────────────────────────────────────────┐
│ L2 协议、传输与运行时管理层（octoii-browser-mcp / bridge::control / cli）│
│  · ControlTransport：PathSocket | InheritedFd | InProcess               │
│  · RuntimeProfile：ChromiumSandbox | LaunchDiagnostics | BrowserInstall │
│  · MCP Framing、Budget、ArtifactStore、IdempotencyStore                 │
└──────────────────────────────────┬──────────────────────────────────────┘
                                   ▼
┌─────────────────────────────────────────────────────────────────────────┐
│ L1 驱动与提供者层（octoii-browser-cdp / bridge / extension）             │
│  · BrowserBackend：HostBackend（隔离无头）| BridgeBackend（日用扩展）    │
│  · 统一页面引擎：CdpPage<CdpTransport>                                   │
│  · Providers：PasskeyVault | AuditSink | BrowserHook                    │
└──────────────────────────────────┬──────────────────────────────────────┘
                                   ▼
┌─────────────────────────────────────────────────────────────────────────┐
│ L0 纯确定性微内核（octoii-browser-core，零 tokio / I/O / OS FFI）       │
│  · 契约类型、OriginPolicy、Sanitizer、CompactTree、CdpMethodPolicy       │
└─────────────────────────────────────────────────────────────────────────┘
```

| # | 插槽 | 进程内 Trait | 跨进程契约 / CLI | 定位 |
| --- | --- | --- | --- | --- |
| 1 | **Driver** | `BrowserBackend`、`CdpTransport` | `--backend host\|user\|auto`、`setup --manifest-dir` | 统一驱动隔离无头、日用扩展及未来远程/容器驱动 |
| 2 | **ControlTransport** | `ControlHandler`、`ControlSubscription` | `--control-socket <path>`、`--control-fd <fd>` | 全双工多路复用特权控制通道，零 pathname `AF_UNIX`/`chmod` |
| 3 | **PasskeyProvider** | `PasskeyVault` | `--passkey-vault platform\|external\|none` | 解耦系统钥匙串，支持外部宿主 E2EE 密钥库/KMS 瞬态委托 |
| 4 | **RuntimeProfile** | `HostOptions`（`ChromiumSandbox` + `LaunchDiagnostics`） | `--chromium-sandbox internal\|external`、`install-browser` | 明确内外沙箱边界、统一失败诊断、可选安装官方最小核心 |
| 5 | **Observability** | `AuditSink`、`BrowserHook` | `--audit-log <path>` + 控制面 `SubscribeAudit` | 文件轮转或零落盘实时控制流订阅脱敏审计事件 |
| 6 | **Policy & View** | `OriginPolicy`、`UploadPolicy` | `ObserveView`、`root_selector`、`--approve-eval-file` | 通用高信噪比原语，站点编排留给上层 Skill/CodeMode |

---

## §2 `v0.0.4` 详细设计与契约

### 2.1 `ControlTransport`：继承 FD 全双工控制面（已完成于 `f0c4b83` + `3ace67c`）

- `octoii-browser mcp --control-fd <fd>` 与 `--control-socket <path>` 互斥，且仅限 `Host`（`--backend user` 显式拒绝、`--backend auto` 选 `Host`）；
- 启动严格校验 `fd >= 3`、`S_ISSOCK`、`SO_TYPE == SOCK_STREAM`、Linux `SO_ACCEPTCONN == 0`、`getsockname`/`getpeername` 均为 `AF_UNIX`、同 UID，并立刻设 `FD_CLOEXEC` 与非阻塞；
- 与 `--control-socket` 共享统一全双工多路复用连接循环，回复与状态变更优先于 `ScreencastFrame`（满时丢帧防死锁），控制面 EOF / MCP stdin EOF / `SIGTERM` 均触发完整停流与 Chromium 清理；
- 生产代码中零多余 pathname `chmod`（唯一 pathname `chmod` 仅在显式路径监听 `BoundSocket::bind`）。

### 2.2 `PasskeyProvider`：平台无关的外置无状态委托（`--passkey-vault`）

彻底解除严格沙箱（无 `$HOME/Library/Keychains`、无 SecurityServer、以及 Linux 环境）下对 macOS Keychain 的硬耦合：

- **CLI 与核心枚举（无布尔标志）**：
  ```rust
  pub enum PasskeyVaultMode {
      /// 使用本机平台钥匙串（macOS Keychain；Linux 暂未配置平台库时 fail-closed）。
      Platform,
      /// 外部宿主代管（无状态）：私钥不接触本机 Keychain 或本地磁盘，经认证控制通道瞬态委托。
      External,
      /// 显式关闭 Passkey 能力（所有 Passkey 请求返回 BackendUnavailable）。
      None,
  }
  ```
  - CLI `octoii-browser mcp` 新增 `--passkey-vault platform|external|none`（macOS 默认 `platform`，其他平台默认 `none` 或显式传 `external`；传给 `--backend user` 时 fail-closed 拒绝）。
- **`External` 模式控制面契约（严格仅限认证 `ControlProtocol`，永不暴露给 MCP）**：
  1. **`PasskeyRegister`**：
     - `Platform` 模式：维持现状（存入 Keychain，仅返回 `PasskeyRecordMeta`）；
     - `External` 模式：执行注册导出 PKCS#8 ES256 私钥后，**不落盘、不写 Keychain**，仅在本次 `control_reply` 中返回 `{ meta: PasskeyRecordMeta, private_key_pkcs8_b64: String }`，随后立即 `Zeroizing` 擦除本地内存；`AuditEvent` 严禁记录私钥（仅记 `credential_id` 的 BLAKE3 摘要）。
  2. **`PasskeyAssert`**：
     - `ControlRequest::PasskeyAssert` 支持可选字段 `credential: Option<ExternalPasskeyMaterial>`：
       ```rust
       pub struct ExternalPasskeyMaterial {
           pub meta: PasskeyRecordMeta,
           pub private_key_pkcs8_b64: SecretText, // Zeroizing，Debug 输出 "[REDACTED]"
       }
       ```
     - `External` 模式：要求携带 `credential`（未提供或 `meta.credential_id_b64url != approval.credential_id_b64url` 或 `meta.rp_id != rp` 立即 fail-closed 拒绝），用单次内存临时键完成 `WebAuthn.addCredential` → 首次 `credentialAsserted` 后立即卸载虚拟认证器并擦除内存 → 返回更新了递增 `sign_count` 的 `PasskeyRecordMeta` 交宿主回写外部密钥库；
     - `Platform` 模式：拒绝多余的 `credential` 字段（fail-closed，防止混用），继续走本机 `PasskeyVault`；
     - `approval_id` 单次消费防重放与 `rp_id` 精确校验在两种模式下完全一致。
  3. **`PasskeyList` / `PasskeyRevoke`**：在 `External` / `None` 模式下返回 `PolicyDenied` / `BackendUnavailable`（由外部宿主直接管理自身密钥库清单与吊销）。

### 2.3 `RuntimeProfile`：`ChromiumSandbox`、`LaunchDiagnostics` 与 `setup --manifest-dir`

1. **显式内外沙箱边界（`ChromiumSandbox` 枚举）**：
   ```rust
   #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
   pub enum ChromiumSandbox {
       /// 默认：启用 Chromium 自身多进程沙箱（适合无外层沙箱的独立运行与 CI）。
       #[default]
       Internal,
       /// 外部 OS 沙箱托管模式：调用方已在进程外施加 macOS Seatbelt / Linux Landlock+seccomp / 容器隔离。
       /// 显式传递 `--no-sandbox`（并搭配 `--disable-gpu` 消除无头 GPU Helper 噪音），禁止静默回退。
       External,
   }
   ```
   - `HostOptions` 新增 `pub chromium_sandbox: ChromiumSandbox`（默认 `Internal`）；
   - CLI `octoii-browser mcp` 新增 `--chromium-sandbox internal|external`（默认 `internal`，计入 `host_settings`，`--backend user` 拒绝）。
2. **通用启动与断链诊断（`LaunchDiagnostics`）**：
   - 将 `ChromiumProcess` 启动时的 `stderr` 从 `Stdio::null()` 改为**异步排空的 4 KiB 有界环形缓冲**（绝不阻塞子进程写管道，内存严格 O(1)）；
   - 当 Chromium 启动失败、在 `Browser.getVersion` 握手前退出，或运行中 CDP pipe 意外断开时，回收退出状态（`exit code` 或 `signal`）并将经 `Sanitizer::sanitize_text` 脱敏且截断至 `<= 1_024` 字节的 `stderr` 摘要附入 `BrowserError::BackendUnavailable`（绝不写入受限 `AuditEvent` 或暴露敏感凭据）；
   - 正常运行时对 `PageView`、`MCP` 与性能零开销。
3. **泛化 Chromium 衍生浏览器注册（`setup --manifest-dir`）**：
   - `octoii-browser setup` 保留 `--browser chrome|arc|brave|edge|chromium|all`，同时支持 `--manifest-dir <dir>`（与 `--browser` 互斥），直接向任意 Chromium 衍生浏览器（Vivaldi、Dia、Helium、企业定制版等）的 Native Messaging 目录写入清单，消除硬编码白名单限制。

### 2.4 控制面实时审计流（`SubscribeAudit`）

- 复用 `ControlServer` 现有的 `ControlSubscription` 机制，在 `ControlRequest` 新增 `SubscribeAudit`，在 `ControlEvent` 新增 `Audit { event: AuditEvent }`；
- 内部采用有界 `broadcast::channel(256)` 扇出器（同时可叠加 `JsonlAuditSink`），让严格沙箱内的宿主无需共享 `--audit-log` 文件即可直接通过 `--control-fd` 实时消费脱敏审计时间线；慢订阅方按 `RecvError::Lagged` 跳过旧事件，绝不阻塞浏览器主路径。

### 2.5 可选最小核心安装器（`install-browser` + 自动发现）

面向无预装 Chrome 的机器（如干净的 Linux ARM64/x64 VPS、CI Runner、极简开发环境），提供显式、可审计、默认安装官方最小核心的能力：

- **默认制品 — Google 官方 Chrome for Testing `chrome-headless-shell`**：
  - 官方现已完整发布 6 平台：`linux-arm64`、`linux64`、`mac-arm64`、`mac-x64`、`win32`、`win64`；
  - 体积比完整 Chrome 小近一半，且无消费版 Chrome 的自动更新器、Crashpad、`code_sign_clone` 与系统 UI Helper；
  - 同时支持 `--flavor chrome` 可选安装完整 Chrome for Testing（适合需要完整 Chrome 渲染/特性对齐的场景）。
- **CLI 命令（纯 L2 `octoii-browser-cli`，零依赖污染 L0/L1）**：
  - `octoii-browser install-browser [--flavor headless-shell|chrome] [--channel stable] [--dest <dir>] [--version <exact>] [--dry-run] [--json]`
  - **绝不在 `octoii-browser mcp` 启动时静默联网下载**（保持默认离线、fail-closed）；仅当用户显式运行 `install-browser`（或未来宿主在沙箱外准备期显式调用 `octoii-browser install-browser --dest <managed_dir>`）时才访问网络。
  - **可选安装辅助**：`octoii-browser doctor` 在未发现浏览器时提示 `octoii-browser install-browser`；若用户希望「无 Chrome 时一键安装」，由 `install-browser` 默认选 `headless-shell` 最小核心（也支持 `--if-missing` 幂等跳过：若系统已有可用浏览器或已安装托管核心则直接返回已定位路径，零重复下载！）。
- **安全下载与解压红线**：
  - 仅允许 HTTPS，硬编码官方白名单域名：`googlechromelabs.github.io`（元数据清单）与 `storage.googleapis.com`（官方下载归档），拒绝重定向至白名单外域名；
  - 下载大小硬上限（`512 MiB`）+ 解压总大小与文件数上限（防 zip bomb）；
  - 严格 Zip-Slip 防护：逐条目拒绝 `..`、绝对路径与越界符号链接，解压至同目录 `0700` 临时目录后原子 `rename` 到 `<dest>/<flavor>/<version>/`，写入 `current` 指针文件；
  - 下载客户端仅存在于 `octoii-browser-cli`（可用精简 HTTPS 客户端或系统 TLS，严禁将 HTTP 客户端引入 `octoii-browser-core` 或 `octoii-browser-cdp`）。
- **二进制发现顺序与 `headless-shell` 兼容**：
  1. `OCTOII_BROWSER_CHROME_BIN`（显式绝对路径，最高优先）；
  2. `HostOptions.browser_binary` / `--browser-bin <path>` 或托管目录（`<data_dir>/browsers/current` 或 `OCTOII_BROWSER_DIR`）；
  3. 系统浏览器（macOS `/Applications/{Google Chrome,Chromium,Brave Browser,Microsoft Edge}.app` 与 `$PATH` 中的 `chrome-headless-shell`、`chromium`、`chromium-browser`、`google-chrome`、`google-chrome-stable`）。
  - `chromium_args` 自动识别 `chrome-headless-shell`（文件名含 `headless-shell` 时省略 `--headless=new`，避免参数冲突），并验证在真实 `chrome-headless-shell` 下全部核心 `Host` 场景通过（如有差异如 `WebAuthn` 需完整 `chrome` 时在文档中明确说明）。

---

## §3 通用最小外层沙箱权限基线（文档契约）

为所有在 OS 沙箱内托管 `octoii-browser mcp --backend host` 的宿主沉淀经实测验证的最小权限集（零 `$HOME` 访问）：

### macOS Seatbelt 最小基线
- 必须使用 `--control-fd <fd>`、`--chromium-sandbox external`、`--passkey-vault external|none`，并显式传入 `--artifact-dir`、`--download-dir`、`--idempotency-store`（及可选 `--audit-log`）位于 `0700` scratch 目录内；
- **文件系统**：
  - 读写：仅 `0700` scratch 目录（含 `TMPDIR`）与 `/dev/null`；
  - 读写 + `local unix-socket`（仅消费版 `Google Chrome.app` 需要）：精确限定正则 `^<DARWIN_USER_TEMP_DIR>/com\.google\.Chrome\.[^/]+(/.*)?$`（因 Chrome `ProcessSingleton` 调用 `NSTemporaryDirectory()` 绕过 `$TMPDIR`；若改用 `chrome-headless-shell` 可进一步收紧验证）；
  - 只读 + 执行：所选浏览器目录（`/Applications/Google Chrome.app` 或托管 `chrome-headless-shell` 目录）及系统只读库（`/System`、`/usr`、`/Library/Frameworks`、`/private/var/db`、`/dev`）；
  - **零 `$HOME`、零 `$HOME/Library/Keychains`**。
- **网络与 IPC**：
  - 回环 TCP：`localhost:*`（供内部强认证 `EgressProxy` 使用）；
  - 进程与共享内存：`process-fork`、`process-info*`/`signal (target same-sandbox)`、`ipc-posix-shm*`、`sysctl-read`、`mach-register`（限 `org.chromium.` / `com.google.Chrome.` 前缀）。

### Linux Landlock + seccomp 最小基线
- 必须使用 `--control-fd <fd>`、`--passkey-vault external|none`（及在禁用 user namespaces 环境下使用 `--chromium-sandbox external`），显式传 `TMPDIR=<scratch>`、`--download-dir`、`--artifact-dir`、`--idempotency-store`；
- Landlock 读写仅授权 `<scratch>`；只读+执行授权浏览器二进制与系统共享库；**零 `$HOME`**；
- seccomp 可彻底封死 `bind`/`listen`/`accept`/`connect`（pathname `AF_UNIX`）及 pathname `chmod`（仅保留回环 TCP 与 fd 级 `fchmod`）。

---

## §4 `v0.0.4` 剩余实施里程碑与验收门禁

基于本地 `main` `3ace67c`（已完成 `--control-fd`），分 2 个干净原子里程碑收口 `v0.0.4`：

### `V4-M1`：外置 Passkey Provider + `ChromiumSandbox` + `LaunchDiagnostics` + `SubscribeAudit` + `setup --manifest-dir`
- **范围**：
  - `octoii-browser-core` / `cdp` / `bridge` / `cli`：落地 `PasskeyVaultMode::{Platform, External, None}`、`ExternalPasskeyMaterial`、`ChromiumSandbox::{Internal, External}`、`LaunchDiagnostics`（4 KiB 脱敏 stderr 环形缓冲 + 退出码/信号）、`ControlRequest::SubscribeAudit` + `ControlEvent::Audit`、`setup --manifest-dir <dir>`；
  - 同步更新 `README.md` 与 `docs/ARCHITECTURE.md`（含 macOS Seatbelt / Linux Landlock 最小基线）。
- **验证**：
  - 真实 headless Chromium 端到端测试：`--passkey-vault external` 完成「注册返回 PKCS#8 → 宿主保存 → 单次审批附带私钥断言 → 虚拟认证器卸载 + `sign_count` 递增 → 重放/错配拒绝 → 零 Keychain 触碰 + 审计零私钥泄露」；
  - 单元测试 + 子进程测试：验证 `--chromium-sandbox external` 正确传 `--no-sandbox`、`LaunchDiagnostics` 在子进程非零退出/信号崩溃时返回脱敏 stderr 与退出码、`SubscribeAudit` 经 `--control-fd` 实时推送脱敏事件、`setup --manifest-dir` 写入任意目录。

### `V4-M2`：官方最小核心安装器（`install-browser`）与托管二进制发现
- **范围**：
  - `octoii-browser-cdp`：`discover_chromium` 支持托管目录与 `chrome-headless-shell` 识别（自动省略 `--headless=new`）；`HostOptions` 支持显式 `browser_binary` / `--browser-bin`；
  - `octoii-browser-cli`：新增 `install-browser [--flavor headless-shell|chrome] [--channel stable] [--dest <dir>] [--version <ver>] [--if-missing] [--dry-run] [--json]`，严格 HTTPS 官方域名白名单、Zip-Slip/zip-bomb 防护、原子落盘与 `0700` 权限；更新 `doctor` 提示与文档。
- **验证**：
  - 本地 mock HTTPS / zip 归档单元测试：验证合法归档原子安装与 `--if-missing` 幂等、拒绝非白名单域名/重定向、拒绝 Zip-Slip (`..`/绝对路径/越界符号链接)、拒绝超限归档；
  - 实测（或本地归档模拟）`discover_chromium` 优先级与 `chrome-headless-shell` 参数拼装测试。

### 全局质量门禁（每阶段必过）
```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cd extension && npm run typecheck && npm run build && npm test
```
