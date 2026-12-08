# RFC-0004: `octoii-browser` — 统一凭据与自动填充层（Unified Credential & Autofill Plane）

- **Status**: Approved for Implementation
- **Author**: octoii-works
- **Depends On**: [RFC-0001](0001-octoii-browser-architecture.md)、[RFC-0002](0002-agent-os-interop.md)、[RFC-0003](0003-platform-and-pluggable-architecture.md)
- **Target Repository**: `https://github.com/octoii-works/octoii-browser`
- **Rust Edition / MSRV**: Rust 2024 / `1.100`

---

## §0 问题与目标：让 Agent 自动化丝滑，同时死守零凭据泄露红线

真实 Web 自动化面对的认证与表单填充远不止 Passkey：
1. **外部密码管理器与企业/宿主密钥库**：1Password、Bitwarden / Vaultwarden、KeePassXC、Apple Passwords / Keychain、HashiCorp Vault、Agent-OS E2EE Vault；
2. **浏览器默认填充与浏览器内扩展**：Chrome Password Manager、Chrome Autofill（姓名/邮箱/电话/地址/支付卡）、1Password / Bitwarden / iCloud Passwords 浏览器扩展、OS 原生 Touch ID Passkey；
3. **多步认证与复合表单**：用户名 → 下一步 → 密码 → TOTP (`one-time-code`) / Passkey (`webauthn`)，以及含 `<select>`（国家、卡片到期年月）的身份/支付表单。

按照「**Design, not patches**」与「**One concept, one place**」原则，本 RFC 将 RFC-0003 中的 3 号插槽从单纯的 `PasskeyProvider` 升格为统一的 **Credential & Autofill Plane**，达成两大目标：
- **对 Agent 极度省心**：统一表单语义识别、多步认证在同一 `Handoff` 内闭环完成、支持 `<select>` 与浏览器已自动预填的一键安全提交；
- **对用户绝对安全**：严守沙箱隔离（不在 `mcp` 沙箱进程内嵌入任何密码管理器 SDK 或 `$HOME` 访问）、修补浏览器 `:autofill` 隐私泄露盲区、所有凭据值全程 `Zeroizing` + `Redactions`、单次 `approval_id` + 精确 `origin` 绑定、明文永不进入 Agent 上下文或审计日志。

---

## §1 总体架构：三阶段正交流水线

所有凭据源（Passkey、1Password/外部密码管理器、浏览器默认填充/扩展）统一运行在同一三阶段流水线上：

```text
┌────────────────────────────────────────────────────────────────────────────┐
│ Stage 1: 受信任表单与自动填充自省（ControlRequest::InspectForms，零明文）   │
│  · 返回 origin + FormSlot[]（Login|TwoFactor|Passkey|Identity|Payment）    │
│  · 含标准 HTML autocomplete token、Text/Select、autofilled:bool、has_value │
│  · 同源多步跳转时安全刷新 loader 与 ref_id；跨源立即 OriginOrRpMismatch    │
└────────────────────────────────────┬───────────────────────────────────────┘
                                     ▼
┌────────────────────────────────────────────────────────────────────────────┐
│ Stage 2: L3 凭据解析与人类单次授权（严格在浏览器沙箱外 / 人类接管内）      │
│  (A) 外部密码管理器（1Password / Bitwarden / KeePassXC / Vault / Keychain）│
│      → 实现统一 CredentialProvider 契约；按 origin 匹配脱敏摘要供人类选择  │
│      → 人类确认后瞬态解析密文，经 plan_secret_fill 确定性映射到槽位        │
│  (B) 浏览器默认填充 / 浏览器内扩展（UserBrowser）                          │
│      → 已预填（autofilled:true）：人类一键批准 SubmitAutofilled（密文不出浏览器）│
│      → 需交互选账号 / 1Password 扩展 / Touch ID：走 Handoff / Screencast  │
│  (C) WebAuthn Passkey（Host 虚拟认证器）                                   │
│      → Platform Keychain 或 External 无状态宿主委托                        │
└────────────────────────────────────┬───────────────────────────────────────┘
                                     ▼
┌────────────────────────────────────────────────────────────────────────────┐
│ Stage 3: 受信任执行与全链路防回流脱敏                                      │
│  · SecretFill（Text + Select + 多步 FillOnly/FillAndSubmit + SubmitAutofilled）│
│  · PasskeyRegister / PasskeyAssert                                         │
│  · Redactions（BLAKE3 keyed fingerprint）抹除回显 + :autofill 全量脱敏遮罩 │
│  · 审计仅记元信息（AuditActionKind::InspectForms / SecretFill / Passkey*） │
└────────────────────────────────────────────────────────────────────────────┘
```

---

## §2 详细设计与契约

### 2.1 `:autofill` 隐私防泄露加固（`octoii-browser-cdp`）

在 `UserBrowser`（以及启用持久化 Profile 的场景）中，Chrome 默认填充或 1Password 扩展常在页面加载后自动填入邮箱、手机号、用户名、地址或卡号。若不加遮蔽，不可信 Agent 可通过 `Observe` / `Html` / 截图读取这些私密数据。

- 在 `crates/octoii-browser-cdp/src/snapshot.rs`（`ELEMENT_GEOMETRY`、`OVERLAY`）与 `crates/octoii-browser-cdp/src/content.js` 中统一引入安全伪类检测：
  ```js
  const autofilled = el => {
      try { return el.matches(':autofill') || el.matches(':-webkit-autofill'); }
      catch { return false; }
  };
  ```
- **统一敏感判定**：任意表单元素满足 `autofilled(el) === true`，均与 `type="password"`、`current-password`、`new-password`、`one-time-code`、`cc-*` 一样被视为 `sensitive`：
  - `Observe`（`A11yNode`）：强制 `node.value = None`；
  - `Html` 视图（`content.js`）：强制省略 `value` 属性；
  - 截图 `OVERLAY`：绘制 `#212121` 黑框遮罩；
- **WebAuthn 槽位识别**：`HANDOFF_REASON` 对包含 `autocomplete="webauthn"` 的输入框返回 `'passkey'`（映射 `HandoffReason::Passkey`）。

### 2.2 控制面表单与填充槽位自省（`ControlRequest::InspectForms`）

仅暴露于**认证控制面（`ControlProtocol`）**，永不暴露为 MCP 工具；同时支持 `Host` 与 `UserBrowser`。

#### 数据契约（`octoii-browser-core::privileged`，零明文值）

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FormKind {
    Login,
    TwoFactor,
    Passkey,
    Identity,
    Payment,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FormControlKind {
    Text,
    Select,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FormFieldSlot {
    pub ref_id: String,
    pub control: FormControlKind,
    pub input_type: String,
    pub autocomplete: Vec<String>,
    pub name_hint: String,
    pub label: String,
    pub autofilled: bool,
    pub has_value: bool,
    pub sensitive: bool,
    pub options: Option<SelectOptions>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FormSlot {
    pub kind: FormKind,
    pub action_origin: Option<String>,
    pub fields: Vec<FormFieldSlot>,
    pub submit_ref_id: Option<String>,
    pub webauthn_trigger_ref_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FormInspection {
    pub origin: String,
    pub forms: Vec<FormSlot>,
}
```

#### 安全与多步认证语义

- **请求形态**：`ControlRequest::InspectForms { handle: BrowserHandle, handoff_id: String }`；
- **强绑定前提**：必须处于该 `handle` 对应的活跃 `WaitingForHuman` 状态，且当前顶层文档的规范 `origin` 必须与接管锁定的 `origin` 完全相等（跨源立即返回 `BrowserError::OriginOrRpMismatch`）；
- **同源多步登录支持（零 TOCTOU）**：
  - 当多步登录（如 Step 1 填用户名点击 Next → Step 2 同源加载密码框 → Step 3 同源加载 TOTP 框）发生同源导航或 DOM 更新时，宿主在同一次 `WaitingForHuman` 期间再次调用 `InspectForms`：
    1. 校验当前顶层文档 `AuditOrigin == waiting.origin`；
    2. 仅扫描顶层文档内的可见表单与独立登录/OTP/Passkey 控件（上限 16 个表单、每表单 64 个字段，所有文本字段经 `Sanitizer` 脱敏且 `<= 128` 字节，**绝不读取或返回任何输入明文**，仅返回 `has_value: bool` 与 `autofilled: bool`）；
    3. 为发现的表单字段、提交按钮与 Passkey 触发器刷新/注册同文档 `ref_id` 到 `CdpPage`，并同步更新 `waiting.document.loader` 为本次检查所绑定的当前 `loader`；
    4. 随后的 `SecretFill` 仍严格校验 `document.loader == waiting.document.loader`，杜绝自省与注入之间的导航竞态（TOCTOU）。
- **`UserBrowser` 黄金脚本白名单**：
  - 复用现有临时 `attach_remote` / `stop_remote` 生命周期（若 `Screencast` 正在运行则复用其远程会话、不提前 detach）；
  - 在 `crates/octoii-browser-bridge/src/remote.rs` 的 `is_allowed_remote` 中仅增列单个只读黄金脚本常量 `INSPECT_FORMS`（以及 `DOM.describeNode` / `DOM.requestNode` 若需要解析元素到 `backendNodeId`——需同步校验 `CdpMethodPolicy` 与扩展测试一致性！）；
- **审计**：新增 `AuditActionKind::InspectForms`，仅记录元信息（`origin`、`handoff_id`、`outcome`）。

### 2.3 统一受信任 `SecretFill` 升级（支持 `<select>` 与多步填充）

消除旧版仅支持文本输入框的局限，直接演进 `SecretField` 契约（无兼容垫片，全仓库统一迁移）：

```rust
#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum SecretField {
    Text {
        ref_id: String,
        value: SecretText,
        #[serde(default)]
        clear_first: bool,
    },
    Select {
        ref_id: String,
        values: Vec<SecretText>,
    },
}
```

- **`Text` 字段**：保持现有 `DOM.focus` → `CONFIRM_FOCUSED` → 可选 `SELECT_FOCUSED`+`Backspace` → `Input.insertText` 路径，全量记入 `Redactions`；
- **`Select` 字段**：
  - 校验目标为 `HTMLSelectElement`（黄金脚本常量 `SELECT_TRUSTED`，同样纳入 `UserBrowser` 的 `is_allowed_remote`）；
  - 所有选中的 `SecretText` 同样记入 `Redactions`（保护信用卡有效期/安全问题答案等敏感下拉值）；
  - 选中目标 `<option value>` 并触发 `input` 与 `change` 冒泡事件；失败时不暴露选项值，返回脱敏 `BrowserError`；
- **`SecretFillOperation`**：
  - `InjectAndSubmit { fields: Vec<SecretField>, submit_ref_id: Option<String> }`：`submit_ref_id: None` 即纯注入（供多步表单或人类复核），`Some(id)` 为注入后提交；
  - `SubmitAutofilled { submit_ref_id: String }`：当 `InspectForms` 检测到浏览器/扩展已自动预填（`autofilled: true`）时，人类批准直接提交并调用 `mark_private` 阻断敏感回流，密码全程不离开浏览器。

### 2.4 L0 通用凭据匹配与规划契约（`octoii-browser-core::credential`）

在纯确定性的 L0 内核 `octoii-browser-core` 中定义厂商无关的凭据类型、对象安全 `CredentialProvider` Trait 与确定性槽位映射函数（零 I/O、零 `tokio`、零厂商 SDK）：

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialKind {
    Password,
    OneTimeCode,
    Passkey,
    Identity,
    Payment,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubmitPolicy {
    FillOnly,
    FillAndSubmit,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialQuery {
    pub origin: AuditOrigin,
    pub form_kind: FormKind,
    pub autocomplete_tokens: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialSummary {
    pub provider_id: String,
    pub item_id: String,
    pub title: String,
    pub username_hint: Option<String>,
    pub kinds: Vec<CredentialKind>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialFieldValue {
    pub token: String, // 标准 HTML autocomplete token，如 username / current-password / one-time-code / email / cc-number / cc-exp-month
    pub value: SecretText,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ResolvedCredential {
    FormFields { fields: Vec<CredentialFieldValue> },
    Passkey(ExternalPasskeyMaterial),
}
```

- **确定性槽位映射 `plan_secret_fill(&FormInspection, &AuditOrigin, &[CredentialFieldValue], SubmitPolicy) -> Result<SecretFillOperation, BrowserError>`**：
  1. 校验 `inspection.origin == expected_origin.as_str()`（不匹配立即 `OriginOrRpMismatch`）；
  2. 在 `inspection.forms` 中优先按精确 HTML `autocomplete` token（如 `username`、`current-password`、`new-password`、`one-time-code`、`email`、`tel`、`given-name`、`family-name`、`street-address`、`postal-code`、`country`、`cc-name`、`cc-number`、`cc-exp-month`、`cc-exp-year`、`cc-csc`）匹配，其次按安全的 `input_type` / 启发式回退（仅限 `password` → `current-password`、`email` → `username`/`email`）；
  3. 自动按目标槽位的 `FormControlKind` 生成 `SecretField::Text`（默认 `clear_first: true`）或 `SecretField::Select`；
  4. 若没有任何字段命中目标表单，fail-closed 返回 `BrowserError::SelectorNotFound`；
  5. 若 `SubmitPolicy::FillAndSubmit` 则附带匹配表单的 `submit_ref_id`。

- **对象安全进程内 Trait（Rust SDK 宿主直接使用）**：
  ```rust
  pub trait CredentialProvider: Send + Sync {
      fn provider_id(&self) -> &str;
      fn list_matches(&self, query: &CredentialQuery) -> BoxFuture<'_, Result<Vec<CredentialSummary>, BrowserError>>;
      fn resolve(
          &self,
          origin: &AuditOrigin,
          item_id: &str,
          approval_id: &str,
      ) -> BoxFuture<'_, Result<ResolvedCredential, BrowserError>>;
  }
  ```

### 2.5 L3 受信任 CLI 凭据适配器（`octoii-browser-cli`：内置 1Password + 通用外部 Provider 协议 + 浏览器默认填充提交）

**严格安全边界**：以下全部子命令仅运行在**浏览器沙箱之外的受信任操作者/宿主侧（L3）**，通过认证 `--control-socket`（或供脚本/宿主调用的独立进程）与沙箱内的 `octoii-browser mcp` 通信；`octoii-browser mcp` 自身**永不派生 `op` 或任何外部密码管理器进程**。

新增 `octoii-browser credential` 子命令族（位于 `crates/octoii-browser-cli/src/credential.rs`）：

1. **`octoii-browser credential inspect --socket <path> --handle-json <json> --handoff-id <id>`**
   - 调用控制面 `InspectForms` 并输出脱敏 `FormInspection` JSON（零明文）。
2. **`octoii-browser credential list --provider <1password|command> [--provider-bin <abs_path>] (--origin <url> | --socket <path> --handle-json <json> --handoff-id <id>)`**
   - 仅返回脱敏 `CredentialSummary[]`（`item_id`、`title`、`username_hint`、`kinds`），供人类或宿主 UI 确认选择。
3. **`octoii-browser credential fill --provider <1password|command> [--provider-bin <abs_path>] --socket <path> --handle-json <json> --handoff-id <id> --item-id <id> --approval-id <id> [--expires-at-ms <ms>] [--submit]`**
   - 先调用 `InspectForms` 获取目标页精确 `origin` 与槽位 → 向 Provider 请求该 `item_id` 的瞬态凭据（全程 `Zeroizing` 内存，不落盘、不打印、不入日志）→ 通过 `plan_secret_fill` 确定性映射 → 发送 `ControlRequest::SecretFill` → 立即擦除内存并仅输出 `{"ok":true,"filled_fields":N}`。
4. **`octoii-browser credential submit-autofilled --socket <path> --handle-json <json> --handoff-id <id> --approval-id <id> [--expires-at-ms <ms>]`**
   - 先调用 `InspectForms`，严格验证存在 `autofilled: true` 的表单且含 `submit_ref_id`（否则 fail-closed 拒绝），随后发送 `SecretFillOperation::SubmitAutofilled`。

#### 两种 L3 Provider 实现规范

- **`1password` 内置适配器（经官方 `op` CLI）**：
  - 通过 `Command::new("op")` 直接 `exec`（严禁 shell 拼接、严禁把密码/secret 放进 argv 或 env）；
  - `list`：调用 `op item list --format=json`，解析条目 `urls` 并与目标 `AuditOrigin` 做严格主机/规范源匹配（绝不做宽松子串匹配），仅吐出脱敏 `CredentialSummary`；
  - `resolve`：先复核目标条目的 `urls` 仍匹配 `origin`（防 `item_id` 跨源错配！），再调用 `op item get <item_id> --format=json --reveal`（若存在 OTP 字段则读取 `totp`），stdout 读入 `Zeroizing<Vec<u8>>`（硬上限 `256 KiB`），按标准 `purpose` / `type` 映射到 HTML `autocomplete` token（`USERNAME`→`username`、`PASSWORD`→`current-password`、`OTP`→`one-time-code`、地址/信用卡字段→对应 `street-address`/`postal-code`/`cc-number`/`cc-exp-month`/`cc-exp-year`/`cc-csc`）。
- **`command` 通用外部插件协议（零侵入接入 Bitwarden / KeePassXC / Apple Passwords / 企业 Vault）**：
  - 要求 `--provider-bin <abs_path>` 为绝对路径可执行文件；
  - 极简单次 stdin/stdout JSON 协议（上限 `256 KiB`，stdout 读入 `Zeroizing<Vec<u8>>`）：
    - 请求 `{"op":"list","query": CredentialQuery}` → 响应 `{"items": CredentialSummary[]}`；
    - 请求 `{"op":"resolve","origin":"https://...","item_id":"...","approval_id":"..."}` → 响应 `ResolvedCredential`。

---

## §3 实施里程碑与验收门禁

基于本地 `main` `e0c04c0`（已完成 RFC-0003 `V4-M1` + `V4-M2`），拆为 2 个原子里程碑落地：

### `V4-M3`：`:autofill` 防泄露 + 控制面 `InspectForms` + `SecretFill`（`<select>` & 同源多步登录）
- **范围**：
  - `octoii-browser-core`：新增 `FormKind`、`FormControlKind`、`FormFieldSlot`、`FormSlot`、`FormInspection`、`AuditActionKind::InspectForms`，演进 `SecretField` 为 `Text | Select` 枚举；
  - `octoii-browser-cdp`：`:autofill` 脱敏与截图遮罩、`HANDOFF_REASON` 支持 `autocomplete="webauthn"`、`CdpPage::trusted_inspect_forms`、`SELECT_TRUSTED`、`HostBackend::inspect_forms`（支持同源多步刷新 `loader` 与 `ref_id`，跨源 fail-closed）；
  - `octoii-browser-bridge` / `extension` / `cli`：`ControlRequest::InspectForms`、`RemoteControl`（`UserBrowser`）与 `HostControl`（`Host`）全链路接通，严格更新 `is_allowed_remote`、`CdpMethodPolicy` 与扩展协议一致性测试；更新现有调用方与文档。
- **验证**：
  - 真实 Chromium 端到端测试：
    1. 模拟多步登录（Step 1 用户名 → Next → Step 2 密码 + TOTP），在单次 `WaitingForHuman` 接管内通过 `InspectForms` + `SecretFill` 完成全程填充且 Agent 零可见、跨源重定向立即拒绝 `OriginOrRpMismatch`；
    2. 含 `<select>`（国家/有效期）的表单通过 `SecretFill::Select` 正确触发 `input`/`change` 事件且值被 `Redactions` 脱敏；
    3. `:autofill` / 敏感字段在 `Observe`、`Html` 与截图遮罩中零明文泄露；
    4. `UserBrowser` 桥接集成测试验证 `InspectForms` 与 `SecretFill::Select` 严格遵循黄金白名单与远程 detach 语义。

### `V4-M4`：L0 通用 `CredentialProvider` + `plan_secret_fill` + L3 `octoii-browser credential`（1Password `op` + 通用 `command` 插件 + `submit-autofilled`）
- **范围**：
  - `octoii-browser-core`：新增 `credential` 模块（`CredentialKind`、`SubmitPolicy`、`CredentialQuery`、`CredentialSummary`、`CredentialFieldValue`、`ResolvedCredential`、`CredentialProvider` Trait 与 `plan_secret_fill` 确定性映射）；
  - `octoii-browser-cli`：新增 `octoii-browser credential {inspect, list, fill, submit-autofilled}`，内置 `1password`（`op` CLI 零 shell 严格源校验适配器）与 `command` 通用外部 Provider 协议；同步更新 `README.md` 与 `docs/ARCHITECTURE.md`。
- **验证**：
  - `octoii-browser-core` 单元测试：`plan_secret_fill` 覆盖登录/TOTP/身份/支付/多表单/`<select>`/跨源拒绝/零命中拒绝；
  - `octoii-browser-cli` 端到端隔离测试（通过 mock `op` 与 mock `command` 可执行脚本 + 真实 headless Chromium + `--control-socket`）：
    1. `credential inspect` 返回零明文槽位；
    2. `credential list --provider 1password` 严格按规范源过滤（拒绝子串假匹配，如 `evil-example.com` 不匹配 `example.com`）；
    3. `credential fill --provider 1password` 与 `--provider command` 完成真实 Chromium 登录表单填充，验证 stdout/stderr/审计零明文泄露、跨源条目拒绝；
    4. `credential submit-autofilled` 验证在未检测到 `autofilled: true` 时 fail-closed 拒绝，在已预填表单下成功提交。

### 全局质量门禁（每阶段必过）
```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cd extension && npm run typecheck && npm run build && npm test
```
