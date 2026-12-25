# CTZIP 图形界面（`ctzip gui`，版本 `0.2.0-gui`）

> 日期：2026-12-26。状态：**实验原型的本地图形界面**。没有外部安全审计，没有原生窗口，也没有在 UOS 真机上运行；
> 本文件只记录本次 GUI 新增内容。P0 的格式、staging、退出码和 CLI 行为见 `CTZIP-P0-IMPLEMENTATION.md`，安全模型仍以
> `design/CTZIP-DESIGN.md` 为准：**默认 `.ctar` = Cantong-S（A2-S）原生安全归档；`.portable.zip` 只是兼容 WinRAR 的降级副本。**

## 实际渲染截图

以下不是设计 mockup：由 `ctzip gui --no-open --lang zh` / `--lang en` 启动本地回环服务后，用无头 Chrome 实际渲染首屏（Secure archive 工作区）并截图。仅验证了首屏静态渲染；没有覆盖全部标签页、模态框、键盘/焦点与剪贴板交互。

**中文（默认）**

![CTZIP 中文界面首屏](screenshots/gui-zh.png)

**English**

![CTZIP English UI first screen](screenshots/gui-en.png)

## 0. 交付摘要

| 项目 | 结果 |
|---|---|
| 启动命令 | `ctzip gui [--listen 127.0.0.1:0] [--no-open] [--lang zh\|en]` |
| 界面形态 | 本地浏览器 UI：Go `net/http` 回环服务 + `//go:embed gui_assets/*` 内嵌静态资源；无前端框架、无 CDN、无外部字体、无新增 Go 模块依赖 |
| 工作区 | 安全归档（只创建 `.ctar`）、打开与解压、WinRAR 便携导出、Bridge Key / 兼容口令 |
| 后端操作白名单 | `pack`、`extract`、`export_portable`、`unlock`；全部映射为现有 `run(args, stdout, stderr)` 的参数，不执行 shell，不提供任意 argv |
| 认证 | 每次启动生成 32 字节 CSPRNG 会话令牌；`/api/*` 只接受 `X-CTZIP-Token` 请求头，常量时间比较；校验本机 `Host`、`Origin`（如有）、`Sec-Fetch-Site` |
| 浏览器安全 | 精确 CSP、`nosniff`、`X-Frame-Options: DENY`、`Referrer-Policy: no-referrer`、API 与静态资源 `Cache-Control: no-store`；无内联脚本/样式/事件处理器 |
| 双语 | 默认中文；`--lang en` 初始英文；`中文 \| English` 实时切换全部静态文案、placeholder、辅助标签、按钮、状态/错误前缀；选择只把语言写入 `localStorage` |
| 测试 | 6 个新增顶层测试全部通过（`go test -mod=vendor -count=1 -run TestGUI -v ./cmd/ctzip`）；`go vet` 通过；Node 语法检查通过；真实 Windows 二进制回环冒烟通过 |
| 发布产物 | 重新构建 5 个 `cantong-cipher/bin/ctzip-*` 并更新 `SHA256SUMS-ctzip.txt`；旧 `cantong-*` 5 个二进制及 `SHA256SUMS-cantong.txt` 未改 |
| 未完成 | 原生窗口 / 系统文件对话框（改用本地浏览器 + 内置浏览模态框）、UOS/其他平台真机验证、完整浏览器手工验收、外部审计 |

版本号由 `0.1.0-p0` 改为 `0.2.0-gui`。`main.go` 只增加 `gui` 分派、帮助文本和版本字符串；现有 P0 命令的语义没有改动。

## 1. 启动方式

```text
ctzip gui
ctzip gui --listen 127.0.0.1:0 --no-open --lang en
ctzip gui --listen 127.0.0.1:8080 --lang zh
ctzip gui --help
```

- 默认监听 `127.0.0.1:0`（随机可用端口），默认初始语言 `zh`，默认尝试打开系统浏览器。
- `--listen HOST:PORT`：`HOST` 必须是回环 IP 字面量（`127.0.0.0/8` 或 `::1`）或 `localhost`（规范化为 `127.0.0.1`）。
  `0.0.0.0`、`::`、局域网 IP、普通域名、非法端口一律按**用法错误（退出码 2）** 拒绝，不创建监听、不打印会话 URL。
  支持 `127.0.0.1:0` 与 `127.0.0.1:PORT`；IPv6 写成 `[::1]:PORT`。
- `--no-open`：仅供测试或手动打开。自动打开失败不是致命错误：启动 URL 已经打印，服务继续运行，stderr 只提示手动复制地址。
- `--lang zh|en`：初始语言。浏览器 `localStorage` 中已有 `ctzip.lang` 时，用户之前的选择优先；否则使用 `--lang`（来自 `/api/state`）。
- 启动后向**当前终端 stdout** 打印：

  ```text
  CTZIP GUI: http://127.0.0.1:<port>/#token=<43 个 base64url 字符>
  ```

  完整 URL 含令牌，只用于本地终端。它不写入日志文件，不作为 HTTP 请求发送到服务器（fragment 不随请求发送），
  也不写到 stderr 或任何 API 响应。页面脚本读取 token 后用 `history.replaceState` 把它从地址栏和历史记录项移除。
  因此**刷新/重新打开同一标签页时需要再从终端复制一次启动 URL**；服务端和令牌不会因刷新而改变。
- 停止服务：在终端按 `Ctrl+C`。没有“退出”API。
- 没有参数时，`ctzip gui` 与其它子命令一样符合 `ctzip --help` / `ctzip help gui` 的说明。

## 2. 界面与操作字段

页面为单页四标签（`role="tablist"`，支持左右方向键、Home、End），最大内容宽度约 1040px，360px 宽度下单项排列。
使用系统字体与浅色/深色自适应（`prefers-color-scheme`），单一深青强调色；不使用渐变或外部资源。

### 2.1 安全归档（Create `.ctar`）

| UI 字段 | JSON 字段 | 说明 |
|---|---|---|
| 源文件夹 + 浏览 | `input_dir` | 必填；目录字段，模态文件浏览器 `mode=dir` |
| 收件人公钥文件（多行）+ 浏览并添加 | `to`（字符串数组） | 可多个，每行一个路径；“浏览并添加”逐个追加；去空行并去首尾空白 |
| 输出 `.ctar` 文件 + 浏览 | `out` | 必填，必须以 `.ctar` 结尾（不区分大小写）；输出不得已存在 |
| 压缩配置 | `profile` | `fast` / `balanced`（默认）/ `max`，映射现有压缩级别 1 / 5 / 9 |

输出字段的“浏览…”打开目录选择：选中文件夹后沿用输入框里已有的文件名（没有则用 `archive.ctar`）拼成完整路径，不会静默覆盖已有文件。

### 2.2 打开与解压（Open & extract）

一个统一表单，自动按内容识别 `.ctar`、`.zip`、`.tar`、`.7z`、`.rar`：

| UI 字段 | JSON 字段 | 说明 |
|---|---|---|
| 归档文件 + 浏览 | `archive` | 必填；文件字段 |
| 输出文件夹（新建）+ 浏览 | `out` | 必填；不得已存在 |
| Vault 文件 + 浏览 | `vault` | 可选；原生 `.ctar` 必填，其他格式不要填写 |
| Vault 口令文件 + 浏览 | `passphrase_file` | 填写 Vault 时必填（见 §3.4 的 GUI 规则）；内容是口令文件路径，不是口令本身 |
| 归档密码文件（可选）+ 浏览 | `password_file` | 仅第三方加密 ZIP / 7z / RAR；与 Vault 口令文件语义分开 |
| 最大解压量（可选） | `max_output` | 空则使用 CLI 默认 8GiB；透传字符串，由现有 CLI 解析（如 `1GiB`、`512M`） |

界面帮助明确：不会覆盖已有目录、不会自动递归解压嵌套归档；不支持 ZipCrypto、分卷、SFX；7z 受各后端资源语义限制。

### 2.3 WinRAR 便携导出（WinRAR bridge）

页面顶部有显著的警告框（`role="note"`）：**独立降级副本，不是与 `.ctar` 同等安全的存档**；使用 WinZip AES-256 AE-2
（80-bit 每文件认证标签、PBKDF2-HMAC-SHA1 1000 轮），文件名/目录/大小明文，拿到 Bridge Key 即可解密，无发送者认证、
无强制到期/撤销，WinRAR 真机尚未验收。

| UI 字段 | JSON 字段 | 说明 |
|---|---|---|
| 输入类型（文件夹 / 原生 `.ctar`） | 决定使用 `input_dir` 或 `input_ctar` | 两者必须且只能提供一个；切换类型会清空输入路径并显隐/禁用 `.ctar` 专用字段 |
| 源文件夹或 `.ctar` 文件 + 浏览 | `input_dir` 或 `input_ctar` | 动态标签、placeholder 与浏览模态框模式（目录 / 文件） |
| 收件人公钥文件（多行）+ 浏览并添加 | `to` | 目录输入和 `.ctar` 输入都至少需要一个 |
| Vault 文件、Vault 口令文件 + 浏览 | `vault`、`passphrase_file` | 仅 `.ctar` 输入显示且启用；均必填（GUI 规则） |
| 输出 `.portable.zip` 文件 + 浏览 | `out_zip` | 必填，必须以 `.zip` 结尾；CLI 自动生成同目录同 basename 的 `.ctkey`；两份文件都不得已存在 |

成功状态条会显示 ZIP 输出路径和自动推导的 `.ctkey` 路径（`out_zip` 把末尾 4 个字符 `.zip` 换成 `.ctkey`，与 CLI 一致）。

### 2.4 Bridge Key / 兼容口令

| UI 字段 | JSON 字段 | 说明 |
|---|---|---|
| `.ctkey` 胶囊文件 + 浏览 | `ctkey` | 必填 |
| 配套 `.portable.zip`（可选）+ 浏览 | `portable` | 可选；提供后只读核对 ZIP 布局与 CTK1 清单 |
| Vault 文件 + 浏览 | `vault` | 必填 |
| Vault 口令文件 + 浏览 | `passphrase_file` | 必填（GUI 规则） |
| 按钮“仅验证” | `reveal:false` | 默认动作；映射 `key-unlock --verify-only`，不返回、不显示、不记录 key |
| 按钮“显示 Bridge Key…” | `reveal:true` | 先经浏览器二次确认（`window.confirm`），确认后才发请求；映射 `key-unlock --reveal` |

- “仅验证”成功时状态条展开显示 CLI 的 CTK1 验证摘要（`CTK1 OK: A2-S authenticated...`，含布局/清单核对与条目计数）。
- 只有 `reveal=true` 且操作成功，后端才把 64 位小写 hex key 放在 JSON 的专用 `key` 字段；`output` 字段**不含** stdout 的 key。
  页面前端把 key 放入一个只读文本框（`readonly`、`autocomplete="off"`、`spellcheck="false"`），并提供“复制”和“隐藏并清除”。
- 清除触发：切换到其它标签；点击“隐藏并清除”；“清空”按钮/表单重置；再次提交验证/解锁前；在解锁表单中编辑任何字段；`pagehide` / `beforeunload`。
  清除会清空只读输入框、移除 key 面板的显示，并把 JS 状态中保存的成功结果副本里的 `key` 字段剔除。
- 不自动 reveal、不自动复制到剪贴板。复制优先用 `navigator.clipboard.writeText`，失败时回退到临时选择只读输入框 + `document.execCommand('copy')`；
  复制后提示“剪贴板由操作系统和其他应用共享，本页不会自动清空剪贴板”。
- key 不写入 `localStorage`、`sessionStorage`、cookie、URL、`console` 或日志。**边界**：JavaScript 字符串不可可靠擦除，GC、浏览器内存转储、
  OS 交换区/剪贴板不由本页控制；“清除”是应用层最佳努力（DOM 值清空 + 去掉引用），不是内存擦除证明。

### 2.5 表单通用行为

- 所有字段都有 `<label for>` 与 `aria-describedby` 帮助文本；密码/口令只通过**文件路径**提供，没有口令文本输入框，也不 autofill。
- 默认值来自 `/api/state` 的 `cwd`（不硬编码 Windows 路径）：源文件夹输入框初始填入当前工作目录，输出路径留空由用户选择。
- 提交时禁用该表单所有控件，按钮显示 spinner 和“处理中…”/“Working…”，状态条 `aria-busy=true`；结束时恢复并重新聚焦按钮。
- 状态条（`role="status" aria-live="polite"`）区分成功/失败/处理中，成功显示 `退出码 0` 与输出路径；CLI 失败保留原始退出码与原始诊断，
  例如 `失败 · 退出码 6`，并附本地化的退出码说明。前端自己的校验错误使用 `error_key` 在两种语言下显示。
- 各表单有“清空”；清空会重置字段与状态（源文件夹恢复为 cwd 默认值）。`Extract`/`Export`/`Bridge Key` 的状态和 `aria-invalid` 也一并清理。
- 文件浏览器的模态框见 §6。

## 3. API

非 `/api/*` 的静态路径：`/`、`/index.html`、`/app.css`、`/app.js`、`/favicon.svg`。其它路径 404。所有响应带 §5 的安全头。

### 3.1 认证与通用规则

- `/api/*` 必须带请求头 `X-CTZIP-Token: <token>`；缺失 → HTTP 401，错误/长度不符 → HTTP 403。比较使用 `crypto/subtle.ConstantTimeCompare`。
  不接受 query、cookie 或表单里的 token。
- token：`crypto/rand` 读 32 字节，`base64.RawURLEncoding`（43 字符），每次启动重新生成，仅存服务进程内存与终端 stdout 的启动 URL fragment。
- `Host` 必须是回环主机名（`localhost`、`127.0.0.0/8`、`::1`）且端口等于实际监听端口；默认端口 80 时允许省略端口。否则 403（包括静态页面）。
- `Origin` 若存在：必须是 `http`、无 userinfo/路径/查询/fragment，主机为回环名、端口等于监听端口；`Origin: null`、https、外站、端口不符等一律 403。
- `Sec-Fetch-Site` 若存在：只接受 `same-origin` 或 `none`，其余 403。
- `/api/run` 只接受 `POST` + `Content-Type: application/json`；请求体上限 128 KiB（`http.MaxBytesReader`）；JSON 解码 `DisallowUnknownFields`，
  对象后有多余数据也拒绝。未知字段（例如 `argv`、`command`）→ 400。不接受任意命令、`--` 之外的命令行字符串或 shell。
- 所有 API POST/GET 响应：`Cache-Control: no-store`、`Content-Type: application/json; charset=utf-8`。错误统一为
  `{"ok":false,"code":<退出码 0..8>,"message":"...","error_key":"可选本地化键"}`；成功为 `{"ok":true,"code":0,...}`。
- 并发：进程内一个 `sync.Mutex`（`TryLock`）。已有操作运行时，新的 `/api/run` 请求立即返回 HTTP 409
  `{"ok":false,"code":7,"busy":true,"error_key":"status.busy","message":"..."}`，不排队、不并行执行。
- 服务端超时：`ReadHeaderTimeout=5s`、`ReadTimeout=15s`、`IdleTimeout=120s`、`MaxHeaderBytes=64 KiB`。`WriteTimeout` 不设置（有意），因为合法的大归档操作可能超过固定时间；
  操作时长只受现有 CLI 的 `--max-output`/后端行为约束。GUI 没有取消正在运行操作的 API。

### 3.2 端点

| 方法与路径 | 认证 | 返回 |
|---|---|---|
| `GET /api/state` | 是 | `{ok,code,lang,version,cwd,home,separator,max_recipients,max_output_default}`；`version` 为 `0.2.0-gui` |
| `GET /api/browse?path=...&mode=dir\|file\|any` | 是 | 见 §6 |
| `POST /api/run` | 是 | 见 §3.3；运行结果失败通常是 HTTP 200 + `ok:false`（保留 CLI code），请求校验失败为 400 |

未知 `/api/*` 在认证后 404；错误方法 405 且带 `Allow`。

### 3.3 `/api/run` 操作

请求顶层形状：`{"action":"pack|extract|export_portable|unlock", ...}`。各 action 只读取下列字段，其余未知字段拒绝。

| action | 字段 | 构造出的 `run` 参数（示意） |
|---|---|---|
| `pack` | `input_dir`、`to`（1..256 个非空字符串）、`out`（`.ctar`）、`profile` 可省略（默认 `balanced`） | `pack --to=R1 ... --output=OUT --profile=fast -- INPUT_DIR` |
| `extract` | `archive`、`out`；可选 `vault`、`passphrase_file`、`password_file`、`max_output` | `extract --input=ARCHIVE --output=OUT [--vault=... --passphrase-file=...] [--password-file=...] [--max-output=...]` |
| `export_portable` | `input_dir` 或 `input_ctar`（二选一）、`to`（至少 1 个）、`out_zip`（`.zip`）；可选 `vault`、`passphrase_file`（`.ctar` 输入时二者必填） | 目录：`export-portable --output=ZIP --to=... -- INPUT_DIR`；`.ctar`：`export-portable --input=CTAR --output=ZIP --to=... --vault=... --passphrase-file=...` |
| `unlock` | `ctkey`、`vault`、`passphrase_file`；可选 `portable`、`reveal`（bool，默认 false） | `key-unlock --input=CTKEY --vault=VAULT [--portable=ZIP] --passphrase-file=FILE --verify-only` 或 `--reveal` |

参数构造规则：所有值作为独立 argv 元素直接交给进程内 `run()`；路径/自由文本一律用 `--flag=value` 形式（`to`、`output`、`input` 等），
目录输入放在 `--` 之后；不经 shell、不拼字符串命令。因此形如 `--help` 的公钥路径也只是一个（缺失的）文件路径，不会被当作选项或帮助。

成功响应字段（均 `omitempty`）：

```
{"ok":true,"code":0,"action":"pack|extract|export_portable|unlock",
 "out":"...",       // pack/extract 的输出；export_portable 的 zip
 "ctkey":"...",     // export_portable：自动推导的胶囊路径
 "output":"...",    // 捕获的 CLI stdout/stderr（最多 64 KiB）；unlock reveal 时仅 stderr，不含 stdout 的 key
 "key":"<64 hex>",  // 仅 action=unlock 且 reveal=true 且成功时存在
 "revealed":true}   // 仅 reveal 成功时存在
```

错误响应示例：`{"ok":false,"code":6,"action":"pack","message":"ctzip: 策略拒绝: ..."}`（HTTP 200，保留退出码 6）。
HTTP 400 用于请求层校验错误（`code:2`），典型 `error_key`：`recipients.required`、`passphrase.required`、`status.badRequest`。

**密钥返回规则**：`unlock` 在 `reveal=false`（UI 的“仅验证”）时映射 `--verify-only`，响应 JSON 不含 `key` 字段、不含 `revealed:true`，
`output` 只含非机密 CTK1 摘要；即使请求把 `reveal` 设为其它非布尔值也会在 JSON 解码时报错。只有显式 `reveal:true` 且 CLI 成功、
且 stdout 严格匹配 `^[0-9a-f]{64}$` 时才返回 `key`。如果成功但输出形状异常，返回通用 `code:8`，不回显 stdout。
`/api/run`、`/api/state`、`/api/browse` 的业务处理不写任何请求/操作日志（见 §5）。

### 3.4 GUI 专属的 Vault 口令文件规则

CLI 在未提供 `--passphrase-file` 时会尝试从控制终端无回显读取口令。若 GUI 直接调用同一条路径，HTTP 请求可能卡在一个用户看不见的终端提示上。
因此 GUI 层在进入 `run()` 之前强制：

- `extract`：只要给了 `vault`，就必须给 `passphrase_file`；
- `export_portable`：`input_ctar` 模式必须给 `vault` 和 `passphrase_file`；目录模式不需要、若给了 Vault 类字段由现有 CLI 拒绝；
- `unlock`：`passphrase_file` 必填。

违反时返回 HTTP 400 `{ok:false, code:2, error_key:"passphrase.required"}`，不调用 CLI、不打开终端、不产生 staging。
这是 GUI 的安全/可用性规则，不是对 CLI 的修改。CLI 自身的可选终端提示行为保持原样。

## 4. 双语机制

- `gui_assets/index.html` 默认中文；静态文案通过 `data-i18n` 属性、placeholder 通过 `data-i18n-placeholder`、无障碍标签通过 `data-i18n-aria-label` 标记。
- `gui_assets/app.js` 含 `zh` 与 `en` 两个字典，`applyLang()` 在点击 `中文 | English` 时实时更新：
  所有静态文案、选项标签、按钮、placeholder、`aria-label`、`document.documentElement.lang`（`zh-CN` / `en`）、`<title>`、
  状态条标题（成功/失败/退出码/处理中）、退出码说明、前端校验错误、确认对话框、文件浏览器标题/按钮/目录项标签；
  并重绘已有状态条而不丢失表单字段值、当前标签或文件浏览器状态。
- 初始语言：`localStorage["ctzip.lang"]`（只存 `zh`/`en`，非机密）> `/api/state` 的 `lang`（来自 `--lang`）> 默认 `zh`。
- 后端 CLI 的原始诊断文本由现有命令产生（主要为中文）；无论界面语言，失败状态条都显示本地化的“失败/退出码 N/退出码说明”，
  原始诊断完整保留。GUI 层可本地化的校验/状态错误带 `error_key`，由前端按当前语言显示。
- `TestGUILanguageResourcesAndStaticHygiene` 验证：HTML 中每个 `data-i18n*` 键及 JS 专用键在 `app.js` 中都以带引号字典键出现至少两次（zh+en），
  并断言中英文关键文案（包括降级警告和原型声明）存在。

## 5. 安全设计与边界

1. **只监听回环**：`normalizeGUIListen` 只接受回环 IP 字面量或 `localhost`，`net.Listen("tcp", ...)` 直接绑定该地址；不解析任意域名。拒绝非回环地址为用法错误。
2. **会话令牌**：32 字节 CSPRNG，base64url 后放 URL fragment；fragment 不进入 HTTP 请求行、不进入 `Referer`（另设 `Referrer-Policy: no-referrer`）；
   页面加载后 `history.replaceState` 移除。token 只在内存，不写 cookie/localStorage/sessionStorage。终端 stdout 的带 token URL 是设计好的用户交付通道；
   stdout 之后的运行期不打印 token，HTTP 接口/静态资源/错误响应不回显 token。API 仅从 `X-CTZIP-Token` 读取。
3. **Host / Origin / Sec-Fetch-Site**：见 §3.1，降低 DNS rebinding 与跨站请求风险。
4. **CSP**（服务端常量 `guiCSP`，同时用于静态与 API 响应）：

   ```text
   default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'
   ```

   没有 `'unsafe-inline'`、`'unsafe-eval'`、外部源或 CDN。HTML 无内联 `<script>`/`<style>`/`style=`/`on*=`；JS 用 `createElement`/`textContent` 构建动态节点
   （不使用 `innerHTML` 等 HTML 注入汇；测试断言）；CSS/JS/字体/SVG 都来自内嵌 `gui_assets`，无外部请求。`img-src data:` 仅允许 CSP 中的 data 图片，
   当前 UI 没有 data 图片。
5. **其它响应头**：`X-Content-Type-Options: nosniff`、`X-Frame-Options: DENY`、`Referrer-Policy: no-referrer`、
   `Cross-Origin-Opener-Policy: same-origin`、`Cross-Origin-Resource-Policy: same-origin`、`Permissions-Policy: camera=(), microphone=(), geolocation=()`；
   不发送 CORS 允许头。静态资源与 API 均 `no-store`。
6. **操作面白名单**：仅 `pack`/`extract`/`export_portable`/`unlock`；字段类型固定；不接受 argv/命令字符串。参数构造见 §3.3；不调用 shell。
   所有实际归档逻辑仍由现有 `run()`/共享核心执行，没有新增密码学或归档格式代码。
7. **不记录敏感操作**：没有请求/访问日志。`http.Server.ErrorLog` 指向仅内存、上限约 4 KiB 的 `guiLogSink`，不写 stdout/stderr/文件；
   处理器最外层 `recover` 返回通用 `internal error`，不记录 panic 值（可能含数据）。错误响应只包含 `run()` 已经过 `reportError`/`sanitizeMessage`
   产生的 stderr 诊断或 GUI 层固定文案；不包含请求体、口令内容、Bridge Key（除显式 reveal 的专用 `key` 字段）。
8. **Bridge Key 最小暴露**：默认 verify-only；显式 reveal + 二次确认；只读字段；清除策略见 §2.4；不使用 `console.*`，不进持久存储。
9. **资源与边界**：请求体 128 KiB；路径/字段长度上限 4096 字节、拒绝 NUL 和其它控制字符、非 UTF-8、`..`（浏览接口）、过长字段和未知字段；
   浏览最多 2000 条并标记 `truncated`；单操作互斥；HTTP 头部/读取超时见 §3.1。
10. **不声称的隔离**：服务以启动它的本地用户身份运行，**不是沙箱**。本地用户/以同权限运行的恶意程序可以读取该用户可读的文件、访问浏览器或进程内存；
    GUI 不限制本地用户浏览自己的文件，也不防同机同权限恶意软件、键盘记录、屏幕捕获或终端被他人看到。没有 TLS（仅回环 HTTP）；不要在不可信网络上转发该端口。
    `--listen` 只允许回环是功能边界，不应被理解为抵御已控制本机账户的攻击者。

## 6. 文件浏览器（模态框）

- 触发：各路径输入框旁的“浏览…”/“浏览并添加…”。模式：
  - `dir`：选文件夹（源目录、Vault 等字段则用 `file`/`append`）；
  - `file`：列目录 + 文件；点文件选中并关闭；点目录进入；
  - `append`：只用于收件人多行文本框，点文件追加到一行（去重）；
  - `save`：选输出文件夹后拼上已有文件名或默认名（`archive.ctar` / `bridge.portable.zip`）。
- `GET /api/browse?path=<绝对路径>&mode=dir|file|any`（需要 token）：
  - `path` 省略/空：从服务进程 cwd 开始；首次打开模态框时未指定时使用 `cwd`。
  - 返回：`{ok:true,code:0,path,parent,roots,entries:[{name,path,is_dir,is_file,size}],truncated}`。
    `entries` 目录在前、文件在后，各自按名称不区分大小写排序；Windows `roots` 为可访问的盘符（如 `C:\`），Unix 为 `["/"]`；
    `parent` 在根目录为空字符串。目录条目 `size=0`。
  - 只列出目录和普通文件；**符号链接、设备、socket 等特殊条目跳过**。这与归档解压的链接拒绝策略一致，但这里只是列表简化，不是安全边界。
- 输入边界（HTTP 400 + `{ok:false,...}`）：`mode` 不在白名单；非绝对路径；任一以 `/` 或 `\` 分隔的段等于 `..`（在清理之前拒绝）；
  NUL/控制字符、非法 UTF-8、长度超过 4096 字节；不存在、非目录或不可读按 I/O 错误（`code:5`）返回。
  不以 `..` 清理后“碰巧仍在目录内”为理由接受。没有用符号链接解析把用户限制在某个根目录；本地用户访问自己的文件本来就不应被 UI 假装禁止。
- 模态框：不使用原生 `<dialog>`；自实现 `role="dialog" aria-modal="true"`。打开时记录触发按钮并聚焦路径输入框，关闭后还回焦点；
  `Esc` 或取消/关闭按钮或点击遮罩关闭；`Tab`/`Shift+Tab` 在模态框可见且可用的控件间循环；打开期间 `main` 设置 `inert`（不支持的旧浏览器退化为焦点循环）。
  支持路径输入 + “前往”、上一级、盘符/根快捷入口、目录/文件条目键盘操作，加载中/空目录/截断/错误提示用 `role=alert`/`aria-live`。

## 7. 浏览器 / 操作系统兼容

- 后端只用 Go 标准库（`net/http`、`embed`、`crypto/rand`、`crypto/subtle` 等），**没有新增 Go 模块依赖**，`CGO_ENABLED=0`，五个现有目标均交叉编译成功。
- 自动打开浏览器：Windows 用 `rundll32 url.dll,FileProtocolHandler <url>`（不经过 cmd.exe）；macOS 用 `open`；其它 Unix 用 `xdg-open`。
  都是 `exec.Command(...).Start()`（不等待、不拼接 shell）；URL 由代码用回环 IP、数字端口、base64url token 构造。失败只打印非致命提示。
- 前端用标准 `fetch`、`async/await`、`URLSearchParams`、`history.replaceState`、`classList`、`hidden`、CSS 自定义属性、`prefers-color-scheme`；
  `Clipboard API` 不可用时回退 `execCommand('copy')`；`inert` 是渐进增强。目标为近年的 Chromium/Firefox/Safari 类浏览器；不支持 IE。
  未固定最低浏览器版本，也**没有在真实浏览器里完成手工截图/交互验收**（见 §8 的限制）。
- 路径分隔符与默认 cwd 由 `/api/state` 的 `separator`/`cwd` 提供；不硬编码 Windows 路径。Windows 版已在本机实际运行 HTTP 冒烟；
  4 个 Linux 版（amd64、arm64、loong64、mips64le）仅交叉编译，未在 Linux/UOS 真机运行；UOS 上的浏览器/打开命令兼容性未实测。

## 8. 验证证据

环境：Windows/amd64，Go `1.27.5`（`..\_go-toolchain\go\bin\go.exe`），`GOFLAGS=-mod=vendor`、`CGO_ENABLED=0`、`GOPROXY=off`，
GOPATH/GOMODCACHE/GOCACHE 指向工作区 `_gopath-gui` / `_gomodcache-gui` / `_gocache-gui`，`TEMP/TMP` 指向 `_tmp-gui`。

| 检查 | 结果 |
|---|---|
| `go test -count=1 -run TestGUI -v ./cmd/ctzip` | **PASS**：6 个顶层测试（`TestGUICLIArgsAndLoopbackOnly`、`TestGUIStaticCSPAndAuthBoundaries`、`TestGUIBrowseEndpoints`、`TestGUIRunValidationAndBusyGate`、`TestGUIArchiveAndPortableEndToEnd`、`TestGUILanguageResourcesAndStaticHygiene`），约 1.4s |
| `go test -count=1 ./...`（`-mod=vendor`，含现有 P0 与 hardening 测试） | 见下方“最终运行” |
| `go vet ./...` | 见下方“最终运行” |
| `node --check cmd/ctzip/gui_assets/app.js` | exit 0（语法检查；不是浏览器行为测试） |
| 真实 `ctzip-windows-amd64.exe gui --no-open --lang en` 冒烟 | 启动 stdout 含 `CTZIP GUI: http://127.0.0.1:<port>/#token=...`；`GET /` → 200 且 CSP 与上文完全一致；无 token 的 `GET /api/state` → 401；带 header 的 `GET /api/state` → `ok=true, lang=en, version=0.2.0-gui, max_recipients=256`；`GET /app.js` → 200 `text/javascript`；stderr 为空；启动之后 stdout 不再出现 token；进程已终止 |
| 无头真实浏览器渲染 | **未完成**：本环境用 Chrome headless 时 crashpad/mojo 报 `OpenProcess 拒绝访问` 无法启动；没有可用的手工浏览器截图。页面行为靠 HTTP 测试 + 代码审查 + JS 语法检查验证 |

`TestGUIArchiveAndPortableEndToEnd` 的具体覆盖（真实服务端、真实 CLI 逻辑，进程内 `run()`）：
`pack`（fast）→ 生成 `.ctar`；重复 pack 输出已存在 → HTTP 200 `ok:false, code:6` 且归档字节未变；`extract` 原生 `.ctar` → 树与源一致；
解压到已存在目录 → `code:6`；错误 Vault 口令 → `code:3`、不产生目标目录、无 staging 残留；
目录 `export_portable` → 生成 `.portable.zip` + `.ctkey`；`unlock` verify-only → `ok:true, revealed:false`，JSON 无 `key` 字段、
响应不含任何 64-hex、`output` 含 `CTK1 OK`；显式 `reveal:true` → 只返回合法 64 位 hex key（且只出现一次、`output` 不含 key）；
同一会话中非 reveal 的响应 / 错误口令响应不含该 key；错误口令 reveal → `code:3` 且无 key；
从 `.ctar` 执行 `export_portable` → 再次 verify-only 成功，第二次 reveal 的 key 与第一次不同；`logSink` 不含 token 或任一 Bridge Key。

其它 GUI 测试覆盖：未带 token 401 / 错 token 403 / 未知 API 404 / 错误方法 405；CSP 精确值、no-store 与安全头；
错误 Host、错误 Origin、`Origin: null`、`https`、`Sec-Fetch-Site: cross-site` 被 403，合法 loopback Host/Origin 通过；
`--lang=en` 的 state；目录浏览排序/字段/模式过滤/子目录/父目录/根；`..`、NUL、相对路径、超长、非目录等 400；
未知 action、未知字段 `argv`/`command`、尾随 JSON、错误 Content-Type、超大请求体、无效 profile、缺收件人、缺 Vault 口令文件等结构化校验；
mutex 忙时 409 `busy=true, code:7` 且不执行动作；`--listen` 非回环全部退出码 2 不打印 URL；帮助/版本；
`app.js` 中每个 i18n 键双语存在、无外部 URL/内联脚本/内联样式/事件处理器、无 `innerHTML`/`console.*`，`localStorage` 仅用于 `ctzip.lang`。

### 最终运行（本轮实际输出）

- `go test -mod=vendor -count=1 ./...` → **exit 0**：`argoseal` 15.464s、`cmd/argoseal` 3.752s、`cmd/ctzip` 4.927s、
  `internal/cantong` 11.037s、`internal/privatefs` 0.025s 均 `ok`；`cmd/cantong`、`cmd/t64lab`、`review`、`review/a2verify`、`review/t1verify` 无测试文件。
- `go vet -mod=vendor ./...` → **exit 0**。
- 本轮 `cmd/ctzip` 的完整测试包含现有 P0、P0 hardening 与新增 6 个 GUI 顶层测试；`cmd/ctzip` 包总耗时 4.927s。

构建日志和测试日志保存在工作区 `_tmp-gui/`（`build-gui.log`、`full-test.log`、`full-vet.log`），不属于发布产物。

## 9. 二进制与校验和

由 Go `1.27.5`、`CGO_ENABLED=0`、`GOFLAGS=-mod=vendor`、`GOPROXY=off`、`-trimpath -ldflags "-s -w"` 从 `argoseal/` 构建；
**构建发生在 P0 hardening 对本轮 `cmd/ctzip` 的最新生产代码修改之后**。产物为 `cantong-cipher/bin/ctzip-*`，`SHA256SUMS-ctzip.txt` 已更新为下列五行。

| GOOS/GOARCH | 文件 | 字节数 | SHA-256 |
|---|---|---:|---|
| windows/amd64 | `ctzip-windows-amd64.exe` | 10,466,304 | `d6d9e529fb2cede7ed1bc338f549737e8495f6ab2f1a1dc4bc9a76492d08005e` |
| linux/amd64 | `ctzip-linux-amd64` | 10,125,472 | `ef4ab6e733cd4aa61ea7ffec439c115e9231076b3366869019dc315796d14b42` |
| linux/arm64 | `ctzip-linux-arm64` | 9,371,808 | `e1d92a0fc9929bade460940e822812064f2a2c1a57dcc0617cf809418cb1b85b` |
| linux/loong64 | `ctzip-linux-loong64` | 9,896,096 | `f6635491f73ccdcda2e557f64a813961a8659ff05157a2ef07b176eac556aa91` |
| linux/mips64le | `ctzip-linux-mips64le` | 11,206,816 | `0d683d511f2641b75218bb6360eb82ed9d1c057e61e5b97c562f820335233bd8` |

- 构建前后对 5 个既有 `cantong-*` 文件做 SHA-256 比较：**全部未变**；`SHA256SUMS-cantong.txt` 未改。
- Linux 目标只做交叉编译与产物哈希，未实际运行；不把交叉编译写成 UOS 真机验证。
- 若之后其它回合再改 `cmd/ctzip` 的生产 Go 文件，需要重新构建这 5 个产物并再次更新校验和；本表只对应本次构建。

## 10. 限制与未完成项

1. **无原生窗口/系统文件对话框**：GUI 是本地浏览器界面；文件选择通过内置 HTTP 浏览模态框完成，功能等同目录/文件选择，但外观和体验不等于 OS 原生对话框。
2. **刷新/重新打开需要再次使用终端 URL**：地址栏 fragment 在页面加载后立即被移除，token 不存浏览器存储。这是为了避免 token 留在浏览器历史；代价是刷新后要重新复制启动时打印的完整 URL。
3. **未在真实浏览器中手工验收**：本沙箱不能启动 Chrome headless（crashpad/mojo 权限拒绝），因此没有截图；JS 仅通过 Node 语法检查和 Go 静态资源断言，DOM 交互（模态框焦点、语言实时切换、剪贴板、下载/复制等）需要后续在真实浏览器手动验证。HTTP/API/双语资源/AX 属性由自动测试覆盖。
4. **平台**：Windows 二进制做过真实回环冒烟；Linux 四个目标、macOS 的 `open`、Linux 的 `xdg-open` 未在真机运行；UOS 真机与目标浏览器版本未测。自动打开浏览器只是最佳努力。
5. **没有外部安全审计**：本 GUI 与整个 CTZIP 原型一样是实验性的。不声明“安全浏览器 UI”或“已审计”。CSP/令牌/Host-Origin 校验降低风险，但不改变 P0 的密码学与解析器边界；便携桥仍是降级副本，WinRAR 真机未验收。
6. **不提供**：取消运行中操作/进度流式显示（只有 busy 状态）、HTTPS、远程访问、多用户/多会话隔离、原生拖放、系统口令输入框（仅口令文件路径）、无头/CLI 自动化 API 文档之外的接口、`inspect`、任何 P0 之外的新归档功能。
7. **内存擦除**：Bridge Key 的 DOM/状态引用可以清除，但 JS 字符串/GC/OS 内存/剪贴板不做擦除保证；Go 侧密钥内存行为沿用 P0 的限制。
8. **本地威胁模型**：同账户/同机恶意程序、浏览器扩展、屏幕录制/键盘记录、终端输出被他人看到，都不在本 GUI 防护范围内。loopback 限制不是操作系统沙箱。

## 11. 本次修改/新增文件范围

- 新增：`argoseal/cmd/ctzip/gui.go`、`argoseal/cmd/ctzip/gui_assets/{index.html,app.css,app.js,favicon.svg}`、`argoseal/cmd/ctzip/gui_test.go`、`cantong-cipher/GUI.md`。
- 最小修改：`argoseal/cmd/ctzip/main.go`（`ctzipVersion = "0.2.0-gui"`、`gui` 分派、`--help`/`help gui` 文案）。
- 重建：`cantong-cipher/bin/ctzip-windows-amd64.exe`、`ctzip-linux-{amd64,arm64,loong64,mips64le}`、`cantong-cipher/bin/SHA256SUMS-ctzip.txt`。
- 未改：现有 P0 业务语义/其它子命令、`design/CTZIP-DESIGN.md`、README/ROADMAP、`fixtures`、旧 `cantong-*` 二进制、`CTZIP-P0-IMPLEMENTATION.md`。
  `cmd/ctzip` 下其它生产/测试文件的最近改动来自 P0 hardening 工作，不是本 GUI 回合的修改。
