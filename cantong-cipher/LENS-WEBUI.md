# CTZIP 浏览器版 GUI：第 5 个工作区「文献检索 / Literature Lens」

状态：已实现（2026-12-26）。范围仅限浏览器 GUI：`argoseal/cmd/ctzip/gui.go`、`cmd/ctzip/gui_assets/*`、`cmd/ctzip/gui_lens_test.go` 和本文件。未改 `main.go`、`lens.go`、`lens_test.go`、`internal/cantong`、`native_*.go`、README/ROADMAP/GUI.md/LENS*.md，也未改任何加密、CLI 或归档语义。Lens 后端由并行的 Lens 工作直接提供，浏览器版只新增一个调用入口。

## 1. 用户界面

`ctzip gui` 的页签顺序变为：

| 顺序 | 中文 | English | data-tab |
|---|---|---|---|
| 1 | 安全归档 | Secure archive | create |
| 2 | 打开与解压 | Open & extract | extract |
| 3 | WinRAR 便携导出 | WinRAR bridge | bridge |
| 4 | Bridge Key / 兼容口令 | Bridge Key | key |
| **5** | **文献检索** | **Literature Lens** | **lens** |

- 沿用现有页签 `role="tab"` 交互（点击、方向键/Home/End、`aria-selected`、`aria-controls`、`tabindex`），新面板 `#panel-lens`；`PANELS`/`TABS` 两个数组同步加入 `lens`。
- 新表单 `#lens-form`，字段按任务顺序：
  - `.ctar` 归档文件（`archive`）+ 浏览（复用 `#browser-modal`，`mode=file`）；
  - Vault 文件（`vault`）+ 浏览（`mode=file`）；
  - Vault 口令文件（`passphrase_file`）+ 浏览（`mode=file`，只填路径，不是口令本身）；
  - 模式 ComboBox（`lens_mode`）：`search` 全文检索 / Full-text search，`list` 列出文本文件 / List text files，`show` 读取文本文件 / Read a text file；默认 `search`；
  - 查询文本（`query`，search 启用，必填；按原文提交、不在前端 trim）；
  - 复选框 正则（`regex`，仅 search）、区分大小写（`case_sensitive`，仅 search）；
  - 最大命中数（`max_hits`，仅 search；初始值 `1000`，可清空以使用 CLI 默认；`0` = 不限制，范围 `0…1,000,000`）；
  - 文本路径（`lens_path`，show 启用，必填，占位 `例如 docs/notes.txt`）；
  - 提交按钮（按模式切换文字：检索 / 列出文本 / 读取文本；English: Search / List text / Read text）与“清空 / Clear”；
  - 状态条 `[data-status="lens"]`（处理中/成功/失败+退出码，沿用现有 status 样式）；
  - 表单下方独立的只读多行结果区 `#lens-result`（`<textarea readonly>`，`min-height: 320px`，窄屏 `240px`，可调高和滚动）。成功时显示捕获的 stdout（以及 Lens 的 stderr 提示，例如达到 `--max-hits`）；空输出显示本地化的“（没有输出） / (no output)”。失败时显示本地化的“失败 · 退出码 N”、诊断文本和退出码说明；非 0 退出码来自 CLI。结果区只用 `textarea.value` 写入，不拼 `innerHTML`。
- 模式切换**只改变启用状态**：search 启用 query/两个复选框/max_hits；show 启用文本路径；list 全部只读公共字段。未启用字段标 `disabled` 且不提交；已输入的内容、结果区和当前状态保留。已输入但不属于当前模式的字段不会发送到 API（若直接调用 API 携带非默认的无关字段，会被后端以 HTTP 400 拒绝，见 §2）。
- “清空”调用 `form.reset()`：清空所有输入、取消复选框、模式回到 search、最大命中数恢复 `1000`、结果区和状态清空、焦点回到第一个字段。脚本不写任何结果文件。
- 双语：所有新增文案都以 `data-i18n` 属性或 zh/en 字典条目提供（`app.js` 的 `I18N.zh` / `I18N.en`，键集合一致，新增键均两边存在）。切换语言即时重译页签、标签、帮助、ComboBox 选项、按钮文字、结果区的失败标题/退出码说明/截断提示和状态条，**保留输入与结果**。后端 `error_key` 也用字典本地化：`lens.archive.required`、`lens.archive.ext`、`lens.vault.required`、`lens.query.required`、`lens.path.required`、`lens.maxhits`、`lens.mode`、`lens.field.mode`、`passphrase.required`、`status.badRequest`、`status.busy`、`status.unauthorized`；没有命中字典的原始 CLI 诊断按服务端文本显示（与其它页一致，主要为中文）。
- 结果区下方提示：最多保留 4 MiB stdout / 1 MiB stderr，超出会截断并标明；结果只存在本页内存，不自动写文件；只有语言偏好存 `localStorage["ctzip.lang"]`（沿用既有全部两处 `localStorage.` 调用）。页面仍只有 `/app.js` 一个本地脚本，无内联脚本/样式、无 `on*=` 属性、无 CDN/外部资源；CSP 常量 `guiCSP` 未改。

## 2. API：`POST /api/run`，`action: "lens"`

沿用现有回环 HTTP、会话 token（请求头 `X-CTZIP-Token`）、Host/Origin/Sec-Fetch-Site 校验、`Content-Type: application/json`、128 KiB 请求体上限、严格 JSON（`DisallowUnknownFields`、拒绝尾随数据）、`Cache-Control: no-store` 和单操作 `opMu.TryLock()` 互斥。不是新的端点或通道。

请求字段（除注明外均为可选，未给即零值）：

| 字段 | 类型 | 要求 |
|---|---|---|
| `action` | string | 必填 `"lens"` |
| `archive` | string | 必填；`.ctar` 结尾（ASCII 大小写不敏感）；经 `guiCheckTextField`（≤4096 字节、合法 UTF-8、无控制字符）。仅检查后缀，真正格式由 CLI `cmdLens` 按结构校验并拒绝非原生 .ctar。 |
| `vault` | string | 必填；经 `guiCheckTextField`。 |
| `passphrase_file` | string | 必填；经 `guiCheckTextField`。缺失返回 HTTP 400 + `code:2` + `error_key:"passphrase.required"`（与其它 Vault 动作相同，GUI 绝不让 CLI 落到不可见的终端口令提示）。 |
| `lens_mode` | string | 可省略，**省略时默认 `"search"`**；显式值只能是 `"search"`、`"list"`、`"show"`，否则 HTTP 400 `code:2` `error_key:"lens.mode"`。 |
| `query` | string | search 必填且 `strings.TrimSpace(query) != ""`；经 `guiCheckTextField`；提交时**不 trim**，原文作为 `--query=<value>`。 list/show 必须为空/省略（否则 `lens.field.mode`）。 |
| `lens_path` | string | show 必填且 `strings.TrimSpace != ""`；经 `guiCheckTextField`；作为 `--show=<value>`。search/list 必须为空/省略。 |
| `regex` | bool | 仅 search；list/show 必须为 `false`/省略，否则 `lens.field.mode`。省略等价 `false`。 |
| `case_sensitive` | bool | 仅 search；同上。 |
| `max_hits` | string 或 JSON 整数 | 仅 search；省略或 `""` 不传 `--max-hits`，由 CLI 默认 `1000`。非空时必须是十进制整数且 `0…1,000,000`；`0` = 不限制（CLI 语义）。非法值 → HTTP 400 `error_key:"lens.maxhits"`。数字 `1.5`、`1e3`、负数、非数字字符串、`null`/bool/object 一律拒绝。 |

补充规则：

- **Lens 专属字段不混入旧 action**：原始 JSON 中出现 `lens_mode`、`query`、`lens_path`、`regex`、`case_sensitive`、`max_hits` 任一键（即使值是 `false`/空串）而 `action != "lens"` → HTTP 400 `code:2` `error_key:"lens.field.mode"`。共享的 `archive`/`vault`/`passphrase_file` 对旧 action 保持原有语义；旧 action 不会把任何 Lens 字段传给 `run()`。未知字段仍由严格解码器拒绝（HTTP 400 `status.badRequest`）。旧 action 的校验/响应未改。
- **模式无关字段**：按 §“请求字段”的“仅 search/必须为空”执行。API 的 list/show 请求不携带 `query`/`regex`/`case_sensitive`/`max_hits`；空串/`false`/省略不视为携带。Graphical UI 不会发这些无关字段。
- 请求层失败一律 HTTP 400 + `{"ok":false,"code":2,"error_key":"…","message":"…"}`，不调用 `run()`；JSON 解码错误（未知字段、类型错误、`max_hits:null` 等）返回 `status.badRequest`。旧 action 的 400/401/403/405/409 行为保持。
- 成功响应：`{"ok":true,"code":0,"action":"lens","output":"<文本>","output_truncated":true?}`（`output_truncated` 只在截断时出现，`omitempty`）。没有新增 `out`/`key` 字段；Lens 结果只在 `output` 中。
- CLI 非 0：HTTP 仍为 200，`{"ok":false,"code":<CLI 退出码>,"action":"lens","message":"<stderr 或兜底>"}`。Lens 失败时按 CLI 保证 stdout 为空，`output` 被省略；`message` 为捕获的 stderr（上限 1 MiB + 截断标记）或“ctzip 以退出码 N 结束（无诊断输出）”。Vault 口令错误/篡改按 CLI 为 `code:3`，show 找不到/非文本为 `code:4`，I/O 为 `code:5` 等（详见 LENS.md）。
- 单操作互斥：Lens 与 pack/extract/export_portable/unlock 共用同一把 `opMu`；进行中第二个 `/api/run` 得到现有 HTTP 409 `{ok:false,code:7,busy:true,error_key:"status.busy"}`。静态资源与 `/api/state`、`/api/browse` 仍由 Go HTTP handler 并发服务，不被 Lens 阻塞。没有新增后台 goroutine、取消接口或超时；一次 Lens 调用同步执行完才释放锁。

## 3. `guiRunArgs` 的参数构造

```text
lens --vault=<vault> --passphrase-file=<file> <模式参数…> -- <archive>
```

| `lens_mode` | 模式参数（顺序） |
|---|---|
| `search` / 省略 | `--query=<query>`；仅 `regex=true` 时 `--regex`；仅 `case_sensitive=true` 时 `--case-sensitive`；仅 `max_hits` 非空时 `--max-hits=<n>` |
| `list` | `--list`（即使请求里带了无关字段也绝不附加） |
| `show` | `--show=<lens_path>`（同上） |

- 所有自由文本都以 `--flag=value` 形式作为**单个 argv 元素**；查询值以 `--` 或 `-` 开头（如 `--query=--list`）也不会被当成选项，show 的 `-leading.txt` 同理。
- 归档永远是 `--` 之后的唯一位置参数；`--` 紧邻在 archive 之前。archive 以 `-` 开头也只作为位置参数。
- 只调用进程内 `run(args, stdout, stderr)`；不经过 shell、不拼命令字符串、不接受任意 argv/command 字段。Lens 专属字段被旧 action 拒绝（§2），`list`/`show` 不会带 query/regex/case/max_hits，`search` 不会带 show 参数。
- `lens_mode` 未知时 `guiRunArgs` 返回 `nil`（正常路径已在 `validateGUIRunRequest` 阶段拒绝）。

## 4. 结果上限、截断与内存

| 捕获 | 上限 | 适用 |
|---|---|---|
| 旧 action 的 `output`/失败 message | 64 KiB（既有常量 `guiMaxResponseOutput`） | pack/extract/export_portable/unlock，未改 |
| Lens stdout | **4 MiB**（`guiMaxLensStdout = 4 << 20`） | `run()` 的 stdout writer |
| Lens stderr | **1 MiB**（`guiMaxLensStderr = 1 << 20`） | `run()` 的 stderr writer；失败 message 也用它 |

- Lens 使用新的 `guiCappedBuffer`：只保留前 N 字节，后续字节计入 `dropped` 并丢弃；`Write(p)` **总是返回 `len(p), nil`**。因此 `run()` / `fmt.Fprint` 不会看到 short write，也不会因显示截断而误报 I/O 失败。
- 截断永远可见：对应的保留文本末尾追加固定 ASCII 标记 `…[GUI stdout truncated: kept the first 4194304 bytes; <n> further bytes discarded]` 或 `…[GUI stderr truncated: …]`。成功时 stdout 与 stderr 去首尾空白后以换行拼接（stdout 为空时仅 stderr），`output_truncated:true` 供前端追加本地化提示（`lens.truncated`）。失败时 `message` 为截断后的 stderr + 标记；stdout 不返回。
- **显示上限不是底层内存上限**：`run()`/Lens 仍会在进程内存里先形成完整结果（然后才写 stdout）。`--max-hits` 只限制搜索保留的命中数且 `0` 不限；`--list`、`--show` 与命中行的内存仍由 Lens 自身的语义/限额决定（CLI 的 `--max-line-bytes`、`--max-show-bytes`、`--max-output` 等上限默认生效），浏览器版没有新增聚合内存硬上限，也不分页/续读。UI 的提示文案明确说明这一点。
- 浏览器只把 `output` 的已保留前缀放进只读结果区；结果不自动写文件、不存 `localStorage`/`sessionStorage`。下一次提交、清空或换语言重绘时从内存状态重建；离开页面随页面内存消失。

## 5. 安全模型与边界

- **既有保护全部复用**：仅回环监听与 Host/Origin/Sec-Fetch-Site 检查、32 字节随机会话 token（仅 `X-CTZIP-Token` 头，`subtle.ConstantTimeCompare`）、CSP（无 inline/unsafe-eval/外部源）、`nosniff`/`X-Frame-Options: DENY`/`Referrer-Policy: no-referrer`/COOP/CORP、`Cache-Control: no-store`、128 KiB 请求体上限、静态路径白名单。没有新增 CORS 或新端口。
- **只接受 `.ctar`**：GUI 检查后缀与字段合法性；CLI `lens` 仍按结构检查 `A2Inspect`（仅 A2-S suite=4、transform=0、payload_kind=1）并验证所有 A2 认证数据，不接受 zip/7z/rar/普通 tar/A2-X。
- **Vault 与口令文件**：`lens` 强制 `vault` 与 `passphrase_file` 都有值；口令文件路径只传给 CLI，由 CLI 读取；GUI 不打开口令文件、不读取/回显口令内容、不记录请求或结果。响应只含 CLI 的成功 stdout/stderr 或 stderr 诊断，Lens 成功结果不包含 Vault 密钥/口令。与现有 extract/unlock 相同，GUI 不会落到交互式终端口令提示。
- **无磁盘提取**：Lens 路径不创建输出目录、staging、结果文件或索引；`guiRunArgs` 没有 `-o`/输出参数。成员、命中、show 文本都在内存；A2 解密、xz、tar 解析都在内存并由 CLI 完成。每次调用都完整验证并扫描整个归档（`--max-hits` 截断只影响保留条数，不提前停止读取），失败时 stdout 为空。GUI 不缓存或复用上次结果。
- **注入面**：字段全部以单 argv 元素传递（`=` 附着）并置于 `--` 前后，不经过 shell；JSON 未知字段拒绝；Lens 专属字段不混入旧 action。前端只用 `createElement`/`textContent`/`textarea.value` 写 DOM，页面没有 `innerHTML`/`eval`/`console.*`；`node --check` 通过。
- **不声称的边界**：本机 HTTP、进程以启动用户身份运行，不是沙箱；不能防御同用户恶意软件、内存转储、换页/休眠、调试器或屏幕捕获。Lens 的文本判断是启发式（扩展名 + 内容），不是对文件真实性的安全担保（详见 LENS.md）。`--max-hits 0`/大上限、大 show 文本等可能耗内存，极端参数可 OOM（CLI/GUI 未新增 OOM 退出码）。

## 6. 改动文件

| 文件 | 改动 |
|---|---|
| `argoseal/cmd/ctzip/gui.go` | `guiRunRequest` 增加 `lens_mode`、`query`、`lens_path`、`regex`、`case_sensitive`、`max_hits`（自定义 `guiLensMaxHits` 接受字符串/JSON 整数）；`validateGUIRunRequest` 新增 `case "lens"` 与旧 action 的 Lens 专属字段拒绝；`guiRunArgs` 新增 `case "lens"`；`handleRun` 读取请求体后检查 Lens 专属字段、用 `guiCappedBuffer` 捕获 Lens 输出并返回 `output_truncated`；新增 `guiHasLensOnlyFields`/`guiCappedBuffer`/`guiCappedOutput`/`guiLensOutputText` 与上限常量。旧 action 的捕获/响应格式/64 KiB 上限未变。 |
| `argoseal/cmd/ctzip/gui_assets/index.html` | 第 5 个页签 `#tab-lens` 与新面板 `#panel-lens`（表单、只读结果区、帮助/安全提示）。 |
| `argoseal/cmd/ctzip/gui_assets/app.js` | `PANELS`/`TABS`/`state.statuses` 加入 `lens`；zh/en Lens 字典；`applyLang` 调用 `syncLensModeUI`；`renderStatusBox` 拆分 + `renderStatus` 包装 + `renderLensResult`；`currentLensMode`/`syncLensModeUI`/`buildLensPayload`；提交/模式切换/清空/初始化的接线。 |
| `argoseal/cmd/ctzip/gui_assets/app.css` | Lens 结果区卡片/只读多行文本与窄屏高度（`.lens-result`、`.lens-result h2`、`.lens-result-text`）。 |
| `argoseal/cmd/ctzip/gui_lens_test.go` | 新增 5 个测试，见 §7。 |
| `cantong-cipher/LENS-WEBUI.md` | 本文件。 |

未改：`main.go`、`lens.go`、`lens_test.go`、`internal/cantong`、`native_*.go`、README/ROADMAP/GUI.md/LENS.md/LENS-GUI.md、vendor、加密/归档代码。

## 7. 测试与实际结果（2026-12-26）

运行目录 `argoseal`，工具链 `..\_go-toolchain\go\bin\go.exe`（Go 1.27.5），`GOPATH/GOMODCACHE/GOCACHE` 使用工作区下 `_gopath-lens`/`_gomodcache-lens`/`_gocache-lens` 的绝对路径，`TMP/TEMP` 指向工作区内 `_tmp\gui-lens-test`。

新增测试（`cmd/ctzip/gui_lens_test.go`）：

| 测试 | 覆盖 |
|---|---|
| `TestGUILensAuthAndRequestValidation` | 无 token → 401 `status.unauthorized`；错 token → 403；33 个校验用例（缺 archive/vault/passphrase/query/query 空白、坏 mode、非法 max_hits 各种类型/边界、非 `.ctar`、控制字符、缺/空白文本路径、模式无关字段）；未知字段拒绝；6 个 Lens 专属字段（含 false/空值）在 pack 中被 `lens.field.mode` 拒绝；省略 `lens_mode` 默认 search；list/show 合法请求与 max_hits 合法边界直接调用 `validateGUIRunRequest` 通过。 |
| `TestGUILensRunArgs` | search 全开/最小 argv 精确相等；`--query=--list -n alpha beta` 单元素；list/show 即使填满无关字段也只输出 `--list` / `--show=…`；`--show=-leading.txt`；归档为 `--` 后唯一位置参数且以 `-` 开头的归档不被当选项；未知 mode 返回 nil。 |
| `TestGUICappedBufferAndLensOutput` | 超限只保留前缀、`Write` 返回完整 len + nil、丢弃计数；恰好填满不算截断；stdout/stderr 截断标记、拼接与 `output_truncated`；空输出。 |
| `TestGUILensHTTPEndToEnd` | 用 `newTestEnv` 创建 Vault/recipient 并经 `run("pack", …)` 打包含 `docs/notes.txt`、`docs/guide.md`、`raw.bin`、`empty.log` 的 `.ctar`；经真实 `httptest` HTTP `/api/run` 验证：默认大小写不敏感 search、`case_sensitive`、`regex`、JSON 数字 `max_hits`、`max_hits:"1"` 的命中截断+stderr 提示、`--list` 的 `path<TAB>size` 且不出原文/不提 `.bin`、`--show=docs/notes.txt` 精确文本、show 缺失/二进制目标 exit 4 且无明文、`--query=--list` 仍按查询（无命中、不切模式）、错口令 exit 3 无 stdout、另一个 Vault 认证失败、末字节篡改 exit 3 无 stdout；错误响应 JSON 均有 `ok:false/code/action/message`、无 `output`；全程检查 token、口令、明文未出现于响应体/头；调用前后 `snapshotTree(env.dir)` 完全一致、原归档字节不变、`requireNoStaging` 通过。 |
| `TestGUILensStaticAssets` | HTML 页签/面板顺序为 create→extract→bridge→key→lens；`PANELS`/`TABS` 字符串同步；Lens 控件 id/属性/只读结果区存在；search 组 3 个、show 组 1 个；JS 中 `tab.lens` 中文/英文与实现片段；45 个 Lens i18n 键各在 zh+en 出现恰好 2 次；无内联 `<style>`/`style=`/`on*=`，仅一个本地 `<script src="/app.js">`；CSS 结果区样式与最小高度。 |

实际命令结果：

| 命令 | 结果 |
|---|---|
| `node --check cmd\ctzip\gui_assets\app.js` | 通过（Node v22.17.1，无输出错误） |
| `go test -mod=vendor ./... -count=1` | **全部通过**：`argoseal` 15.790s、`argoseal/cmd/argoseal` 4.495s、`argoseal/cmd/ctzip` 19.115s、`internal/cantong` 14.361s、`internal/privatefs` 0.026s；其余包无测试文件。退出码 0。 |
| `go vet -mod=vendor ./...` | 通过，无输出，退出码 0 |
| `go test -mod=vendor ./cmd/ctzip -run 'TestGUI' -count=1 -v` | 原有 6 个 GUI 测试 + 新增 5 个 Lens 测试全部通过（当时 `cmd/ctzip` 用约 2.4s 完成该子集） |
| `go test -mod=vendor ./cmd/ctzip -run 'TestGUI(Lens\|Capped)' -count=1 -v` | 5 个新测试全部通过（约 1.08s；E2E 约 0.99s） |

说明：运行上述全量测试时，工作区中并行的 Lens 工作已经更新了 `lens.go`/`main.go`/`lens_test.go`（`ctzip 0.6.0-lens`，新增 `--queries-file` 等）；本浏览器实现只依赖稳定的 `lens --vault --passphrase-file --query/--list/--show --max-hits … -- ARCHIVE` 接口，测试是在该集成状态下通过的。首次 `go test` 曾遇到并行 `lens_test.go` 暂时缺 `regexp` import 的编译错误，未修改该文件，等待其修复后复跑全部通过。

已尝试但未完成：启动真实浏览器做点击/截图冒烟。本子代理在沙箱内用 `ctzip.exe gui --no-open` 启动实际服务成功并拿到会话 URL，但 Chrome headless 因沙箱拒绝 crashpad/mojo（`OpenProcess`/`platform_channel` 拒绝访问）无法启动，未取得真实浏览器截图；因此界面验证依据上述静态资源断言、`node --check` 和 Go HTTP 端到端测试，**未声称在真实浏览器中逐控件操作过**。浏览器人工冒烟可由 lead 按 `go build -mod=vendor -o … ./cmd/ctzip` 后用打印的带 token 地址打开第 5 页签完成。

## 8. 限制与未完成

- 浏览器版只暴露三种模式必需字段。未暴露的高级 Lens 选项：`--json`、`--queries-file`、`--extensions`/`--ext`、`--all-text`、`--encoding`、`--max-line-bytes`、`--max-show-bytes`、`--max-output`。所以浏览器版检索使用 Lens 默认文本扩展名集合（扩展名被 `.bin` 等过滤，`--show` 目标也须通过 Lens 文本判断）与默认编码/行上限。这些仍可在 CLI 使用。
- 没有取消运行、分页、下一段结果、保存/导出按钮；一次操作只能等待完成或浏览器断开（handler 仍由 `opMu` 串行）。大结果仅保留显示上限内的前缀；底层完整结果的内存不受 4 MiB 显示上限约束。
- `max_hits` 仅 search 接受；list/show 发送非默认值会被 400 拒绝（与 native GUI“禁用字段不发送”的等价结果一致；直接 API 调用需省略或给零值）。`regex`/`case_sensitive` 在非 search 只能为 `false`/省略。
- 未改 `main.go` 中 `gui` 的帮助文字（仍有另一 agent 负责的 help/version 变更）；若其中仍只列四个旧 action，需由 lead 在整合时更新。本文件不修改 README/ROADMAP/GUI.md/LENS*.md。
- 真实浏览器点击、跨浏览器（Firefox/Safari/移动端）手测、真实屏幕截图未完成（原因见 §7）。
