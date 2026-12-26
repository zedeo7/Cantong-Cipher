# CTZIP Lens 原生 Windows GUI（第 5 个页签：文献检索 / Literature search）

本轮只改原生 Win32/Walk 桌面前端与测试，**没有**改 `cmd/ctzip/main.go`、Lens 后端（`lens*.go`）、命令行语义、加密/CLI 行为、vendor 或 README/ROADMAP/DESIGN 文档。

## 1. 用户能看到什么

`CTZIP.exe`（`-tags ctzip_desktop`）的 `TabWidget` 新增第 5 页：

| 顺序 | 中文标题 | English |
|---|---|---|
| 1 | 安全归档 | Secure archive |
| 2 | 打开与解压 | Open & Extract |
| 3 | WinRAR 便携导出 | WinRAR bridge |
| 4 | Bridge Key / 兼容口令 | Bridge Key / passphrase |
| **5** | **文献检索** | **Literature search** |

新增页签只提供“通过 Vault 直接读取/检索 `.ctar` 中纯文本”的入口，不提供解压目录、不写任何输出文件。原有四页的控件、语义、布局结构均未改动；`tab.lens` 也加入 `applyLanguage` 的页签标题列表。

真实截图：`screenshots/native-lens-zh.png`（由 root lead 用 CUA 打开 CTZIP 0.6.0-lens、选择第 5 页签后，经 Windows PrintWindow 捕获的窗口自身画面；不是 mockup）。

窗口从 `1040×820`（最小 `900×700`）微调为 **`1060×900`（最小 `940×820`）**，给第 5 页的只读结果框留出高度；2560×1440 的构建机屏幕上仍居中显示。

### 页签布局（自上而下）

1. 简介只读框（`lens.intro`，40 px）
2. 使用说明只读框（`lens.help`，40 px）
3. `.ctar` 归档文件：路径 `LineEdit` + “浏览…”（`browseOpen(..., "ctar", ...)`，打开文件对话框）
4. Vault 文件：路径 `LineEdit` + “浏览…”（`"all"`）
5. Vault 口令文件：路径 `LineEdit` + “浏览…”（`"all"`，**只输入文件路径**，不显示密钥文本）
6. 模式行：`ComboBox`（全文检索 / 列出文本文件 / 读取文本文件）+ 两个复选框（正则表达式、区分大小写）
7. 查询文本：`LineEdit`
8. 文本路径（如 `docs/notes.txt`）：`LineEdit`
9. 最大命中数：`LineEdit`，默认文本 `1000`
10. 按钮行：“检索 / 执行”（`lens.run`）+ “清空”（`common.clear`）
11. **只读多行结果框** `lensResult`：`TextEdit{ReadOnly:true, VScroll:true, StretchFactor:1, MinSize:{Height:110}}`，随窗口高度伸缩并带垂直滚动条

共享的底部状态 `Label`、进度条（busy 时 marquee）、全局只读摘要框与页脚版本字符串（`footer.versionFmt` + `ctzipVersion`）保持原样，版本号不手改。

## 2. 模式、启用规则与参数映射

| ComboBox 索引 | 标签（zh / en） | 传给 `run()` 的参数（在 `--vault=… --passphrase-file=…` 之后） |
|---|---|---|
| 0（默认） | 全文检索 / Full-text search | `--query=<原文>`，按需 `--regex`、`--case-sensitive`、`--max-hits=<N>` |
| 1 | 列出文本文件 / List text files | `--list` |
| 2 | 读取文本文件 / Read a text file | `--show=<归档内路径>` |

所有模式的共同参数：

```
lens --vault=<Vault 路径> --passphrase-file=<口令文件路径> <模式参数…> -- <归档路径>
```

* GUI 调用现有 `run(args, stdout, stderr)`，参数由 `nativeLensArgs(nativeLensForm)` 构造；没有任何任意 argv 输入框。
* 归档总是 `--` 之后的**唯一位置参数**（沿用 `pack` 的写法，防止以 `-` 开头的路径被当成选项）。
* 可能以 `-` 开头的值全部用 `=` 附着：`--query=--list` 仍只是查询文本，不会变成 `--list` 模式；`--show=-leading.txt`、带空格路径同理。
* **不相关参数绝不出现**：`--list` / `--show` 不发送 query、`--regex`、`--case-sensitive`、`--max-hits`；`--query` 不发送 `--show`；`--extensions`、`--json`、`--encoding`、`--all-text` 等未暴露选项不发送（使用 Lens 的默认文本扩展名与人类可读输出）。
* 模式切换**只改变启用状态，不清空输入或结果**：
  - Search：查询文本框、两个复选框、最大命中数可用；文本路径框禁用。
  - List：查询、两个复选框、最大命中数、文本路径全部禁用。
  - Read：文本路径框可用；查询、两个复选框、最大命中数禁用。
* 切换语言：页签标题、标签、复选框文字、ComboBox 三个模式标签、按钮文字即时重译；ComboBox 当前索引、所有字段与 `lensResult` 内容保持不变（保存的状态通过 `renderStatus` 重绘）。清空按钮（`clearLens`）才清空：六个输入框、最大命中数恢复 `1000`、两个复选框取消、模式回 Search、`lensResult` 清空、状态回 “已清空”。
* busy 期间 Run/清空/浏览按钮与既有按钮一起禁用；与其它页一致，关闭窗口会被 `dialog.busyClose` 阻止。

### 输入校验（`nativeLensArgs` 返回 i18n key，`onLensRun` 用现有 `validation()` 警告框并写入结果框）

| 条件 | key |
|---|---|
| 归档为空/全空白 | `err.lens.archive.required` |
| 归档（去首尾空白后，大小写不敏感）不以 `.ctar` 结尾 | `err.lens.archive.ext` |
| Vault 为空/全空白 | `err.lens.vault.required` |
| 口令文件为空/全空白 | `err.lens.pass.required` |
| Search 且查询为空/全空白（查询原文不 trim，照原样传） | `err.lens.query.required` |
| Search 且最大命中数非空且不是十进制整数，或不在 `0…1000000` | `err.lens.maxhits` |
| Read 且文本路径为空/全空白 | `err.lens.path.required` |
| 模式索引不是 0/1/2 | `err.lens.mode` |

最大命中数与 `ctzip lens` 语义一致：`0` = 不限制，最大 `1,000,000`；留空则不传 `--max-hits`（命令行默认 1000）。下面的 4 MiB 上限只限制**结果框中保留的 stdout 前缀**。底层 `ctzip lens` 仍会在内存中形成完整结果集，因此大 `--max-hits` 或 `0` 仍可能占用大量内存；GUI 没有对完整结果的聚合内存硬上限，建议使用适中的最大命中数。

## 3. 执行、结果与资源上限

`startLens(args)` 与其它页签一样在 goroutine 中调用进程内 `run()`，用 `mw.Synchronize` 回到 UI 线程，经 `finishAction(nativeActionLens, …)` 落地：

* **stdout 显示捕获上限 4 MiB**（`nativeLensOutputLimit = 4 << 20`），**stderr 上限 1 MiB**（`nativeLensErrorLimit = 1 << 20`）。这限制显示文本，底层 CLI/后端仍先生成完整结果集；完整结果自身的驻留内存由 `lens` 的命中数、行上限与列表规模决定，没有聚合硬上限。极端参数可能耗尽内存（OOM 不在退出码表内）。
* 上限由 `nativeCappedBuffer`（实现 `io.Writer`）保证：只保留前 N 字节，之后**计数并丢弃**；`Write` 永远返回 `len(p), nil`，所以 `run()/fmt.Fprint` 不会因截断看到 short write 而误报 I/O 失败。缓冲区大小由 `bytes.Buffer` 按写入量增长到不超过上限。
* 截断永远可见：成功和失败结果末尾追加本地化警告，包含保留上限与丢弃字节数（`lens.truncatedStdoutFmt` / `lens.truncatedStderrFmt`，字节数经 `nativeFormatByteCount` 显示为 B/KiB/MiB）。
* `nativeLensBuildResult`（纯函数、可测）：
  - 退出码 0：`OK=true`，结果框显示 stdout（去掉首尾空白）并在有 stderr 时追加（例如 Lens 的 “hits truncated” 提示）；两者都为空时显示本地化占位 `lens.empty`（`（没有文本输出）` / `(no text output)`）。
  - 非 0：`OK=false`，结果框显示 `lens.failureFmt`，即 **“执行失败（退出码 N）”/“Failed (exit code N)” + stderr 文本**；stderr 为空时用 `lens.noDiagFmt` 兜底；如有 stdout 也附上；截断警告照常追加。底部状态同时显示现有 `status.failedFmt`（含退出码）。
  - 成功时底部状态只显示 “完成 · 退出码 0”，结果正文只放在第 5 页的只读 `lensResult` 中，不在全局摘要框重复一份大文本。
* 运行开始时清空 `lensResult`（避免显示旧结果），完成后写入；运行期间界面由现有 busy 状态保护，不会并发跑第二次 Lens。
* 窗口创建后显式调用 `lensResult.SetMaxLength(nativeLensOutputLimit + nativeLensErrorLimit + 64<<10)`（`EM_SETLIMITTEXT`），保证 Win32 多行编辑框容得下最大捕获结果加警告。
* **Key/数据卫生**：口令只以“口令文件路径”进入 argv，GUI 不读取文件内容、不显示、不记录口令；结果只保存在窗口内只读 `TextEdit` 与 `nativeStatus`，不写日志、临时文件、配置或其它页签字段。查询只在回显结果/错误所需时留在内存，不持久化。结果文本会一直留在页签内，直到下一次 Lens 运行、Clear 或关闭窗口。没有引入剪贴板、复制或导出路径。
* Lens 只读归档；GUI 不创建输出文件。E2E 测试断言归档长度在检索前后不变。

## 4. 双语字典（`native_i18n.go`）

zh/en 两个 map 等键集合，新增 key 全部非空且关键可见标签两语言不同：

`tab.lens`、`dlg.lens.archive`、
`lens.intro`、`lens.help`、`lens.archive.label`、`lens.vault.label`、`lens.passphrase.label`、
`lens.mode.label`、`lens.mode.search`、`lens.mode.list`、`lens.mode.read`、
`lens.query.label`、`lens.path.label`、`lens.regex`、`lens.case`、`lens.maxhits.label`、
`lens.run`、`lens.empty`、`lens.failureFmt`、`lens.noDiagFmt`、
`lens.truncatedStdoutFmt`、`lens.truncatedStderrFmt`、
`err.lens.archive.required`、`err.lens.archive.ext`、`err.lens.vault.required`、`err.lens.pass.required`、
`err.lens.query.required`、`err.lens.path.required`、`err.lens.maxhits`、`err.lens.mode`。

页签标题继续经 `nativeEscapeMenuText` 处理 `&`（英文标题 “Literature search” 本身不含 `&`）；复用的模式标题/按钮标题未引入新的裸 `&`。

## 5. 改动文件

| 文件 | 内容 |
|---|---|
| `argoseal/cmd/ctzip/native_logic.go` | `nativeActionLens`、Lens 模式常量、`nativeLensForm`、`nativeLensArgs`、`nativeLensMaxHitsValid`、上限常量、`nativeCappedBuffer`、`nativeFormatByteCount`、`nativeLensTruncationNotice`、`nativeLensBuildResult` |
| `argoseal/cmd/ctzip/native_i18n.go` | 上述 zh/en 新字符串 |
| `argoseal/cmd/ctzip/native_windows.go` | 第 5 个 Tab 与控件、绑定、模式启用同步、busy 列表、`onLensRun` / `startLens` / `clearLens`、`finishAction` 的 Lens 分支、窗口尺寸、`applyLanguage` / `refreshCombos` |
| `argoseal/cmd/ctzip/native_logic_test.go` | 新增 Lens 测试（见下） |
| `cantong-cipher/LENS-GUI.md` | 本文件 |

未改：`cmd/ctzip/main.go`、Lens 后端（`lens*.go` 由 lens-core 提供）、`README.md`、`ROADMAP.md`、`DESIGN.md`、`DESKTOP.md`、vendor、资源文件与加密代码。

## 6. 测试

新增到 `native_logic_test.go`（不改任何既有测试断言）：

* `TestNativeLensDictionaryCoverage`：全部 Lens key 双语存在且非空，关键可见标签 zh≠en，帮助文案含“无需解压/without extracting”，格式串保留占位符。
* `TestNativeLensArgs`：Search（含 regex / case / max-hits）/ List / Read 的精确 argv；无关模式字段被忽略；`--query=--list` 不变成模式；`--show=-…` 安全；归档 `.CTAR` 大小写；`max-hits` 合法边界 `""、0、1、1000、1000000、0001`；全部校验 key（缺归档、非 ctar、缺 Vault、缺口令、空/空白查询、各种非法命中数、空/空白读取路径、未知/负模式）并断言校验失败时返回 `nil` argv。
* `TestNativeCappedBufferBounds`：超限只保留前缀、`Write` 返回完整长度、丢弃计数、大量写入后长度不变、恰好填满不算截断而下一次非空写入算截断、0 限额。
* `TestNativeLensBuildResult`：成功 stdout、stdout+stderr 诊断、空结果双语占位、失败必含退出码与 stderr、无 stderr 兜底、失败时 stdout 不会伪装成功、stdout/stderr 截断双语警告、4 MiB 前缀结果总长有界。
* `TestNativeLensWorkflowEndToEnd`：在正常无 tag 的 in-process `run()` 上使用与按钮相同的 `nativeLensArgs`：`pack` 一个含 `docs/notes.txt`、`docs/other.md` 与 `binary.bin` 的 `.ctar` → 全文检索命中两个文本且不列二进制 → 正则 `^second line` → 默认大小写不敏感命中 `ALPHA` → `CaseSensitive` 后无命中（空占位）→ `--list` 只列文本 → `--show=docs/notes.txt` 输出原文 → 不存在的文本目标失败并有诊断 → 错误口令文件：非 0 退出、**stdout 为空**、结果含退出码/stderr、口令内容与口令文件内容不出现在 argv/结果 → 归档字节长度不变。两条流都走 `nativeCappedBuffer` 与 `nativeLensBuildResult`。

构建/测试命令（在 `argoseal` 目录，使用共享的 Lens Go 环境变量）：

```powershell
$go = '..\_go-toolchain\go\bin\go.exe'
$env:GOPATH='..\_gopath-lens'; $env:GOMODCACHE='..\_gomodcache-lens'; $env:GOCACHE='..\_gocache-lens'
& $go test -mod=vendor ./... 
& $go test -mod=vendor -tags ctzip_desktop ./cmd/ctzip
& $go build -mod=vendor -tags ctzip_desktop -o ..\_tmp\lens-gui\ctzip.exe ./cmd/ctzip
```

### 实际结果（2026-12-26，与 lens-core 最终落盘的 `cmd/ctzip/lens.go` + `lens_test.go` 同包复跑）

| 命令 | 结果 |
|---|---|
| `go build -mod=vendor -tags ctzip_desktop -o ..\_tmp\lens-gui\ctzip.exe ./cmd/ctzip` | 成功（最终产物 22,036,480 字节，`_tmp\lens-gui\ctzip.exe`） |
| `go test -mod=vendor ./... -count=1` | 全部通过：`argoseal` 15.968s、`cmd/argoseal` 3.875s、`cmd/ctzip` 17.051s、`internal/cantong` 14.509s、`internal/privatefs` 0.032s；其余包无测试文件 |
| `go test -mod=vendor -tags ctzip_desktop ./... -count=1` | 全部通过：`argoseal` 16.157s、`cmd/argoseal` 4.863s、`cmd/ctzip` 16.731s、`internal/cantong` 14.811s、`internal/privatefs` 0.027s |
| `go vet -mod=vendor ./cmd/ctzip` | 通过，无输出 |
| `go test -mod=vendor ./cmd/ctzip -run TestNativeLens -count=1 -v` | 通过：`TestNativeLensDictionaryCoverage`、`TestNativeLensArgs`、`TestNativeLensBuildResult`、`TestNativeLensWorkflowEndToEnd`（0.61s） |

`TestNativeCappedBufferBounds` 由上面的全量 `cmd/ctzip` 测试执行并通过（函数名不含 `Lens`，故不在 `-run TestNativeLens` 的子集里）。E2E 确认：全文检索/正则/大小写敏感/List/Read/不存在路径/错误口令全部按第 6 节预期；错误口令 stdout 为空、退出码非 0、结果框文本含退出码与 stderr；归档未被改动。

首次全量通过后，lens-core 仅追加了 UTF-8 截断不撕裂多字节的安全处理与测试（接口/语义未变）；上表是合入该最终版本后的复跑结果，最终 `ctzip.exe` 也是用该版本重建的。

## 7. 限制与未做

* GUI 只暴露任务书要求的字段与三种模式；`--json`、`--extensions`、`--all-text`、`--encoding`、`--max-line-bytes`、`--max-show-bytes`、`--max-output` 等高级 Lens 选项未暴露（CLI 仍可用）。因此 GUI 检索使用 Lens 默认文本扩展名集合；`--show` 的目标也须是 Lens 认可的文本扩展名且非二进制（由 CLI 判定并给出错误）。
* GUI 侧最大命中数范围 `0…1000000`（0 = 不限制）与 CLI 对齐；默认 1000。结果框最多显示 stdout 前 4 MiB、stderr 前 1 MiB，超出部分丢弃并在结果末尾显示本地化警告；不会自动分页或续读剩余输出。该显示截断不构成对底层完整结果内存的硬上限。
* 没有取消按钮；运行期间沿用现有 busy 交互（marquee 进度、禁止第二次运行和关闭窗口）。检索耗时取决于 Lens 后端对归档的认证/扫描。
* 子代理的 CUA 在 `cua.getApp` 返回 `APP_APPROVAL_UNAVAILABLE`（委派任务不能审批应用），`cua.listApps()` 也看不到 CTZIP 窗口，因此**本子代理没有生成真实窗口截图**；`screenshots/native-lens-zh.png` 未创建。窗口只做了编译、字典/参数/结果纯函数测试与进程内 E2E；真实窗口观感留给 root lead 在可审批的会话中用 `_tmp\lens-gui\ctzip.exe`（无参数打开，`--lang en` 可看英文首屏）实开并截图。
* Lens 后端（`cmd/ctzip/lens.go` 等）由 lens-core 落盘，不属于本文件改动范围；最终 E2E 结果在下节记录。
