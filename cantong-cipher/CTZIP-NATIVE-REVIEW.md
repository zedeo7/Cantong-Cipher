# CTZIP 原生 Windows 桌面版（P3 `0.4.0-native`）独立复核报告

> 复核日期：2026-12-26（Asia/Shanghai）。复核者：`ctzip-verify`，未参与实现；**不是外部安全审计**。
> 对象（0.4.0-native 历史快照）：[DESKTOP.md](DESKTOP.md)、`argoseal/cmd/ctzip/native_{windows,logic,i18n}.go` / `native_logic_test.go`、资源与依赖，以及 **`CTZIP.exe` SHA-256 `ae2d6ab3ecfe147f9e330183ed665282701da2c2662e2da6c966035b4c05d151`**、Windows CLI `ctzip-windows-amd64.exe` SHA-256 `e807841c04f4a97d2242da23444b6c0146296aa9f5836743673c3ed4180866fa`、[发行 ZIP（历史 tag `ctzip-0.4.0-signed`，主分支已更新为 0.5.0）](https://github.com/zedeo7/Cantong-Cipher/blob/ctzip-0.4.0-signed/cantong-cipher/release/CTZIP-0.4.0-windows-x64.zip) SHA-256 `6ee3fc53888d7a443e0cf51d20713cd6f14a23f587a69b907121283064f8de99`。
> 仅写本报告与 [ctzip-native-review-scripts](design/ctzip-native-review-scripts/) 下的探针/日志/自有重建；未改生产代码、文档、旧报告、发行包或缓存。根目录无 `.git`，结论绑定此快照与哈希。

## 0. 结论

**判级：无 Blocker、无 High、无 Medium；两个 Low（重建 CLI 的 build-id 漂移、真实窗口覆盖由 lead 补足的流程限制）。旧 `%TEMP%\\ctzip-desktop-*` 浏览器壳根因已在代码/入口层面消除，可作为内部/实验性原生桌面版推送。**

- **主结论：GO（内部/实验发行）**。新桌面入口是单进程 Walk/Win32 原生 GUI，不创建浏览器/WebView2/HTTP server/临时 profile；旧 desktop*.go 全部不在源码目录，原生文件无 network/os/exec/temp 调用；打包、版本、资源、ZIP 校验和及无 tag/tag 测试均通过。本次没有发现需要阻断推送的问题。
- **低风险/复现差异**：桌面 exe 从当前源码重建与发布 **逐字节相同**；Windows CLI 当前重建与发布 exe 的代码/数据字节完全相同，但 **40 字节 `.note.go.buildid` 不同**（发布 `e807841c…66fa`，当前重建 `5c5a9f2d…2697`），导致整体 SHA 不同。最可能原因是发布 CLI 构建后仅改了 `main_cli.go` 注释；不影响功能、版本或 manifest 校验，但不能把“所有 CLI 当前可逐字节复现”作为已满足事实。记 **L-1 Low**，建议用最终源码重发 CLI/更新清单或说明差异。
- **真实窗口限制**：子会话 `cua.getCapabilities()` 可用（Windows，accessibility/screenRecording true，session 未锁），但按规则调用 `cua.getApp` 打开自有 `rebuilt-CTZIP.exe` 时返回 **`APP_APPROVAL_UNAVAILABLE`（delegated task 不能在子会话批准）**。按系统要求没有用 shell/脚本绕过 CUA 启动 GUI，也没有操作别人的窗口。**本子复核未独立做真实窗口交互；lead 已在 root 会话负责真实窗口验证并转告结论**，实现记录也提供了真实窗口 CUA 操作/截图证据。因此最终报告应保留“子会话 CUA 审批不可用、真实窗口检测由 lead 完成”的覆盖限制；本报告不把静态/测试写成自己做过 GUI 点击。

## 1. 浏览器壳移除与根因

### 1.1 旧实现/入口确已删除

- `argoseal/cmd/ctzip/desktop.go`、`desktop_windows.go`、`desktop_test.go`、`desktop_windows_test.go` 均不存在（目录查询无 `desktop*`）；`ctzip_desktop` 的唯一 `main()` 来自 `native_windows.go:1-22`。`main_cli.go` 仍以 `//go:build !ctzip_desktop` 提供 CLI `main`；`main.go` 只保留版本变更，CLI 公共逻辑未被替换。不存在旧/新桌面由同一 build tag 提供两个 main 的冲突。
- `native_windows.go:1-20` 仅导入 bytes/fmt/os/path/filepath/strings + Walk/declarative/win；`native_logic.go` 仅标准纯逻辑包；`native_i18n.go` 为静态字典。三文件未导入 `net`/`net/http`/`os/exec`/`syscall`，没有 `exec.Command`、`net.Listen`、`http.Server`、`os.MkdirTemp`、`ctzip-desktop-`、`--app=`、`--user-data-dir=`、WebView2、Edge/Chrome、Job Object 调用。`main` → `runNativeProcess` → `runNativeUI`，操作 goroutine 只调用 `run(args,...)`（`native_windows.go:589-603`），没有子进程。
- 最终 `CTZIP.exe` 字节扫描：`--app=`、`--user-data-dir=`、`ctzip-desktop-`、`msedge.exe`、`chrome.exe`、`WebView2` 均 **不存在**。`FileProtocolHandler` 字符串仍存在，来自共享包内的 **CLI `ctzip gui` 浏览器模式** `gui.go:55-68`（保留给 UOS/Linux 可选使用），不在原生入口调用链上；原生构造的 actions 只有 `pack`、`extract`、`export_portable`、`unlock`（`native_logic.go:134-235`）。因 CLI 的 `execute` 仍包含显式 `gui` 分支，共享二进制/Go 包仍链接 GUI 代码和嵌入资源是预期，不应误称“二进制无 web 字节”或把显式 `ctzip gui` 的行为算作原生桌面浏览器壳。
- 旧失败 `%TEMP%\\ctzip-desktop-...: Access is denied` 由旧桌面 `os.MkdirTemp("", "ctzip-desktop-*")` 产生；当前原生代码没有该调用，也没有浏览器 `--user-data-dir`、profile、Job 或 fallback。归档操作自身的 staging 仍按设计在输出父目录；本次原生源码没有额外 TEMP/APPDATA/INI/注册表写入，`--lang` 初值/输入字段均不持久化（文档 §5、§10）。`ctzip gui`/GUI.md 仍在 CLI 中，未被原生桌面替换或删除。
- 安装/旧目录中的旧 0.3.0 exe 不会被本补丁自动卸载/删除（没有安装器/单实例）；发布树只保留新 ZIP。若用户手里仍保留旧 0.3.0 exe，它自身仍可能报旧错；功能修复适用于本 0.4.0 单 exe。DESKTOP 已说明便携式发布、无安装器。

## 2. 原生 UI 安全审阅

### 2.1 Key 生命周期、确认、复制、清理

- `nativeKeyState`（`native_logic.go:293-313`）保存 value+单调 epoch。`startUnlock` 总是先 `clearKey()` 再检查 busy/校验；reveal 在构造参数后弹 `MsgBoxYesNo|MsgBoxDefButton2`（`native_windows.go:674-698`），默认按钮是 **No**，仅 `DlgCmdYes` 才调用 `beginAction`。
- 操作开始时把当时 epoch 传入；goroutine 完成后 `Synchronize` 回 UI 线程 `finishAction`（`:596-616`）。只有 `action=unlock && res.OK && res.Revealed` 且 `Accept(epoch, key, reveal, onKeyTab)` 全部满足才写入只读 key 控件；Accept 要求 reveal、当前 Key Tab、epoch 未变、严格 64 小写 hex。否则 `keyEdit.SetText("")`，显示“密钥结果已丢弃”。切换 Tab、编辑四个 Key 路径、再次验证/显示、Clear/hide 都清值并递增 epoch（`:417-421,589,674-709`）。Backend 结果迟到/竞态不能重新弹出旧 key。
- `nativeBuildResult`（`native_logic.go:254-291`）成功 reveal 时仅从 stdout 取 key（先 TrimSpace，再严格正则）；合法时只放专用 `res.Key`，`res.Output=guiCombineOutput("", stderr)`，绝不包含 stdout。验证模式输出正常摘要；reveal 若成功但格式异常，转 `OK=false, Code=8, ErrorKey=err.key.format`，Message/Output 为空，不回显异常 stdout；非零退出只取 stderr 文本（失败不输出 key）。`renderStatus`（`native_windows.go:513-557`）不读取 `res.Key`；Key 不进入状态、结果框、窗口标题、错误对话框或日志。静态 grep native 文件无 `log.`/`fmt.Print`/文件 key 写入。
- 清晰的操作：`keyCopy` 只有显式点击 `copyKey()` 才调用 `walk.Clipboard().SetText(u.keyState.value)`（`:711-721`）；不在 reveal 后自动复制。**Clear/hide 清空 UI/状态引用但不会清空系统剪贴板**；文档 §6 明确说明，且复制后提示剪贴板由 OS/其他应用共享。切 Tab/编辑/窗口关闭同样不清剪贴板，这是明确限制而非未披露。
- 密码文件只输入路径：字段都是 LineEdit，传给 CLI 的只有 `--passphrase-file=<path>`/`--password-file=<path>`；Go code 不读取/记录其内容，文件内容由现有后端处理。UI 输入框就是路径字段，不把口令存到标题/文件/注册表。错误仅显示后端已消毒诊断或固定 i18n，不含口令。
- 内存/GC 不可可靠擦除、stdout 局部字符串、剪贴板外部残留均已在 DESKTOP.md §6/§10 披露；没有把应用层清理宣传成内存取证级擦除。

### 2.2 busy、线程、关闭与错误映射

- `beginAction` 在 UI 线程检查 `u.busy`，立即 `setBusy(true)` 禁用所有浏览/清空/运行按钮及 keyCopy，只有语言按钮和 Key 页的“清空/隐藏”始终可用（`:564-581,589-603,404-412`）。goroutine 只读本次捕获的 argv/out/ctkey/epoch、写局部 bytes.Buffer 并调用 `run`，最终通过 `mw.Synchronize` 回 UI 线程；UI 控件/状态只由 UI 线程更新，未发现 goroutine 直接改 widget 或双重并发 `run()`。
- 字段在 busy 时仍可编辑（文档 §10 明示），但不影响已构造 argv；结果使用捕获的 out/ctkey，写回不会误报新编辑路径。`busy` 为 true 时所有入口再次检查并显示“已有操作正在运行”。`mw.Closing` 取消 busy 关闭并弹原生提示（`:422-427`）；非 busy 普通关闭直接退出，无残留后台 server/profile（本来也无）。
- 退出码 `run()` 返回原码；`nativeBuildResult` 非零保留 `Code`（仅无诊断时设 ErrorKey），render 以 `failure code N` 显示；无诊断文案本地化，正常成功仅 `OK=true` 时。未发现把失败吞成成功。工具错误/校验错误为固定本地化消息。
- Walk 旧版（2021）的 Win32 控件、文件对话框/剪贴板是系统依赖，未做线程消毒/反汇编证明；但代码遵循 Walk UI 线程/Synchronize 模型，测试真实 run 通过。

### 2.3 原生文件对话框

- `browseDir`/`browseNewOutputDir` 只选目录，`browseOpen`/`browseSave`/`addPublicKeys` 仅将 `FilePath(s)` 设回对应输入框；没有执行选中文件、没有浏览器/HTML。Filter 由 `nativeFileFilter(lang,kind)` 生成（`native_logic.go:342-395`）：archive/ctar/zip/ctkey/key 及“所有文件”，中英标题、大小写不敏感后缀补全（ctar 补 `.ctar`、其它补 `.portable.zip`，已有 `.zip` 保留）。
- 取消对话框不改字段；对话框错误状态 + MsgBox 显示 `err.Error()`（路径信息可含，无 key/口令内容）。`browseNewOutputDir` 选父目录后产生不存在的 `ctzip-output-N`，仍由 run 的 no-overwrite 最终保证。`nativeInitialDir` 只是定位方便，用户仍可输入任意本机可访问路径，原生 GUI 不是沙箱。
- 未被真实点击的对话框/确认框/复制/操作中关闭保护不在本子会话做过 GUI 操作；由纯逻辑测试/真实 `run` E2E/lead 根会话/代码审阅覆盖，DESKTOP 已如实列出。

## 3. 功能映射与输入安全

`native_logic.go` 为所有 argv 的单一纯逻辑来源；不拼接命令行字符串，所有路径都是一个 argv 元素；目录放在 `--` 后，其他字段用 `--flag=value`，空格/引号/前导 `--` 不被 shell/flag parser 重新解释。无 shell。

| 工作区 | 实际构造 | 核对结果 |
|---|---|---|
| pack | `pack`+每行 `--to=path`+`--output=out`+`--profile=fast/balanced/max`+`--`+源目录 | 多收件人按 CR/LF/CRLF、TrimSpace、去空行；上限 256；默认 index 非 0/2 → balanced；要求源/输出、`.ctar` 大小写不敏感、至少一公钥；与 CLI 原 `pack` 参数一致。 |
| extract | `extract --input=archive --output=out`+可选 `--vault` / `--passphrase-file` / `--password-file` / `--max-output` | `.ctar`/`.CTAR` 要求 Vault+口令文件；其它扩展名若填 Vault 仍要求口令文件；归档/输出必填。非 `.ctar` 第三方加密 ZIP/7z/RAR 可用 password_file；ctar 不支持 password-file 的规则仍由 CLI 拒绝。不会在缺 Vault 时打开终端（CLI 直接返回用法错误）。 |
| export_portable | `export-portable`+可选 `--input=ctar`+`--output=out.zip`+每行 `--to`+ctar 模式 `--vault`/`--passphrase-file`；目录模式 `--`+源 | **两种模式都至少要求一个 `--to`**。核对当前 CLI `loadBridgeRecipients` 仍要求至少一个，与旧 GUI 一致；ctar 模式另要求输入/Vault/口令；目录模式不把隐藏 Vault 字段送入 argv；输出 `.zip` 大小写不敏感。 |
| unlock | `key-unlock --input=ctkey --vault=vault`+可选 `--portable=zip`+`--passphrase-file=pass`+`--reveal` 或 `--verify-only` | ctkey/vault/passphrase 必填；verify 与 reveal 始终二选一；portable 可选。仅 reveal 成功走 key 专用状态。 |

- 保存输出已存在由后端 `run`/`NoReplace` 拒绝，原生不清空/覆盖。多公钥“添加”按钮追加到已有多行文本，不覆盖；`nativeRecipients` 每行一个，与原 GUI 字段语义一致。自由输入路径不会经过 shell，因此空格/引号不是命令注入；非法路径/不存在文件由 CLI 的普通 I/O/参数错误返回并显示。
- 测试 `TestNativeWorkflowEndToEnd` 经真实 `run()` 跑通 pack→extract→目录 export→verify→reveal；`TestNativePackArgs/ExtractArgs/BridgeArgs/UnlockArgs` 覆盖字段映射/校验；`TestNativeBuildResultKeyHandling`/`TestNativeKeyStateClearing` 覆盖 key；`TestNativeEnsureExtensions`、字典等。没有发现路径注入或 secret 回显路径。

## 4. 双语与截图静态检查

- 已打开检查 [native-zh.png](screenshots/native-zh.png)（1040×867）与 [native-en.png](screenshots/native-en.png)：中文默认首屏与英文首屏均清晰可读；标题栏、4 个 Tab、说明框、Source/Recipient/Output 标签、浏览/添加/创建/清空按钮、压缩配置、状态、结果框、三条页脚在英文截图中均已切换为英文（仅品牌/格式 `.ctar/.zip/WinRAR/CTZIP` 与标准术语保留）；中文截图对应完整中文。未见控件重叠、裁切、水平滚动/文字越界；底部页脚三行完整，按钮/组合框对齐，右上语言按钮可辨。注释：截图只展示首屏，其余三个 Tab/模态框/状态样式未被截图逐页证明。
- `native_i18n.go` 字典由 `nativeStrings` 提供 `nativeStringMap`；`native_logic_test.go::TestNativeDictionariesCompleteAndBilingual` 核实中英键集合一致、非空、关键安全/按钮/确认文案与 `&` 转义。真实截图支持“全部首屏可见文字切换”。状态 `renderStatus` 按当前 `u.lang` 重新生成 ready/working/cleared/success/failure/info/detail 前缀；英文模式下后端原始中文诊断保留（文档 §10 明示），并非所有字符都本地化。
- 语言切换 `applyLanguage` 更新窗口标题/绑定 Label/Button、Tab title（`&` 转义）、ComboBox 可见项、Bridge 模式显示、状态与页脚，保留当前输入/当前 Tab/选择索引；不持久化（native 不写 INI/注册表/APPDATA）。截图和静态实现无矛盾，实际动态切换由 lead CUA 记录/实现测试证据补充。

## 5. 构建、资源、依赖与发行包

### 5.1 自动化与构建

环境 Go 1.27.5（`_go-toolchain/go/bin/go.exe`）、工作区 `_gopath-native`/`_gomodcache-native`/`_gocache-native`、TEMP/TMP 在 `design/ctzip-native-review-scripts/tmp`，`-mod=vendor`、`GOPROXY=off`、`CGO_ENABLED=0`。日志在 `ctzip-native-review-scripts/`。

| 命令 | 结果 |
|---|---|
| `go test -mod=vendor -count=1 ./...`（无 tag） | **exit 0**；argoseal、cmd/argoseal、cmd/ctzip、internal/cantong、internal/privatefs 均 ok；[go-test-all.log](design/ctzip-native-review-scripts/go-test-all.log) |
| `go vet -mod=vendor ./...` | **exit 0** 无诊断；[go-vet.log](design/ctzip-native-review-scripts/go-vet.log) |
| `go test -mod=vendor -tags ctzip_desktop -count=1 ./cmd/ctzip` | **exit 0**，含 P0/GUI/原生回归；[go-test-tagged.log](design/ctzip-native-review-scripts/go-test-tagged.log) |
| `go vet -mod=vendor -tags ctzip_desktop ./cmd/ctzip` | **exit 0**；[go-vet-tagged.log](design/ctzip-native-review-scripts/go-vet-tagged.log) |
| tagged `-run 'TestNative\\|TestParseNative' -v` | **exit 0**；新 10 个原生顶层测试 + 原 `TestNativePackUnpackExtractCompatibility` PASS；[go-test-native-focused.log](design/ctzip-native-review-scripts/go-test-native-focused.log) |
| 当前源码重建桌面 exe | **exit 0**；SHA-256 `ae2d6ab3…d151`，与发布 **逐字节一致**；自有 `rebuilt-CTZIP.exe`，同 `bin\CTZIP.exe` |
| 当前源码重建 Windows CLI | exit 0；与发布 `e807841c…66fa` 比较只差 40 B `.note.go.buildid`，重建字节哈希 `5c5a9f2d…2697`；见 L-1，不是功能失败 |
| `bin/SHA256SUMS-ctzip.txt` 六项重算 | **6/6 匹配**（含 `CTZIP.exe` 与 5 个 CLI 产物）；CLI `--version` = `ctzip 0.4.0-native`，桌面由同一版本常量 |

`go mod tidy -diff` / `go mod verify` 在本子会话的 native 模块缓存下因部分 module cache 未填充、`GOPROXY=off` 返回 lookup disabled（环境原因，非测试失败）；本轮完整 `-mod=vendor` test/vet 与构建均通过，未把该尝试当作成功或隐藏为“全部依赖校验通过”。DESKTOP/实现方已记录其 tidy/vendor 成功，vendor Walk/win/govaluate 实际可用于构建。未做外部 CVE/许可证审计。

### 5.2 PE、Manifest、图标

自写 [probe_pe_release.py](design/ctzip-native-review-scripts/probe_pe_release.py)（只读解析 DOS/PE/COFF/可选头/资源/ZIP；[结果](design/ctzip-native-review-scripts/probe_pe_release_results.json)）：

- `CTZIP.exe`：AMD64 `0x8664`, PE32+, **Subsystem 2 (WINDOWS_GUI)**，14,915,072 B；CLI：PE32+, **Subsystem 3 (WINDOWS_CUI)**，10,500,608 B。二者 `.rsrc` 非空，顶层资源 ID `3 (RT_ICON)`、`14 (RT_GROUP_ICON)`、`24 (RT_MANIFEST)`。
- 两 exe 字节中存在 `PerMonitorV2`、`asInvoker`、`longPathAware`、`Microsoft.Windows.Common-Controls`、`6.0.0.0`、`6595b64144ccf1df`。源 manifest 的 Common Controls v6 依赖已进最终 exe，不是仅文档；仍 asInvoker（无管理员要求）。源图标/资源哈希与 DESKTOP §7 一致；图标可执行资源仍与源 `.ico` 的六帧 PNG 载荷一一匹配（上轮方法，本轮资源存在/顶层 ID 实测；最终系统图标外观未再另拍）。
- 无外部新依赖用于图标生成；Walk/win/govaluate 已 vendor（`go.mod` lxn/walk、lxn/win 直接）。图标复用既有 CTZIP 自有图标，不是无关资源。

### 5.3 发行 ZIP

- `release/CTZIP-0.4.0-windows-x64.zip` 存在，大小 **10,063,377 B**，SHA-256 **`6ee3fc53888d7a443e0cf51d20713cd6f14a23f587a69b907121283064f8de99`** 与 DESKTOP 一致；`testzip()` 无坏成员、无重复/绝对/遍历路径。成员恰为 `CTZIP.exe`、`cli/ctzip.exe`、`QUICKSTART.txt`、`LICENSE`、`SHA256SUMS.txt`，没有 key/profile/日志/临时目录成员。
- 包内 `CTZIP.exe` 与 `bin/CTZIP.exe` 逐字节一致；`cli/ctzip.exe` 与 `bin/ctzip-windows-amd64.exe` 一致；内层 SHA256SUMS 四条与包内 bytes 全部一致（desktop ae2d…、CLI e807…、QUICKSTART 6f45…、LICENSE cfc7…）。发行包内部自洽。
- 旧 `release/CTZIP-0.3.0-windows-x64.zip` **已不存在**；`release/` 仅 `CTZIP-0.4.0-windows-x64.zip`。旧 desktop 源码不在 `cmd/ctzip`；原生 exe 不含旧 `--user-data-dir=`, `--app=`, `ctzip-desktop-`, Edge/Chrome/WebView2 标记。`FileProtocolHandler` 仍因共享 CLI `gui` 模式链接，已在 §1 说明。没有发现自有探针/重建/临时文件进入 release/bin 或包内（探针/重建都在 review-scripts 自有目录，未改发行）。

## 6. 覆盖限制与发布意见

**未由本子会话独立完成 / 应保留为验收项：**

- **真实窗口**：子会话 CUA `getApp` 需要审批，返回 `APP_APPROVAL_UNAVAILABLE`；未调用 `app.activate`/系统输入、未以 shell 绕过。按 lead 指示，真实启动、视觉/英文切换/关闭的窗口检测由 lead 在 root 会话完成并补入最终摘要/本报告引用；本子报告只看过实现方提供的真实截图（`native-zh.png`/`native-en.png`）并确认可读，未把它冒称自己的 GUI 实测。子会话也未用真实鼠标验证文件对话框、Yes/No 确认、剪贴板、busy 关闭保护、输入框键盘操作；这些由单元/E2E/代码审阅和 lead/人工验证覆盖。
- **运行期资源观测**：本子会话没有启动 exe，因此“运行时不打开端口/不写 TEMP”的结论来自代码、删除旧桌面文件和二进制标记审计；独立动态端口/文件监测留给 lead 真实窗口验证。没有实际观察到旧 `%TEMP%` 错误弹窗（旧代码已删）。
- **平台/审计**：未在 UOS/Linux 真机运行 `ctzip gui`；未做 Windows 高 DPI/高对比度/键盘全流程/32 位/arm64、签名/SmartScreen、fuzz/外部审计。Walk 为较旧第三方 GUI 依赖；未做其 CVE/供应链审计。DESKTOP 的未签名、无安装器、无语言持久化、无取消操作、无剪贴板自动清空、非沙箱等限制继续保留。
- **待 lead 根会话补充**：真实 `CTZIP.exe` 启动/窗口/中文截图/英语切换/关闭、进程退出与无遗留检查；这些是内部可推送门槛的最后人工证据，不是代码测试未过。

**最终意见：0 Blocker、0 High、0 Medium；L-1 是可由下一次打包消除的 CLI build-id 复现漂移，另一个 Low 是子会话真实 GUI 覆盖限制而非产品缺陷。旧浏览器/TEMP profile 根因已从原生入口移除，核心功能/安全/发行包核验通过；可作为内部/实验性 `0.4.0-native` 推送，待 lead 的真实窗口结果并入后完成验收记录。不得称生产级、已签名或已外部审计。**

---

## 7. 修复后 Addendum（2026-12-26，最终结论）

> 本节记录对上文 L-1 的修复后核对及 lead 在 root 会话完成的真实窗口证据；不追溯改写上文初次复核的记录。

### 7.1 L-1 已复核关闭：当前 CLI 与重建一致，发行包重封自洽

本次直接对当前工作树文件重算 SHA-256，并重跑只读 [probe_pe_release.py](design/ctzip-native-review-scripts/probe_pe_release.py)（本轮结果覆盖 [probe_pe_release_results.json](design/ctzip-native-review-scripts/probe_pe_release_results.json)，日志 [probe_pe_release_addendum.log](design/ctzip-native-review-scripts/probe_pe_release_addendum.log)）：

| 项目 | 当前核验结果 |
|---|---|
| `bin/CTZIP.exe` | SHA-256 **`ae2d6ab3ecfe147f9e330183ed665282701da2c2662e2da6c966035b4c05d151`**，桌面 exe 未变，仍等于“当前源码重建/发布”三方的 ae2d…（见上文章节） |
| `bin/ctzip-windows-amd64.exe` | SHA-256 **`5c5a9f2d1fdbb7aff939cb76b9bd73558329d9c351f74f75eda19b72e7d72697`**；与本次上节用当前最终源码重建的 CLI **完全一致**（此前 40 B `.note.go.buildid` 漂移已消除），`--version` = `ctzip 0.4.0-native` |
| `release/CTZIP-0.4.0-windows-x64.zip` | 当前大小 **10,063,379 B**，SHA-256 **`cda843a1816b5ec067b090cbaa5f86f23dda409f729c41b5b9bd91f35ab31707`**；`testzip()` 无坏成员、无重复、无越界路径，成员仍恰为 `CTZIP.exe`、`cli/ctzip.exe`、`QUICKSTART.txt`、`LICENSE`、`SHA256SUMS.txt` |
| 包内/包外一致性 | `cli/ctzip.exe` 与当前 `bin/ctzip-windows-amd64.exe` 逐字节一致（5c5a…）；`CTZIP.exe` 与 ae2d… 一致；`SHA256SUMS.txt` 的四个成员哈希逐项与实际字节一致；`bin/SHA256SUMS-ctzip.txt` 六项重算全部匹配（桌面不变；Windows CLI 新哈希；四个 Linux 产物已随最终源码重建/清单更新，仅核哈希未运行） |
| 旧产物 | `release/` 仍仅 `CTZIP-0.4.0-windows-x64.zip`，0.3.0 旧包仍不存在；源码/探针/临时文件未进 ZIP；包成员/哈希如上，未发现敏感文件成员 |

**L-1 关闭。** Lead 报告的二次复现全部 MATCH 与本子复核独立重算一致。初次报告中的旧 CLI 哈希/旧 ZIP 哈希/大小是历史快照，不再代表当前发行物；以本节当前文件结果为准。其他安全/行为结论未因本次 CLI build-id 重建改变；桌面 exe 字节不变。子会话 CUA 覆盖限制仍为流程事实，但由 7.2 的 root 会话证据补足。

### 7.2 Lead root 会话真实窗口复核证据

Lead 在 root 会话使用 CUA 启动当前 `cantong-cipher/bin/CTZIP.exe` 并报告：

- 得到 **1026×860 原生窗口**，标题 **`CTZIP — 本地加密归档`**；UIA 树含 **4 个原生 Tab**以及 `Edit`、`Document`、`ComboBox`、`Button`（可访问性名称/PushButton）、`ProgressBar` 原生控件，无浏览器/Web 文档控件。
- 调用 `English` 按钮后，窗口标题变为 **`CTZIP — Local encrypted archives`**；全部可见静态文案、Tab、按钮、ComboBox 文本切换为英文，**已输入字段值保持**。与实现方提供的 [native-en.png](screenshots/native-en.png) 及本报告 §4 的截图静态核对一致。
- 随后通过标题栏关闭窗口；窗口列表为空，**无残留 CTZIP 进程**。运行期间报告无浏览器/HTTP 活动，与该二进制入口/源码审阅（§1）一致。

这份结果是 **lead root 会话对最终发布的真实 exe 的窗口级复核**，不是本子复核者独立执行；本子会话的 `APP_APPROVAL_UNAVAILABLE` 限制仍如实保留。真实窗口观测覆盖了启动、原生控件/可视渲染、中英切换保留输入、正常关闭及无残留进程；**未逐项人工点击验证**原生打开/保存/多选文件对话框、Key reveal 的 Yes/No 确认、复制到剪贴板/剪贴板不清空、长操作时关闭保护、实际表单全流程。这些仍由纯逻辑/真实 `run` E2E 测试、代码审阅及 DESKTOP 的实现记录覆盖；不把它们写成已由真实窗口全部人工验收。也未做 UOS/Linux 真机、签名/安装器、外部审计/新依赖 CVE 审核。

### 7.3 最终更新结论

**L-1 已修复并关闭；仅剩原 Low-2（子会话 CUA 审批不可用的覆盖限制，属于流程说明，不是产品缺陷）。最终判级：0 Blocker、0 High、0 Medium、0 未关闭产品安全 Low。**

**最终意见：当前 `CTZIP.exe`（ae2d…）、当前 Windows CLI（5c5a…）与重封发行 ZIP（cda843…）内部一致、可从当前最终源码复现；旧浏览器/TEMP profile 壳已移除，核心测试/资源/发行包通过，并由 lead root 真实窗口验证补足启动、英文切换、正常关闭与无残留。可作为内部/实验性 `0.4.0-native` Windows 原生桌面发行版推送。** 不得宣称生产级、已签名、已做完整人工点击验收或外部安全审计；UOS/Linux 的 `ctzip gui`、真实对话框/确认/剪贴板/长操作关闭及后续 Walk 依赖审计仍是发布后的验收/改进项。
