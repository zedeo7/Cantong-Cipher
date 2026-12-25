# CTZIP Windows 桌面版（P2）独立复核报告

> 复核日期：2026-12-26（Asia/Shanghai）。复核者：`ctzip-verify`，未参与实现；**不是外部安全审计**。
> 对象：[DESKTOP.md](DESKTOP.md)、`argoseal/cmd/ctzip` 桌面入口/资源/测试、**`CTZIP.exe` SHA-256 `2ff4defe2c17c0237eec3f8c01784e43eeae8cd449189590a876d0e6d980303d`**、Windows CLI `ctzip-windows-amd64.exe` SHA-256 `3f5bf95ff2b114f7f4aedc9de7838891de107ea25c34105df4382c8edf4ea2c8`、[发行 ZIP（历史 tag `ctzip-0.3.0-desktop`，已被原生 0.4.0 取代并从 main 移除）](https://github.com/zedeo7/Cantong-Cipher/blob/ctzip-0.3.0-desktop/cantong-cipher/release/CTZIP-0.3.0-windows-x64.zip) SHA-256 `4d50c1e7fc8f3976a9166cccbf1d71c58a2aab94c41d796d9e2d52a3ef384367`。根目录无 `.git`，结论绑定该源码快照/二进制；**本报告仅针对已废弃的 Edge/Chrome 浏览器壳，当前原生版见 `CTZIP-NATIVE-REVIEW.md`**。
> 仅写本报告与 [ctzip-desktop-review-scripts](design/ctzip-desktop-review-scripts/) 下的探针/日志/自有构建；未改代码、文档、旧报告、fixtures、发行包或缓存。没有启动真实 Edge/Chrome/CTZIP GUI 窗口（遵循环境限制），也未改注册表。

## 0. 结论

**判级：无 Blocker、无 High、无 Medium；1 个 Low（`?desktop=1` 是未由服务端认证的显示标志，非阻断），无其他未关闭发现。**

**可推送为内部/实验性 Windows 桌面发行版。** 从当前源码重新构建的桌面 exe、CLI exe 与发布二进制 **逐字节哈希相同**；单 exe 是真正的 Windows GUI 子系统，资源/图标来自仓库内的 CTZIP 资产；发行 ZIP 结构/内部校验和/敏感材料检查通过；无 tag 与桌面 tag 的测试、vet、GUI 静态审计及口令/生命周期探针均未发现阻断问题。

**仍需保留的真实环境限制**：本复核没有让真实浏览器持续加载并手工验收窗口、桌面页脚渲染、按钮/关闭窗口的普通桌面场景；lead/实现记录所述的 Edge/Chrome 2 秒内崩溃是当前宿主的限制，不是对普通 Windows 桌面“已通过”的证明。未签名、可被 SmartScreen 警告，未做安装器/自动更新/真机签名审计。桌面 exe 仅是本地浏览器应用窗口包装，不是 WebView2 原生嵌入、不是沙箱；内部发布不能写成生产级已审计版本。

### 发现与提示

| ID | 级别 | 内容 | 处理建议 |
|---|---|---|---|
| L-1 | **Low / UX** | `?desktop=1` 只是页面从任意 URL query 读取的标志（app.js:1277-1280），服务端不认证“我是桌面实例”。正常 CLI URL 没有该参数，正常桌面 URL 有；但给 `ctzip gui` 的带 token URL 手工改成 `/?desktop=1#token=…` 会错误显示“关闭窗口即退出”，而 CLI 服务实际上仍要 Ctrl+C 才停。 | 不影响正常路径/权限；可改由服务端按桌面实例注入/签名的标记，或在 GUI.md 说明该标记仅供桌面启动器使用，避免文档/UI 在手工改 URL 时误导。非阻断。 |
| I-1 | Info | Job 是在 `cmd.Start()` 之后才创建并分配（desktop_windows.go:398-424）；极早由浏览器派生的子进程理论上有分配前逃逸窗口，分配失败也被静默容忍。 | 文档已写“启动后尽力分配/可能残存”；本探针验证正常分配后能杀自己子进程、不误杀别进程。要求强保证时应使用 CREATE_SUSPENDED/先分配 job 或按 profile/进程树二次核验。非阻断。 |
| I-2 | Info | 文件系统/浏览器发现依赖本机环境（HKCU/HKLM App Paths、环境变量、LookPath）；REG_EXPAND_SZ 经 `os.ExpandEnv` 只处理 `$var/${var}`，常见 `%ProgramFiles%` 不是 Go 的展开语法，失败后会走安装路径回退。 | 当前实际 Edge/Chrome 常注册为 REG_SZ 或由路径回退找到；仅兼容性余量，不是越权。 |

## 1. 入口、版本与构建隔离

- `main.go:18` 版本为 `0.3.0-desktop`；`:92` 的 `--version` 输出、`/api/state.version`、页脚顶栏版本都用同一常量。真实 CLI `--version` 输出 `ctzip 0.3.0-desktop`。`main.go` 不再定义 `main()`（改为 `main_cli.go` 仅 `!ctzip_desktop` 提供 `os.Exit(run(...))` 的原 CLI 入口）；`desktop_windows.go:1` 为 `//go:build windows && ctzip_desktop` 并提供 `main()`，`runDesktopProcess` 先解析桌面专用参数再走 `runDesktop`，不调用 `run` 子进程。
- `desktop.go:29-55` 仅接受 `--lang zh|en`、`--listen`、`--help/-h`、`--version`，不接受位置参数或 `--no-open`。`desktop_windows.go:38-57` 对 help/version/错误走 MessageBox；`:82-101` 用 `normalizeGUIListen` 与 `newGUIServer`，复用同一个 `srv.handler()`；桌面 HTTP/安全头/令牌规则未复制或放宽。
- 无 tag 全套 `go test`/vet 通过；`ctzip-windows-amd64.exe --version` 与 `gui --help` 正常。带 tag 的 `cmd/ctzip` 全套测试/ vet 通过，含既有 GUI/P0 回归，说明 tag 未改变被测试的公共 CLI 逻辑；Linux 无 tag 目标只重建未实机。无 `go.mod`/vendor 新增长期依赖（P2 仅构建期 rsrc 不 vendor）。
- **可复现构建**：用工作区 Go 1.27.5、`-mod=vendor -trimpath`、桌面 `-tags ctzip_desktop -ldflags "-H=windowsgui -s -w"`、CLI `-ldflags "-s -w"` 在本报告自有目录重新构建 `rebuilt-CTZIP.exe`、`rebuilt-ctzip-cli.exe`，SHA-256 分别与发布 `CTZIP.exe`、`ctzip-windows-amd64.exe` **完全相同**。`bin/SHA256SUMS-ctzip.txt` 六行全部与当前六个二进制哈希一致（含 4 个 Linux ELF，Linux 仅核哈希，未运行）。

## 2. PE、资源与图标

脚本 [probe_pe_release.py](design/ctzip-desktop-review-scripts/probe_pe_release.py)、[结果 JSON](design/ctzip-desktop-review-scripts/probe_pe_release_results.json)。直接解析 DOS/PE/COFF/可选头、`.rsrc` 目录和 ZIP 字节。

| 项目 | 桌面 exe | Windows CLI exe |
|---|---|---|
| SHA-256 | `2ff4defe…303d` | `3f5bf95f…a2c8` |
| 字节数 | 10,550,784 | 10,500,608 |
| Machine / Optional magic | `0x8664` (AMD64) / `0x20b` (PE32+) | 同左 |
| **Subsystem** | **2 = IMAGE_SUBSYSTEM_WINDOWS_GUI** | **3 = IMAGE_SUBSYSTEM_WINDOWS_CUI** |
| `.rsrc` | RVA/size 非零，section size 32,776；顶层资源 ID **3 (RT_ICON)、14 (RT_GROUP_ICON)、24 (RT_MANIFEST)** | 同左 |
| manifest 字符串 | `PerMonitorV2`、`asInvoker`、`longPathAware` 均存在 | 同左 |

- 源图标 `assets/ctzip.ico` 6 帧（16/32/48/64/128/256、32-bit PNG）全部字节完整地出现在两个 exe 的 PE 中；`rsrc_windows_amd64.syso` 为 32,938 B；源码/资源/内置资产哈希与 DESKTOP.md 一致。
- `[System.Drawing.Icon]::ExtractAssociatedIcon` 从两个 exe 均提取到 32×32、相同 PNG 哈希的**深青底白色开口 C 与压缩条图标**；直接查看源 ICO 的 16/32/48 PNG 帧也是同一图标，不是系统默认图标、别的应用图标或无关资源。见自有 `icon-CTZIP.png`、`icon-CLI.png`、`ico-frame-*.png`。
- 以上来自最终发布字节；重新构建 exe 与发布哈希一致，因此不是只检查 `.syso` 或源码注释。

## 3. 桌面生命周期、浏览器发现与 Job Object

### 3.1 静态审阅

- **直接 GUI/单进程**：`desktop_windows.go:36-57,82-159` 在同一个 Go 进程内创建 `guiServer`、监听并服务；唯一的子进程是系统浏览器/默认 URL handler，没有 `ctzip.exe` 或 shell。GUI token 只在内存 + `--app=` 参数；CTZIP 不写 stdout/stderr/日志文件（windowsgui 且无标准控制台输出；`ErrorLog` 仍为内存 `guiLogSink`）。token 进入浏览器 argv 与 Chromium 临时 profile 的可能内部历史已由 DESKTOP.md §6 明示；不是新的隐藏泄漏。
- **回环/URL**：`desktop.go:60-62` 只把 CLI URL 改成 `/?desktop=1#token=…`；`normalizeGUIListen`、`newGUIServer`、`srv.handler()` 均复用 GUI 已审实现，Host/Origin/CSP/API 鉴权无变化。`desktop_windows.go:91-109` 用实际 listener host/port，不把 URL 参数交给 shell。
- **浏览器发现** `desktop_windows.go:284-362`：先 Edge 后 Chrome；HKCU/HKLM App Paths 查 64/32/default 视图，类型限 REG_SZ/REG_EXPAND_SZ、去空白/外层引号、验证非目录存在；再查四类环境根下的标准 Edge/Chrome Application 路径，最后 LookPath。不把任意命令字符串作为浏览器；HKCU 可被同用户改写属本机用户威胁，文档未声称抵御同权限恶意程序。
- **参数** `desktop.go:64-77`：`--app=<sessionURL>`、独立 `--user-data-dir=<MkdirTemp ctzip-desktop-*>`、`--window-size=1320,960`、`--no-first-run`、`--no-default-browser-check`、`--disable-background-mode/background-networking/component-update/sync/default-apps`。直接 argv 数组，无 shell；没有 `--no-sandbox` 或关闭浏览器安全隔离的参数。`--user-data-dir` 唯一，不复用用户已有 profile。
- **正常退出** `:202-218`：`started` 后启动 `Wait` goroutine；主浏览器退出（Wait 返回）→ `srv.shutdown()`（3 秒内 Shutdown，否则 Close）→ `cleanupDesktopProfile` 最多 5 次/每次间隔 100 ms 删除 profile；随后 runDesktop 等 serveDone/强制关 listener，退出。Wait 返回前关闭已分配的 Job handle（`:372-384`），以 KILL_ON_JOB_CLOSE 清理 renderer/GPU 子进程。
- **启动失败/早崩溃** `:188-215,236-245`：找不到/Start 失败（proc==nil）或启动后 **10 秒内 Wait 返回非 zero** → `rundll32 url.dll,FileProtocolHandler <URL>` 一次 argv，`showFallbackNotice` 双语 MessageBox（按 OK 后）→ Shutdown→删 profile→正常返回 0；openDefault 失败→清理/Shutdown→错误返回。`guiOpenBrowser`/default 调用均非 shell。启动后 10 秒内 Wait 返回 nil 被视为正常关闭（不是 fallback）；文档只承诺非零早期退出，行为一致。
- **服务异常** `:219-233,141-158`：serveDone 先返回且浏览器仍在→Kill 浏览器（已分配 Job 时先 TerminateJobObject）、最多等 Wait 5 秒、清理 profile、Shutdown、返回服务错误并由 runDesktopProcess 报错码；runDesktop 不再持有已消费 channel 的二次读取。`sync.Once` 防重复 Shutdown，未发现正常分支漏关 server/listener 或留 profile 的路径（best-effort 删除失败按文档保留）。
- **Job 安全** `:398-424`：每次启动新建 **独立** Job，只设置 KILL_ON_JOB_CLOSE，OpenProcess 拿该次 `cmd.Process.Pid` 后 Assign 该进程；不枚举/杀死进程名，不 Join 全局 Job，不终止其他进程。Job 分配失败/SetInfo/Assign 失败关闭新建句柄并继续无 Job（文档已明示 best-effort；见 I-1）。
- **超时/阻塞**：fallback 的 MessageBox 设计为模态阻塞，期间 loopback 服务继续；用户按确定才停止。未发现僵尸 server/profile 的必然路径；真正的 GUI 长操作关闭窗口仅最多 3 秒 Shutdown 后 Close，文档明确不保证操作完成/取消，等待操作完成再关窗口。

### 3.2 黑盒/进程探针（不启动真实浏览器）

1. 带 tag 的既有 12 个桌面顶层测试全部 PASS（[日志](design/ctzip-desktop-review-scripts/go-test-desktop-focused.log)）：解析、非回环拒绝、桌面 URL/静态 query、参数、双语页脚、版本/usage、伪浏览器正常退出、fallback 各分支、服务失败杀浏览器、profile/error 清理、真实 loopback server + fake browser、注入式注册表/路径/LookPath 发现。  
2. **真实 Job Object overlay 探针**：[review_job_probe_test.go](design/ctzip-desktop-review-scripts/review_job_probe_test.go) 通过 `go test -overlay` 注入虚拟测试文件，不改源码。使用 Python 伪浏览器，在 `startDesktopBrowser` 返回（Job 已分配）后派生一个长睡子进程；结果 [go-test-job-probe.log](design/ctzip-desktop-review-scripts/go-test-job-probe.log) 两个测试 PASS：
   - helper 正常退出 → `Wait` 返回 nil、关闭 Job → **helper 与它派生的子进程均死亡**；预先启动的无关 Python 进程**仍存活**，之后由探针自行清理。
   - `Kill()` 路径 → helper 与子进程均死亡，`Wait` 正常返回；TerminateJobObject 已杀死进程后 `Process.Kill()` 可能额外返回 Access is denied，但产品调用者有意忽略该返回（:222），不影响清理，普通路径 Job handle 关闭也成功。
   - 这个探针证明“正常分配后只杀本次浏览器作业树、不误杀无关进程”；不证明真实 Chromium 每个版本都把所有 renderer 放入该 Job，亦不覆盖分配前极早派生的竞态（I-1）。
3. 真实浏览器 GUI **未重新启动**。DESKTOP.md §5.3 的对照/记录已经说明 Edge ~2.04s `0x80000003`、Chrome ~46ms `0xffff7001` 在不经过 CTZIP/Job 时同样崩溃；lead 的观察仅为窗口/退出/清理，并无持续加载渲染。因此不能把本次 12 个桌面测试、HTTP 生命周期、Job 探针写成真实 Edge/Chrome 正常桌面承载已验收。

## 4. `?desktop=1` 前端静态核对

- `app.js:1277-1280`：从 `location.search` 取 `desktop === '1'` 存 `state.desktop` 并设置 `<html data-desktop="1">`；`readTokenFromLocation()` 仍只取 `location.hash` 的 `token`，正则 `^[A-Za-z0-9_-]{43}$` 后 `history.replaceState(null,'',pathname+search)`，因此**移除 fragment、保留 `?desktop=1`**，刷新后 token 仍需重取。query 中的 token 不能替代 header；既有 tagged 测试与上一轮 GUI 探针一致。
- `app.js:400-407`：普通 `data-i18n` 循环先填 `footer.proto`，`state.desktop` 为真时再覆盖成 `footer.protoDesktop`；字典 :118-119/:270-271 分别为 zh/en 的“关闭窗口即退出”/“close this window to exit”，CLI 键仍为 Ctrl+C。`applyLang()` 每次语言切换都会重跑同一覆盖，未新增硬编码、inline script/style/事件处理器或改变 CSP。`node --check app.js` exit 0；tagged `TestDesktopModeCopyIsLocalizedAndCLIKeepsCtrlC`、`TestDesktopSessionURLAndStaticQuery` PASS。
- 正常 `ctzip gui` 的 `srv.sessionURL` 不含 query，桌面 `desktopSessionURL` 含 query；正常两模式页脚正确。**L-1**：`desktop=1` 可被任意有 token 的用户手工加到 CLI URL 而误显桌面关闭文案，服务端不验证；非授权绕过，不改变 API/安全头。记 Low UX/文档精准性。
- 仅做静态/自动测试；没有真实 DOM 执行可视化，因此“桌面页脚视觉/双语切换/焦点/浏览器关闭事件”在真实 Edge/Chrome 的最终呈现仍未人工验收（与上一轮 GUI 相同）。

## 5. 发行 ZIP 核对

[probe_pe_release.py](design/ctzip-desktop-review-scripts/probe_pe_release.py) 用 `zipfile` 在内存读取，不落盘覆盖旧文件。

- 大小 8,714,612 B、SHA-256 `4d50c1e7…bc367367`（全哈希见开头）与 DESKTOP.md 一致；`testzip()` 无坏成员，无重复成员、无绝对/遍历路径。成员恰好 5 个：`CTZIP.exe`、`cli/ctzip.exe`、`QUICKSTART.txt`、`LICENSE`、`SHA256SUMS.txt`；大小写不冲突（GUI 在根、CLI 在 `cli/`）。
- 包内 `CTZIP.exe` 与 `bin/CTZIP.exe` 逐字节相同；`cli/ctzip.exe` 与 `bin/ctzip-windows-amd64.exe` 逐字节相同。`SHA256SUMS.txt` 的 4 条哈希逐项与包内字节一致（desktop `2ff4…`、CLI `3f5b…`、QUICKSTART `04f1…`、LICENSE `cfc7…`）；两个 exe 哈希不同（subsystem GUI vs CUI 不冲突）。
- 没有 `.ctkey`/`.avlt`/日志/临时 profile/测试夹具/源码缓存成员；在解压后的全部成员字节中未命中 fixture Bridge Key、`ctzip-interop-public-vault-passphrase-2026`、`review-throwaway` 或 PEM 私钥标记。`QUICKSTART.txt` 包含 SmartScreen/未签名警告与 WinRAR/降级提示。
- 扫描字符串 `.ctkey` 会命中二进制内的一般扩展名/帮助文案，不是 `.ctkey` 文件或真实 key；无证据表明包内携带测试密钥/临时文件。此结论限于成员/字节扫描与 ZIP 元数据，不替代对签名/构建供应链的法务审计。ZIP/exe 均未 Authenticode 签名，文档已披露。

## 6. 实际运行记录

环境：Go 1.27.5 `_go-toolchain/go/bin/go.exe`，从 `argoseal/` 执行；`GOPATH/GOMODCACHE/GOCACHE` 用 `_gopath-desktop`/`_gomodcache-desktop`/`_gocache-desktop`，`TEMP/TMP` 指到 `design/ctzip-desktop-review-scripts/tmp`，`GOFLAGS=-mod=vendor`、`GOPROXY=off`、`CGO_ENABLED=0`。日志 [ctzip-desktop-review-scripts](design/ctzip-desktop-review-scripts/)。

| 命令 | 结果 |
|---|---|
| `go test -mod=vendor -count=1 ./...`（无 tag） | **exit 0**；argoseal、cmd/argoseal、cmd/ctzip、internal/cantong、internal/privatefs 均 ok；[go-test-all.log](design/ctzip-desktop-review-scripts/go-test-all.log) |
| `go vet -mod=vendor ./...`（无 tag） | **exit 0** 无诊断；[go-vet.log](design/ctzip-desktop-review-scripts/go-vet.log) |
| `go test -mod=vendor -tags ctzip_desktop -count=1 ./cmd/ctzip` | **exit 0**；含全部 P0/GUI/桌面 tagged 测试；[go-test-tagged.log](design/ctzip-desktop-review-scripts/go-test-tagged.log) |
| `go vet -mod=vendor -tags ctzip_desktop ./cmd/ctzip` | **exit 0**；[go-vet-tagged.log](design/ctzip-desktop-review-scripts/go-vet-tagged.log) |
| `go test -tags ctzip_desktop -run 'TestDesktop\|TestParseDesktop\|TestFindDesktop' -v ./cmd/ctzip` | **exit 0**，12 个桌面顶层 PASS；[go-test-desktop-focused.log](design/ctzip-desktop-review-scripts/go-test-desktop-focused.log) |
| tagged build 到自有目录并比较 SHA-256 | 桌面/CLI 构建各 **exit 0**，两者与发布 exe **逐字节哈希一致**；[rebuilt-CTZIP.exe](design/ctzip-desktop-review-scripts/rebuilt-CTZIP.exe)、[rebuilt-ctzip-cli.exe](design/ctzip-desktop-review-scripts/rebuilt-ctzip-cli.exe) 为复核副本，不属发布 |
| `node --check cmd/ctzip/gui_assets/app.js` | **exit 0** |
| `bin/SHA256SUMS-ctzip.txt` 逐项重算 | 6/6 与现有产物匹配 |
| `probe_pe_release.py` | 完成；PE/ZIP 结果见 §2、§5 |
| overlay Job Object 测试 | **exit 0**，2 个探针 PASS；见 §3.2；仅自有虚拟测试/临时进程，已清理 |

未重跑原始夹具 `candidate_probe.py` 或真实 WinRAR（P2 不改归档/加密/便携桥代码；上一轮已绑旧二进制 22/22，hash 变化来自桌面入口/版本/资源，回归 `go test ./...` 与 `cmd/ctzip` 全包覆盖现有互操作测试）。未运行 Linux 4 个新产物；未做真实 Edge/Chrome 持续承载、手工截图、UOS、WinRAR 7.13+、fuzz、外部密码/实现审计。没有证据显示 P2 引入这些产品语义回归，但不能用本次 P2 复核替代 P1 报告中 M-2/M-3 资源风险与真机项。

## 7. 发布意见与后续

1. **可以推送内部实验版 `0.3.0-desktop`**：构建可复现、PE 资源正确、单 exe 默认 GUI 且同进程服务、发行包哈希自洽。没有需先修的 Blocker/High/Medium；L-1 为可选 UX 修正，I-1/I-2 为信息记录。  
2. **对外/生产前**：在普通 Windows 用户桌面真实运行 Edge 与 Chrome 的目标版本，人工验证窗口加载、中英页脚、按钮/文件浏览/关闭窗口、长操作时关闭、默认浏览器 fallback 提示与 OK 退出、CPU/profile 无残留；另做签名、SmartScreen、安装/升级、许可与外部安全审计。当前沙箱的启动即崩溃不能作为客户端验收，也不宜在该环境反复重启 GUI。  
3. **保留旧风险标签**：桌面壳不消除 CTZIP 的 M-2/M-3 资源部分缓解、未审计 A2-S、便携桥 80-bit HMAC/明文文件名/降级性质，以及 token 在浏览器 argv/临时 profile 的已知暴露。R-1/R-2 仍按前份 GUI 复核报告处理，不因桌面包装而关闭。

**最终意见：P2 Windows 桌面 exe 可作为内部/实验性发行推送；未发现新的 Blocker/High/Medium，只有 1 个非阻断 Low（query 标志的 UX 语义）与 2 个 Info。真实桌面浏览器持续渲染/关闭验收、UOS/Linux、签名与独立审计仍未完成，不能宣称生产级安全 UI 或完整真机验收。**
