# CTZIP Windows 桌面版：单文件 `CTZIP.exe`（`0.3.0-desktop`）

> 日期：2026-12-26。状态：**内部/实验性 Windows 桌面发行版**；不是 WebView2 原生嵌入，没有外部安全审计，
> 没有安装器、代码签名或自动更新。`.ctar` 仍是 Cantong-S（A2-S）高安全原生格式；`.portable.zip` 仍只是
> 兼容 WinRAR 的显式降级副本。GUI 原有安全模型见 [GUI.md](GUI.md)，本文件只记录桌面封装及其它本轮改动。

## 0. 交付摘要

| 项目 | 结果 |
|---|---|
| 桌面程序 | `CTZIP.exe`，Windows x64 GUI-subsystem，**双击直接进入图形界面**，无控制台窗口 |
| 版本 | `0.3.0-desktop`（`ctzip --version`、`/api/state.version`、页脚版本） |
| 形态 | 同一个 Go 进程内嵌全部 CTZIP 后端 + 回环 HTTP 服务；用系统 Edge/Chrome 的 `--app` 应用窗口显示界面；**不是 WebView2、不是 CEF、不启动外部 `ctzip.exe` 子进程** |
| 前端桌面标记 | 会话 URL 为 `http://127.0.0.1:PORT/?desktop=1#token=…`；页脚在桌面模式显示“关闭窗口即退出”，`ctzip gui` 浏览器模式仍显示“按 Ctrl+C” |
| 语言 | `--lang zh\|en`；页面内 `中文 \| English` 切换保留 |
| 发行包 | `release/CTZIP-0.3.0-windows-x64.zip`：`CTZIP.exe`、`cli/ctzip.exe`、`QUICKSTART.txt`、`LICENSE`、`SHA256SUMS.txt` |
| 图标/资源 | 新绘 6 档 ICO + manifest（PerMonitorV2、asInvoker）；资源已嵌入 `CTZIP.exe` 及 Windows CLI |
| CLI/Linux | `ctzip.exe` CLI 行为不变；4 个 Linux 目标已重建；UOS/Linux 继续使用 `ctzip gui`（浏览器模式） |
| 测试 | 无 tag 全套测试、无 tag vet、桌面 tag 的 `./cmd/ctzip` 全套测试、tag vet、`node --check` 均 exit 0 |
| 未完成/限制 | 本沙箱中 Edge/Chrome 实开窗口均很快自行崩溃，无法完成持续存活窗口的完整 GUI 验收；无安装器/自动更新/托盘/文件关联/单实例；未签名；未外部审计 |

## 1. 启动、窗口与关闭

### 1.1 用户入口

- 双击 `CTZIP.exe`（不带参数）：`lang=zh`、`listen=127.0.0.1:0`，直接启动桌面窗口。
- 可选：`--lang zh|en`、`--listen 127.0.0.1:PORT`（也支持 `[::1]:PORT`、`localhost:PORT`）。`--listen` 复用
  `normalizeGUIListen`，非回环地址、非法端口、前导零端口一律拒绝；出错用 `MessageBoxW` 报错并以退出码 2 结束，
  不创建监听、不打开浏览器。
- `--help` / `--version` 在桌面构建中用只读信息对话框显示（无控制台）。
- 桌面入口不接受位置参数、未知选项、`--no-open`（CLI `ctzip gui` 专属）；这类用法弹出错误框，退出码 2。
- 命令行 CLI 仍是 `ctzip.exe`（Windows 发行包内为 `cli\ctzip.exe`），行为与旧版一致；`ctzip gui` 的浏览器模式及
  `--no-open` 完整保留。

### 1.2 单进程结构

1. `desktop_windows.go::runDesktop` 调用 `newGUIServer(opts.lang)` 生成进程内会话令牌，`net.Listen("tcp", listen)` 只绑定
   已校验的回环地址。
2. 设置 `srv.port`，会话 URL 由 `desktopSessionURL` 构造为 `http://host:port/?desktop=1#token=<43字符>`；CLI 的
   `srv.sessionURL` 未改，仍是 `/#token=…`。
3. 启动与 `cmdGUI` 相同配置的 `http.Server`（同一 `srv.handler()`：CSP、nosniff、frame DENY、Origin/Host/Sec-Fetch-Site
   检查、`X-CTZIP-Token`、CSP 与 **no-store** 等由 `gui.go` 原样提供；`ReadHeaderTimeout=5s`、`ReadTimeout=15s`、
   `IdleTimeout=120s`、`MaxHeaderBytes=64KiB`、`ErrorLog` 指向内存 `guiLogSink`）。
4. 启动 Edge/Chrome 应用窗口；不经过 shell，`exec.Command(exe, args...)` 的 argv 数组直接传递。
5. 等待该浏览器进程退出；窗口关闭、浏览器主进程退出后，调用 `http.Server.Shutdown`（最多 3 秒，超时则 `Close`），
   清理临时浏览器 profile，进程退出。

桌面进程没有常规 stdout/stderr UX；不把令牌写日志、文件、cookie 或 localStorage。页面脚本仍只从
URL fragment 读 token，读后 `history.replaceState` 去掉 fragment 并保留 `?desktop=1`；刷新后 token 丢失，需关闭
窗口后重新双击 `CTZIP.exe`（与 CLI 浏览器模式刷新需重新取 URL 的限制一致）。

### 1.3 Edge/Chrome 发现和窗口参数

- 优先尝试 Microsoft Edge，其次 Google Chrome。
- 注册表：`HKCU`、`HKLM` 的 `Software\Microsoft\Windows\CurrentVersion\App Paths\msedge.exe` / `chrome.exe`，
  每个根依次检查 64 位视图、32 位视图和默认视图的默认值；空路径或不存在则跳过。实现使用 Go 标准库
  `syscall.RegOpenKeyEx/RegQueryValueEx`，**没有新增 `golang.org/x/sys/windows/registry` vendor 包**。
- 回退路径：`%ProgramFiles(x86)%`、`%ProgramFiles%`、`%ProgramW6432%`、`%LOCALAPPDATA%` 下的
  `Microsoft\Edge\Application\msedge.exe` / `Google\Chrome\Application\chrome.exe`；最后 `exec.LookPath`。
- 启动参数（`desktopBrowserAppArgs`）：

  ```text
  --app=<sessionURL>
  --user-data-dir=<每次启动新建的临时目录，前缀 ctzip-desktop->
  --window-size=1320,960
  --no-first-run
  --no-default-browser-check
  --disable-background-mode
  --disable-background-networking
  --disable-component-update
  --disable-sync
  --disable-default-apps
  ```

  使用独立临时 profile，避免附着到用户已有浏览器进程/配置；没有禁用浏览器的安全更新。
- 浏览器进程启动后尽力分配一个 `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` 的 Job Object（`golang.org/x/sys/windows`）。
  浏览器主进程退出后关闭 job，清理可能残存的 renderer/GPU 子进程。若分配失败仍继续运行，不把桌面启动变成失败。

### 1.4 失败回退与生命周期边界

- **找不到 Edge/Chrome、`Start` 失败、或 `--app` 进程启动后 10 秒内以非零状态退出**：调用
  `rundll32.exe url.dll,FileProtocolHandler <sessionURL>` 用系统默认浏览器打开发起会话；弹出
  `MessageBoxW` 中英提示，说明 CTZIP 正在运行、打开的是默认浏览器、**按“确定”结束 CTZIP 并关闭服务**。
  对话框期间回环服务保持运行；确定后服务关闭、临时 profile 清理、进程退出。
- 如果系统默认浏览器也启动不了：弹出错误框，关闭服务后以 I/O/内部错误码退出。
- 浏览器主进程正常退出（通常为关闭应用窗口）：释放服务、清理 profile、退出码 0。
- 服务在浏览器仍打开时异常结束：杀死浏览器进程（并依赖 job 清理子进程）、清理 profile、弹错误框后非零退出。
  如果服务 `Shutdown` 5 秒内没有结束，会强制 `Close`。
- **已知边界**：生命周期以启动的浏览器主进程 `Wait` 为准，没有轮询窗口句柄。若某个浏览器在窗口关闭后主进程仍不退出
  （例如异常扩展/后台驻留），CTZIP 也会保持到该进程退出；`--disable-background-mode`、独立 profile 和 job 用于降低
  此风险，但不构成所有 Edge/Chrome 版本的强制保证。**本沙箱未能实测“持续存活窗口关闭后不驻留”的普通桌面场景**，见 §5.3。
- 关闭窗口即结束；若此时有长操作正在运行，`http.Server.Shutdown` 最多等 3 秒然后强制关闭/退出。GUI 没有取消正在执行
  操作的 API，也不保证 3 秒内能优雅完成；需要等待操作完成后再关闭窗口。
- 没有单实例锁：重复双击会各自创建服务、窗口和临时 profile。

## 2. 桌面模式 UI 文案与安全不变量

- 仅改 `argoseal/cmd/ctzip/gui_assets/app.js`：
  - 启动时检测 `URLSearchParams(location.search).get('desktop') === '1'`，记录 `state.desktop` 并给 `<html>` 加
    `data-desktop="1"`；
  - `applyLang()` 在普通 `data-i18n` 更新后，对带 `data-i18n="footer.proto"` 的页脚段落选用新键
    `footer.protoDesktop`。
- `footer.proto` 原键/原文案保留给 `ctzip gui` 浏览器模式（仍为“关闭服务请在此终端按 Ctrl+C。” /
  “press Ctrl+C in the terminal to stop it.”），原有测试断言未删改；新增：

  | 语言 | `footer.protoDesktop` |
  |---|---|
  | 中文 | 实验原型：未经外部安全审计，未在 UOS 真机上完成测试。界面仅通过本机回环地址提供服务，关闭窗口即退出。 |
  | English | Experimental prototype: not externally security-audited and not tested on real UOS hardware. The UI is served on the loopback interface only; close this window to exit. |

- 新增键在 zh/en 字典各一处；没有新增 inline script/style/事件处理器，CSP 常量不变；HTML 仍通过唯一
  `<script src="/app.js">` 加载脚本。`?desktop=1` 对 `/`、`/index.html` 静态路由没有影响（`serveStatic` 按
  `r.URL.Path` 匹配），且不会授权 API：`/api/*` 仍只从 `X-CTZIP-Token` 请求头取令牌。`node --check app.js` 通过。
- 未改 `gui.go`、`gui_assets/index.html`、`gui_assets/app.css`、归档/加密/CLI 子命令实现或 A2 格式。

## 3. 图标与 Windows 资源

| 文件（相对 `argoseal/cmd/ctzip`） | 说明 | 字节 | SHA-256 |
|---|---|---:|---|
| `assets/ctzip.ico` | 原创图标，16/32/48/64/128/256 六个尺寸 | 31,102 | `0b7236466fdbd699f0fc58f6b9511e8deeea299e33dbffbc189bff01197b22ee` |
| `assets/ctzip.manifest` | asInvoker、PerMonitorV2/DPI awareness、longPathAware、Windows 10 兼容 GUID | 1,187 | `de5d5709b3a2fe075cf187514469b496c926b7e9f1fb12c8ee5695a3a1567c6c` |
| `assets/generate_icon.py` | Pillow 绘制脚本，无第三方版权图形；深青 `#0e7490` 圆角底、白色开口 C 与递减压缩条 | — | — |
| `rsrc_windows_amd64.syso` | 由 `rsrc` 生成的 COFF 资源对象；仅 Windows/amd64 自动链接 | 32,938 | `dce17119eb472a8e821f3f957fffbdd076ba7886ef33bef12e5600f6d93ecae3` |

生成命令（在 `argoseal/`，使用工作区工具链和缓存）：

```powershell
python cmd\ctzip\assets\generate_icon.py
..\_go-toolchain\go\bin\go.exe run github.com/akavel/rsrc@v0.10.2 `
  -ico cmd\ctzip\assets\ctzip.ico -manifest cmd\ctzip\assets\ctzip.manifest `
  -arch amd64 -o cmd\ctzip\rsrc_windows_amd64.syso
```

- `github.com/akavel/rsrc` 是**构建期工具**，没有加入 `go.mod`/`go.sum`/`vendor`；构建桌面/Windows CLI 时通过
  `.syso` 自动链接资源。Linux 构建不会包含该 PE 对象。
- 实测 `[System.Drawing.Icon]::ExtractAssociatedIcon` 从最终 `CTZIP.exe` 提取到 32×32 图标，外观与生成的图标一致；
  最终 exe 二进制字符串包含 `PerMonitorV2`、`longPathAware`、`asInvoker`。Windows CLI 也带同一图标/manifest。
- manifest/图标不会改变控制台子系统的判断；`CTZIP.exe` 的子系统由 `-H=windowsgui` 决定，见 §5.2。

## 4. 版本、构建与发行物

### 4.1 版本和源码改动范围

- `main.go`：`ctzipVersion` 从 `0.2.0-gui` 改为 `0.3.0-desktop`；移除 `func main()` 与不再使用的 `os` import；其它业务代码未动。
- 新增 `main_cli.go`（`//go:build !ctzip_desktop`）：保留 `func main(){ os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }`。
- 新增 `desktop.go`（平台无关纯逻辑：参数解析、桌面 URL、浏览器 argv、退出码/错误提示文案）。
- 新增 `desktop_windows.go`（`windows && ctzip_desktop`：GUI 入口、MessageBox、浏览器发现、进程/job/回退/服务生命周期）。
- 新增 `desktop_test.go`（无 tag 也运行）与 `desktop_windows_test.go`（`windows && ctzip_desktop`，含实际回环 HTTP 服务的生命周期测试）。
- 新增 `assets/ctzip.ico`、`assets/ctzip.manifest`、`assets/generate_icon.py`、`rsrc_windows_amd64.syso`。
- 修改 `gui_assets/app.js`（桌面页脚/检测，见 §2）。
- 新增本文件、`release/CTZIP-0.3.0-windows-x64.zip`；重建 `bin/CTZIP.exe`、`bin/ctzip-windows-amd64.exe`、
  4 个 `bin/ctzip-linux-*`、`bin/SHA256SUMS-ctzip.txt`。
- **未改** `README.md`、`ROADMAP.md`、`GUI.md`、任何 design 文档、A2/加密/归档/CLI 业务语义、旧 `cantong-*` 二进制或
  `SHA256SUMS-cantong.txt`；未改 `go.mod`/`go.sum`/`vendor`。旧 `cantong-*` 重新核对 `SHA256SUMS-cantong.txt`：0 个不一致。

### 4.2 构建命令与工具链

环境：Windows/amd64，Go `1.27.5`（工作区 `_go-toolchain\go\bin\go.exe`），`CGO_ENABLED=0`、`GOFLAGS=-mod=vendor` 等效的
`-mod=vendor`，`GOPATH=..\_gopath-desktop`、`GOMODCACHE=..\_gomodcache-desktop`、`GOCACHE=..\_gocache-desktop`，
`GOPROXY=https://proxy.golang.org,direct`、`GOSUMDB=sum.golang.org`，测试/构建时 `TEMP/TMP` 指向工作区 `.tmp\ctzip-desktop`。

在 `argoseal/`：

```powershell
# 桌面 GUI-subsystem 单文件（全部后端在同一个 exe 内）
..\_go-toolchain\go\bin\go.exe build -mod=vendor -trimpath -tags ctzip_desktop `
  -ldflags "-H=windowsgui -s -w" -o ..\cantong-cipher\bin\CTZIP.exe .\cmd\ctzip

# Windows CLI（console-subsystem，仍名为 ctzip-windows-amd64.exe）
..\_go-toolchain\go\bin\go.exe build -mod=vendor -trimpath -ldflags "-s -w" `
  -o ..\cantong-cipher\bin\ctzip-windows-amd64.exe .\cmd\ctzip

# 4 个 Linux 目标（不带 ctzip_desktop tag；在 PowerShell 中分别设置 GOOS/GOARCH）
# GOOS=linux GOARCH=amd64|arm64|loong64|mips64le
```

不加 tag 构建/`go test` 时使用 `main_cli.go`，桌面入口文件不编译；带 `ctzip_desktop` tag 且 GOOS=windows 时使用
`desktop_windows.go` 的 `main()`，`main_cli.go` 被排除。

### 4.3 最终二进制

| 文件（`cantong-cipher/bin/`） | 字节 | SHA-256 |
|---|---:|---|
| `CTZIP.exe` | 10,550,784 | `2ff4defe2c17c0237eec3f8c01784e43eeae8cd449189590a876d0e6d980303d` |
| `ctzip-windows-amd64.exe` | 10,500,608 | `3f5bf95ff2b114f7f4aedc9de7838891de107ea25c34105df4382c8edf4ea2c8` |
| `ctzip-linux-amd64` | 10,125,472 | `0659e97a77e0fa906a0c95c8e44bfb22c4ec4b16f6d72535114452e1dd96ce8b` |
| `ctzip-linux-arm64` | 9,371,808 | `753c093840800e4bdb2f14355eb530f2cd75ca607b4436d5d911c2c0ca4844eb` |
| `ctzip-linux-loong64` | 9,896,096 | `941f09983d909208bb5bf67504dd65288269f61f8099980c74f79bfc85f7e6f8` |
| `ctzip-linux-mips64le` | 11,206,816 | `85ab95df8d5c53c37b11792e18c23ff53f675dc43303dfcf337d6ba36db726a4` |

`bin/SHA256SUMS-ctzip.txt` 已更新为以上 6 行（含 `CTZIP.exe`，大小写按实际文件名）；`ctzip-windows-amd64.exe --version`
输出 `ctzip 0.3.0-desktop`。Linux 4 个目标只交叉编译+哈希，未在 Linux/UOS 真机运行。

### 4.4 Windows 发行 ZIP

`release/CTZIP-0.3.0-windows-x64.zip`：8,714,612 字节，SHA-256
`4d50c1e7fc8f3976a9166cccbf1d71c58a2aab94c41d796d9e2d52a3ef384367`。

```text
CTZIP.exe           # GUI-subsystem 桌面单文件，解压后直接双击
cli\ctzip.exe       # CLI（内容 = bin\ctzip-windows-amd64.exe），命令行使用
QUICKSTART.txt      # 中英快捷说明、安全模型、SmartScreen 提示
LICENSE             # Apache-2.0，原文取自工作区 CantongCipher-repo\LICENSE
SHA256SUMS.txt      # 包内 4 个其它成员各自的 SHA-256
```

**布局说明**：Windows 文件名大小写不敏感，`CTZIP.exe` 与 `ctzip.exe` 不能同目录共存（staging 时曾发生覆盖，已修正）。
因此最终布局经 lead 确认：GUI 在 ZIP 根目录，CLI 放在 `cli\ctzip.exe`，保留 CLI 程序名且不冲突。

- 解压包内校验：`CTZIP.exe`（2ff4…303d）、`cli/ctzip.exe`（3f5b…a2c8）、`QUICKSTART.txt`（04f1…7ff7）、
  `LICENSE`（cfc7…d30）四项均与 `SHA256SUMS.txt` 一致；`zipfile.testzip()` 无坏成员。
- 解压后实际运行 `cli\ctzip.exe --version` → `ctzip 0.3.0-desktop`，exit 0。
- 包内 `CTZIP.exe` 与 `cli\ctzip.exe` 哈希不同；extracted `CTZIP.exe` PE subsystem=2，`cli\ctzip.exe` subsystem=3。
- ZIP 内没有密钥、临时 profile、源码缓存或日志。

## 5. 测试与实测证据

### 5.1 自动化测试

最终命令（工作区工具链，`TEMP/TMP=.tmp\ctzip-desktop`）及结果：

| 命令 | 结果 |
|---|---|
| `go test -mod=vendor -count=1 ./...` | **exit 0**：`argoseal` 15.019s、`cmd/argoseal` 3.589s、`cmd/ctzip` 4.741s、`internal/cantong` 10.667s、`internal/privatefs` 0.023s；无测试包正常显示 `[no test files]` |
| `go vet -mod=vendor ./...` | **exit 0**，无诊断 |
| `go test -mod=vendor -tags ctzip_desktop -count=1 ./cmd/ctzip` | **exit 0**（3.774s；带 tag 的全部 `cmd/ctzip` 测试，含既有 P0/GUI 测试） |
| `go vet -mod=vendor -tags ctzip_desktop ./cmd/ctzip` | **exit 0** |
| `node --check cmd\ctzip\gui_assets\app.js` | **exit 0** |
| 桌面新增测试 verbose（带 tag，`-run 'TestDesktop\|TestParseDesktop\|TestFindDesktop'`） | **12 个顶层测试全部 PASS**（含 10 个子测试）；最新一轮 0.053s |

新增 12 个顶层测试：

1. `TestParseDesktopArgs`：默认值、`--lang`/`--listen`、`--help`/`--version`、非法语言/位置参数/未知 `--no-open`。
2. `TestDesktopListenRejectsNonLoopback`：`0.0.0.0`、局域网 IP、`[::]`、普通域名、越界端口均拒绝。
3. `TestDesktopSessionURLAndStaticQuery`：桌面 URL 保留 fragment token；CLI URL 未变；`/?desktop=1` 返回嵌入页且 CSP 不变；
   query 里的 token 不能授权 API（401）。
4. `TestDesktopBrowserAppArgs`：`--app`、独立 profile、窗口尺寸和所有禁用后台/同步/更新等的参数；不包含禁用安全隔离的项。
5. `TestDesktopModeCopyIsLocalizedAndCLIKeepsCtrlC`：桌面中英页脚键存在、普通模式 Ctrl+C 保留、前端检测逻辑存在。
6. `TestDesktopVersionAndUsage`：版本常量和帮助文案。
7. `TestDesktopUIRunsAppWindowAndExitsWithBrowser`：伪浏览器启动后保持运行；窗口关闭前不关服务；退出后服务关闭、profile 删除；
   未走 fallback。
8. `TestDesktopUIFallsBackToDefaultBrowser`：找不到浏览器、`--app` Start 失败两分支都依次走默认浏览器、双语提示、关服务、清理。
9. `TestDesktopUIHandlesServerFailureByKillingBrowser`：回环服务提前失败时 Kill 浏览器、返回错误并清理。
10. `TestDesktopUIErrorsCleanUpWithoutOrphaning`：profile 创建失败、默认浏览器失败、浏览器启动后立即非零退出（转为 fallback）。
11. `TestDesktopRealServerLifecycleWithFakeBrowser`：**真实** `newGUIServer` + `net.Listen` + `http.Server`，伪浏览器退出前能取到
    `/?desktop=1` 页面及带 `X-CTZIP-Token` 的 `/api/state`（version/lang 正确），退出后 HTTP 不再响应、profile 删除。
12. `TestFindDesktopBrowserWithInjectedEnvironment`：注入注册表/环境/文件存在/LookPath 依赖，覆盖注册表优先、常见 Edge/Chrome 路径、
    LookPath、全都失败。

这些测试不启动真实 Edge/Chrome 窗口；GUI 真实渲染/交互不在“12 个 PASS”的声明范围内。

### 5.2 PE 子系统与资源验证

用 Python 读取 PE 可选头的 Subsystem 字段：

```text
CTZIP.exe: machine=0x8664 (AMD64), optional_magic=0x20b (PE32+), Subsystem=2 (IMAGE_SUBSYSTEM_WINDOWS_GUI)
ctzip-windows-amd64.exe: Subsystem=3 (IMAGE_SUBSYSTEM_WINDOWS_CUI)
```

即最终桌面程序是 **true Windows GUI subsystem**，双击/资源管理器启动不会弹控制台窗口；CLI Windows 仍是 console。
提取的 exe 图标 32×32 与源图标一致，manifest 字符串存在（见 §3）。

### 5.3 真实浏览器窗口探测（本沙箱限制）

本机存在：

- Edge：`C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`
- Chrome：`C:\Program Files\Google\Chrome\Application\chrome.exe`

先做对照：**不经过 CTZIP、不分配 job**，直接用同一组 `--app`/`--user-data-dir` 参数启动浏览器，并指向本地 HTTP 测试页：

| 对照 | 结果 |
|---|---|
| Edge 直启（同一组应用参数 + 本地测试 URL + 唯一临时 profile） | 约 **2.04 秒**后自行退出，`exit status 0x80000003`（STATUS_BREAKPOINT） |
| Chrome 直启（同上） | 约 **46 毫秒**后自行退出，`exit status 0xffff7001` |

因此本执行环境无法让 Edge/Chrome 的 GUI 进程持续存活，即使绕过 CTZIP 和 job object 也一样；这与之前 GUI 回合记录的无头
Chrome 启动失败/权限限制一致。它是**本沙箱的运行限制**，不是对普通 Windows 桌面环境的结论，也不证明启动器在所有真实桌面
上必然正常。

在该限制下实际运行 `CTZIP.exe`（本轮桌面构建）仍观察到：

1. `CTZIP.exe` 启动了 `msedge.exe`，创建唯一 `ctzip-desktop-*` 临时 profile，并在回环上监听（进程 `127.0.0.1:6397`）。
2. 出现该 Edge profile 的主窗口句柄（PowerShell `MainWindowHandle` 非零，窗口标题当时为 `127.0.0.1_/`，即页面尚未完成加载）。
3. 对该窗口调用 `CloseMainWindow()` 返回 `true`；随后 CTZIP 进程退出（退出码 5，原因是 Edge 同时以 `0x80000003` 快速退出，
   被启动器的“早期非零退出”分支识别），该 profile 的浏览器进程数变为 0，回环监听消失，profile 目录被删除。
4. 后续一轮窗口观察中，Edge 退出后 CTZIP 弹出 `#32770` 标题 `CTZIP` 的错误对话框，正文以
   `CTZIP 无法启动 / CTZIP could not start:` 开头并含 `exit status 0x80000003`；用 WM_CLOSE 关闭后 CTZIP 退出 5，
   profile 清理。此后仅把“启动后 10 秒内非零退出”改为走 fallback 并重建最终 exe；该分支由带 tag 的测试覆盖。
5. `CTZIP.exe --version` 实测弹出标题为 `CTZIP` 的 `#32770` MessageBox；发送 WM_CLOSE 后进程 exit 0，验证
   windowsgui 进程内 `MessageBoxW` 路径可用（不是控制台输出）。

**未完成/未声称**：Edge/Chrome 在本沙箱持续存活时的页面完成加载、桌面页脚“关闭窗口即退出”的实际中文/英文渲染、按钮/浏览模态
交互、截图、加载完成后关闭窗口的完整人工验收，以及 fallback 时系统默认浏览器实际成功显示的实测。当前证据是“窗口/进程/服务
生命周期探测 + 真实回环 HTTP 服务测试 + 输入注入式伪浏览器测试”，不是普通 Windows 桌面上的完整 GUI 验收。UOS/Linux 的
`ctzip gui` 浏览器模式未在真机运行，本轮未改其代码。

## 6. 安全模型、签名与限制

- **未签名**：`CTZIP.exe`、`ctzip.exe` 和 ZIP 均未做 Authenticode 代码签名。Windows SmartScreen / 杀软可能显示“未知发布者”
  或拦截，需用户自行决定是否信任；请从可信来源获取并用 `SHA256SUMS-ctzip.txt` / 包内 `SHA256SUMS.txt` 核对。签名和
  时间戳不属于本轮工作。
- **不是沙箱/不是已审计**：桌面封装未新增密码学/归档逻辑，但 CTZIP 仍是实验性代码；便携 ZIP 是降级副本，见 GUI.md 和
  design 文档。本文件不声称外部安全审计、生产就绪或抗恶意归档资源耗尽。
- **token 在浏览器命令行**：`--app=http://…/?desktop=1#token=…` 会出现在 Edge/Chrome 进程的 argv 中，同用户进程可读取；
  默认浏览器回退时也会进入 `rundll32` argv。这是旧 GUI 已知的 Low 暴露面，未在本轮消除。CTZIP 本身不把 token 写日志/文件。
- **临时浏览器 profile**：每次启动用新的 `ctzip-desktop-*` 目录作为 Chromium `--user-data-dir`，退出后尽力删除；Chromium
  在运行期间仍可能把 URL/页面状态写入该临时 profile（包括带 token 的初始 URL 的内部历史/会话结构），所以它不是内存保密
  边界。删除是 best-effort（失败最多重试 5 次，每次 100ms），若文件仍被锁可能残留。
- **依赖系统浏览器**：无 WebView2/CEF 嵌入，无内置浏览器；不同 Edge/Chrome 版本对 `--app`/后台参数的实现可能不同。
  浏览器安全更新依赖系统浏览器，CTZIP 禁用的是后台联网/组件更新/同步/默认应用/首次运行，不是安全更新。
- **无这些功能**：安装器、开始菜单/桌面快捷方式、自动更新、托盘、系统文件关联、拖放到 exe、单实例、代码签名、崩溃上报、
  自动保存登录/会话、原生文件选择对话框。UOS/Linux/macOS 没有桌面 exe；UOS 继续用 `ctzip gui` 或未来另做原生壳。
- **后续可选方向**：WebView2（Windows）或 GTK/WebKit（UOS）原生嵌入以获得真正自绘窗口/系统文件对话框；安装器与签名；
  窗口/进程双监控以处理后台驻留浏览器；单实例；托盘；更细的关闭时任务取消/确认。以上均未在本轮实现。

## 7. 本轮文件清单

新增（源）：

- `argoseal/cmd/ctzip/main_cli.go`
- `argoseal/cmd/ctzip/desktop.go`
- `argoseal/cmd/ctzip/desktop_windows.go`
- `argoseal/cmd/ctzip/desktop_test.go`
- `argoseal/cmd/ctzip/desktop_windows_test.go`
- `argoseal/cmd/ctzip/assets/ctzip.ico`
- `argoseal/cmd/ctzip/assets/ctzip.manifest`
- `argoseal/cmd/ctzip/assets/generate_icon.py`
- `argoseal/cmd/ctzip/rsrc_windows_amd64.syso`
- `cantong-cipher/DESKTOP.md`
- `cantong-cipher/release/CTZIP-0.3.0-windows-x64.zip`

修改（源）：

- `argoseal/cmd/ctzip/main.go`（版本常量、移除 `main()`/`os` import）
- `argoseal/cmd/ctzip/gui_assets/app.js`（桌面模式检测和页脚键）

重建/更新（产物）：

- `cantong-cipher/bin/CTZIP.exe`
- `cantong-cipher/bin/ctzip-windows-amd64.exe`
- `cantong-cipher/bin/ctzip-linux-{amd64,arm64,loong64,mips64le}`
- `cantong-cipher/bin/SHA256SUMS-ctzip.txt`

未改：`README.md`、`ROADMAP.md`、`GUI.md`、design/审查文档、`ctzip` 的归档/加密/CLI 业务代码、`gui.go`、
`gui_assets/index.html`、`gui_assets/app.css`、`go.mod`/`go.sum`/`vendor`、旧 `cantong-*` 二进制与
`SHA256SUMS-cantong.txt`。测试日志/临时探针脚本仅在工作区 `.tmp\ctzip-desktop\`，不属于发行物。
