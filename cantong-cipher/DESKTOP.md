# CTZIP Windows 原生桌面版（`CTZIP.exe`，版本 `0.6.0-lens`）

> 日期：2026-12-26。状态：**内部/实验性 Windows 原生桌面发行版**。界面是 Walk/Win32 原生控件，不是浏览器、
> 不是 WebView2，也没有 HTTP 服务。未经外部安全审计；Windows 可执行文件使用项目自签开发证书做了 Authenticode 签名（非公开可信 CA），无安装器。`.ctar` 仍是 Cantong-S（A2-S）
> 高安全原生格式；`.portable.zip` 仍只是兼容 WinRAR 的显式降级副本。浏览器版 `ctzip gui` 的位置/安全模型见
> [GUI.md](GUI.md)，本文件记录原生桌面版以及它取代的 0.3.0 浏览器壳修复。

> **0.6.0-lens 更新（2026-12-26 更晚）**：在原生第 5 页签“文献检索 / Literature Lens”基础上，浏览器 `ctzip gui` 也新增 Lens 页签，并加入多关键词单次扫描与字面量快速匹配；版本为 `0.6.0-lens`；Windows 二进制已重新构建并附同一自签开发证书签名。当前哈希与发行包以 `SIGNING.md`、`bin/SHA256SUMS-ctzip.txt` 以及 [LENS.md](LENS.md)、[LENS-GUI.md](LENS-GUI.md) 为准。下文关于真实窗口、CUA 与测试的详细记录主要来自 `0.4.0-native`（四页签）构建；新增文献检索页签的接口、逻辑测试与限制见 LENS-GUI.md。

## 0. 交付摘要

| 项目 | 结果 |
|---|---|
| 桌面程序 | `CTZIP.exe`，Windows x64 GUI-subsystem，**双击打开 Win32 原生窗口**；不启动 Edge/Chrome、WebView2 或任何子进程 |
| 版本 | `0.6.0-lens`（`ctzip --version`） |
| 原生框架 | `github.com/lxn/walk`（`v0.0.0-20210112085537-c389da54e794`）+ `github.com/lxn/win` + `gopkg.in/Knetic/govaluate.v3 v3.0.0`（间接）；纯 Go，**CGO_ENABLED=0** |
| 运行方式 | 单个 `CTZIP.exe` 进程；五个原生 Tab（含文献检索）；直接调用 `run(args, &stdout, &stderr)`；**无 HTTP 监听、无浏览器、无 `%TEMP%` 临时浏览器 profile** |
| 界面截图 | 下方两张：由最终原生构建真实启动后用 Win32 `PrintWindow` 捕获的本进程窗口，不是 mockup |
| 图标/资源 | 复用原创新绘 ICO；manifest 增加 Common Controls v6 依赖 + DPI/asInvoker；`rsrc_windows_amd64.syso` 已重生成 |
| 发行包 | `release/CTZIP-0.6.0-windows-x64.zip`：`CTZIP.exe`、`cli/ctzip.exe`、`certs/CTZIP-Dev-CodeSigning.cer`、`QUICKSTART.txt`、`LICENSE`、`SHA256SUMS.txt` |
| 旧 0.3.0 | 其临时 profile 报错根因是 `%TEMP%` 不可写；该浏览器壳已整体移除，`release/CTZIP-0.3.0-windows-x64.zip` 已从工作树删除 |
| 测试 | 无 tag 全仓测试/vet、带 `ctzip_desktop` tag 的 `./cmd/ctzip` 测试/vet 均 exit 0；真实窗口已启动、切语言、切 Tab、关闭验证 |
| 未完成/限制 | 无安装器/自动更新/托盘/文件关联/单实例/语言持久化；代码签名为**自签开发证书**（无公开 CA 信任）；未外部审计；UOS/Linux 仍无原生桌面 exe |

## 1. 实际渲染截图

**中文（默认）**

![CTZIP 原生桌面版中文首屏](screenshots/native-zh.png)

**English**

![CTZIP native desktop English first screen](screenshots/native-en.png)

两张图均来自最终 `CTZIP.exe`（SHA-256 `ae2d6ab3…d151`）真实启动后的窗口截图。由于本会话的 CUA
`getScreenshot()` 对该窗口持续报 `WINDOW_CHANGED`，改用对本进程自身 HWND 的 `PrintWindow` 捕获；UI 操作与
可访问性检查则通过 CUA 完成。详见 §8.3。

## 2. 为什么改回原生界面，以及旧问题的处理

- 用户实测 0.3.0 双击时弹出“无法创建桌面模式临时浏览器配置目录 … `%TEMP%\ctzip-desktop-…`: Access is denied”。
  该报错来自旧浏览器壳对 `%TEMP%` 的依赖。新要求是**不依赖浏览器，做原生 GUI**。
- 本轮删除了旧桌面壳及测试：`desktop.go`、`desktop_windows.go`、`desktop_test.go`、`desktop_windows_test.go`。
  不再保留生成两个 `main` 的旧 `ctzip_desktop` 浏览器入口，也不再有 `--listen`、Edge/Chrome 发现、`--app`、
  临时 profile、Job Object、HTTP 服务或浏览器 fallback 的桌面路径。
- 新的 `ctzip_desktop` 入口仅由 `native_windows.go` 提供；`main_cli.go` 的 `//go:build !ctzip_desktop`
  CLI 入口、`ctzip gui` 的浏览器模式及 `gui.go`/HTML 资源保持给 CLI、Linux/UOS 可选使用，未改业务语义。
- 原生进程不创建临时目录、不写 `%TEMP%`；归档操作内部 staging 沿用 `run()` 已有的输出目录 staging 规则。

## 3. 原生架构

```text
CTZIP.exe (Windows GUI subsystem, one process)
  ├─ Walk/Win32 Common Controls v6: MainWindow + 4 TabPages + native dialogs
  ├─ native_windows.go: widgets, bindings, busy/result/key lifecycle
  ├─ native_logic.go: form -> argv, result mapping, key state (pure, tested)
  ├─ native_i18n.go: full zh/en dictionaries (pure, tested)
  └─ run(args, &stdout, &stderr)  (existing in-process CTZIP entry point)
```

- **无浏览器/无 WebView2**：四个 Tab 是 Win32 TabControl 的页面；LineEdit/TextEdit/ComboBox/ProgressBar 由
  Walk 包装的原生 common controls 创建。没有 HTML 渲染器、没有内置 HTTP 服务、没有回环端口。
- **同进程后端**：每个操作只在 Go goroutine 中调用 `run(args, &stdout, &stderr)`，捕获 stdout/stderr 与退出码；
  不启动 `ctzip.exe` 或任何其他程序。原生 `.ctar`、显式跨格式 extract、Portable Bridge、`key-unlock` 的原有
  密码学/格式/策略逻辑没有改动。
- **线程模型**：按钮回调、错误 `MsgBox`、文件对话框、key 确认、控件更新都在 Walk 的 UI 线程执行；耗时 `run`
  在 goroutine 中运行，完成后通过 `mw.Synchronize(...)` 回到 UI 线程更新状态、结果框、进度条和按钮。
- **串行化**：`busy` 状态在 UI 线程维护。操作开始后立即禁用除语言按钮、`清空 / 隐藏`（Key 标签）外的所有
  浏览/清空/操作按钮，进度条进入 marquee 模式；再次触发会被拒绝并显示“已有操作正在运行”。操作结束
  （成功或失败）后恢复按钮。
- **关闭保护**：操作进行中点击窗口关闭会被 `Closing()` 事件取消，并弹出“操作进行中；请等待完成后再关闭”
  的原生 MessageBox；操作完成后关闭窗口即退出。普通关闭没有确认框。
- **错误退出码**：`run()` 的 `2`（用法/校验）、`3`（认证）、`4`（格式）、`5`（I/O）、`6`（策略）、`7`（限额）、
  `8`（内部）原样用于状态前缀与结果框；不把错误吞成成功，也不改变 CLI 退出码映射。

## 4. 四个原生工作区与字段映射

主窗口约 1040×820（DPI 缩放后物理像素约 1040×867，最小 900×700），居中、可调整大小。顶部标题与
`中文 | English` 按钮；中间为四个 Tab；底部依次为状态 Label、进度条、只读结果框、两条安全声明和版本行。

### 4.1 安全归档 / Secure archive

| 控件 | 映射 |
|---|---|
| 源文件夹 LineEdit + 原生浏览目录 | `pack ... -- INPUT_DIR` |
| 收件人公钥多行 TextEdit（每行一个路径） | 逐行去空白/空行后，每个路径一个 `--to=<path>` |
| “添加公钥文件…”按钮 | 原生多选 `ShowOpenMultiple`；选中的路径追加到多行文本框（不覆盖已输入内容） |
| 输出 `.ctar` LineEdit + 原生保存对话框 | `--output=<path>`；保存对话框自动补 `.ctar`；CLI 再校验输出不得已存在 |
| 压缩配置 ComboBox（fast / balanced / max） | `--profile=fast|balanced|max`；默认 **balanced**，显示本地化级别说明 |
| 创建 / 清空 | 创建走以上参数；清空重置四个字段并把压缩配置恢复为 balanced |

### 4.2 打开与解压 / Open & Extract

| 控件 | 映射 |
|---|---|
| 归档文件 + 打开对话框 | `extract --input=<archive>`；过滤器覆盖 `.ctar/.zip/.tar/.7z/.rar` |
| 新的输出文件夹 + 浏览目录 | `--output=<newdir>`。浏览时选择父目录后自动填入不存在的 `ctzip-output` / `ctzip-output-N`，用户可编辑 |
| Vault 文件、Vault 口令文件 + 打开对话框 | `--vault=<file>`、`--passphrase-file=<file>` |
| 归档密码文件（可选） | `--password-file=<file>` |
| 最大解压量（可选） | `--max-output=<value>`（空则省略，沿用 CLI 默认） |
| 打开并解压 / 清空 | 调用 `extract`；清空重置全部字段并清除 Key 引用 |

UI 侧校验：归档与输出目录必填；归档名以 `.ctar`（不区分大小写）结尾时必须同时填写 Vault 与 Vault 口令文件；
任何情况下填写了 Vault 却没有口令文件也会报错。ZIP/TAR/7z/RAR 的识别、AES/密码、不覆盖、不递归等仍由
现有 `extract` 后端执行；界面文字说明这些边界。

### 4.3 WinRAR 便携导出 / WinRAR bridge

顶部只读说明框给出显眼警告：WinZip AES-256 AE-2（每文件 80-bit 认证标签）、文件名/结构可见、持有
Bridge Key 即可解密、无发送者认证；`.portable.zip` 不是与 `.ctar` 同等安全的存档。

| 控件 | 映射 |
|---|---|
| 输入类型 ComboBox | 文件夹 → portable ZIP，或已认证 `.ctar` → portable ZIP |
| 源文件夹 / 输入 `.ctar` 文件（对应行切换显示） | 目录模式放在 `--` 后；`.ctar` 模式 `--input=<ctar>` |
| 收件人公钥多行 + “添加公钥文件…” | 两种模式都使用 `--to=<path>`，至少一个（见下） |
| Vault / Vault 口令文件（仅 `.ctar` 模式显示、启用） | `--vault=<file>`、`--passphrase-file=<file>`，均必填 |
| 输出 `.portable.zip` + 保存对话框 | `--output=<path>`；保存对话框自动补 `.portable.zip`（若已有 `.zip` 则保留） |
| 导出便携 ZIP / 清空 | 调用 `export-portable`；成功后状态同时显示 ZIP 和自动推导的同名 `.ctkey` 路径 |

说明：**现有 CLI 的 `export-portable` 在 `.ctar` 输入模式下也要求至少一个 `--to` 公钥**（`loadBridgeRecipients`
语义未改），所以原生界面在两种输入模式下都要求收件人公钥。这与旧 GUI 的校验一致；`.ctar` 模式另外必须填
Vault 与口令文件。切换目录模式时隐藏的 Vault 字段不会进入 argv（测试覆盖）。

### 4.4 Bridge Key / 兼容口令

| 控件 | 映射 |
|---|---|
| `.ctkey` + 打开对话框 | `key-unlock --input=<ctkey>` |
| 可选 `.portable.zip` + 打开对话框 | `--portable=<zip>`（只读核对胶囊与 ZIP 成员） |
| Vault、Vault 口令文件 | `--vault=<file>`、`--passphrase-file=<file>`，均必填 |
| “仅验证” / “显示口令…” | 分别加 `--verify-only` / `--reveal`；两者互斥 |
| 只读 Key LineEdit + “复制” | 仅 reveal 成功且通过状态检查时写入；复制用 `walk.Clipboard().SetText` |
| “清空 / 隐藏” | 清空四个路径输入、清空只读 Key 栏并递增 key epoch |

`清空 / 隐藏` 始终可用（即使操作进行中），便于立即移除屏幕上的 Key；它不会中断正在运行的后端操作。

## 5. 双语、状态与原生文件对话框

- 字典位于 `native_i18n.go`：`nativeStrings("zh")` / `nativeStrings("en")` 各有相同的 90+ 个键；未 tag
  测试会逐键检查两边集合一致、非空，并核对 `.ctar`/`.portable.zip` 安全声明与关键按钮文案。
- 启动时默认中文；`CTZIP.exe --lang en` 可指定英文初值（不持久化，不写 `%APPDATA%`/INI；不保存任何字段或 Key）。
- 语言按钮在 UI 线程调用 `applyLanguage`：更新窗口标题、四个 Tab 标题、所有 Label/Button 文案、两个 ComboBox
  的可见选项、说明/警告框、页脚版本行和当前状态前缀；保留输入框值、压缩配置/输入类型选择和当前 Tab。
  对于 Tab 标题中的 `&`（英文 “Open & Extract”），显示时转义为 `&&`，避免 Win32 把它当助记符吞掉。
- 状态机 `nativeStatus` 支持 ready / working / cleared / success / failure / infoKey / detail；结果状态记录本次
  输出路径、自动推导 `.ctkey` 路径与 CLI 诊断；切换语言时重新渲染同一条状态的本地化前缀，不丢结果。
- 成功时状态为“完成 · 退出码 0”/“Done · exit code 0”，进度条到 100；失败为“失败 · 退出码 N”，并在只读结果框
  显示 stderr 诊断（无诊断时本地化提示）。`nativeBuildResult` 不改写 CLI 退出码。
- 原生文件对话框调用 Walk 的 `ShowOpen` / `ShowOpenMultiple` / `ShowSave` / `ShowBrowseFolder`，全部以主窗口为
  owner 在 UI 线程显示。过滤器与标题按当前语言生成；取消对话框不修改字段。对话框错误用状态条 + `MsgBox` 报告。

## 6. Bridge Key 生命周期与复制

`nativeKeyState` 保存 `value` 和一个单调递增的 `epoch`：

1. 任何 `verify` 或 `reveal` 开始前先 `clearKey()`：清空只读栏、清空内存引用并递增 epoch。
2. `reveal` 请求在真正开始前弹出原生 Yes/No MessageBox（默认按钮为 No）；选择 No 则只显示“密钥已隐藏”，
   不调用后端。
3. 操作开始时捕获当前 epoch。完成回调回到 UI 线程后，`Accept(epoch, key, reveal, onKeyTab)` 必须同时满足：
   reveal 操作、仍在 Bridge Key Tab、epoch 未变、stdout 是严格的一个 64 位小写 hex key。任何一项不满足都
   不显示、不保存 Key；若因切 Tab/编辑/清空造成 epoch 变化，状态显示“密钥结果已丢弃”。
4. 合法 reveal 成功时只把 key 写入只读 LineEdit 和 `keyState.value`；结果框只含安全 stderr 或空。验证模式、
   失败、格式异常的 reveal stdout 永不进入结果框/状态/标题。复制使用 `walk.Clipboard().SetText`，随后提示
   剪贴板由 OS/其他应用共享且不会自动清空。
5. 切换任意 Tab、在 `.ctkey`/配套 ZIP/Vault/口令字段中编辑、再次验证/显示、`清空 / 隐藏`、当前标签清空表单
   都会 `clearKey()`。Key 不写日志、不写文件、不发网络请求、不写窗口标题。
6. 已知边界：Go/JS 式字符串不能在 GC 前可靠擦除；上述是应用层清引用/DOM 栏位清空的最佳努力，不保证进程内存
   转储或页面/剪贴板以外的残留。原生界面没有剪贴板自动清空。

## 7. 图标、Manifest 与资源

| 文件（相对 `argoseal/cmd/ctzip`） | 说明 | 字节 | SHA-256 |
|---|---|---:|---|
| `assets/ctzip.ico` | 复用原创图标，16/32/48/64/128/256 六档；深青 `#0e7490` + 白色开口 C/压缩条 | 31,102 | `0b7236466fdbd699f0fc58f6b9511e8deeea299e33dbffbc189bff01197b22ee` |
| `assets/generate_icon.py` | Pillow 源脚本；本轮未改图标内容 | — | — |
| `assets/ctzip.manifest` | 0.4.0.0；**新增 Microsoft.Windows.Common-Controls 6.0.0.0 依赖**；保留 asInvoker、PerMonitorV2/DPI、longPathAware | 1,438 | `c474f274f30bd5d178d48f5f47ed2face4ff423fc7ea6a960f29c028ec3124d3` |
| `rsrc_windows_amd64.syso` | 用 rsrc v0.10.2 重新生成，仅 Windows/amd64 自动链接 | 33,186 | `f4676e990a1c105ed1d4c696b51a486a117b001240a1b76ea6b1f8c78af406ae` |

manifest 关键新增：

```xml
<dependency>
  <dependentAssembly>
    <assemblyIdentity type="win32" name="Microsoft.Windows.Common-Controls"
      version="6.0.0.0" processorArchitecture="*"
      publicKeyToken="6595b64144ccf1df" language="*"/>
  </dependentAssembly>
</dependency>
```

这是 Walk 获得现代主题原生控件所需的依赖；没有要求管理员（仍 `asInvoker`）。生成命令：

```powershell
..\_go-toolchain\go\bin\go.exe run github.com/akavel/rsrc@v0.10.2 `
  -ico cmd\ctzip\assets\ctzip.ico -manifest cmd\ctzip\assets\ctzip.manifest `
  -arch amd64 -o cmd\ctzip\rsrc_windows_amd64.syso
```

`rsrc` 仅构建期使用，没有加入 `go.mod`。`CTZIP.exe` 设置窗口图标时尝试 `walk.NewIconFromResourceId(1)`；
即使系统资源 ID 不匹配，exe 的 Explorer 图标/资源仍由 `.syso` 嵌入。最终 exe 的 Subsystem 验证见 §8.2。

## 8. 版本、构建与依赖

### 8.1 版本与源码范围

- `main.go`：`ctzipVersion = "0.4.0-native"`（上一轮已拆出的 `main_cli.go` 未改入口逻辑）。CLI 业务代码未改。
- 删除旧桌面浏览器壳的 4 个文件（见 §2）。
- 新增：`native_windows.go`（`windows && ctzip_desktop`，Walk UI + main）、`native_logic.go`（纯参数/结果/Key 逻辑）、
  `native_i18n.go`（完整 zh/en 字典）、`native_logic_test.go`（无 tag 测试 + tagged 包）。
- `gui.go`、`gui_assets/index.html`、`gui_assets/app.css`、`gui_assets/app.js` 本轮未改；`ctzip gui` 及 Linux/UOS
  浏览器模式仍在。`README.md`、`ROADMAP.md`、任何 design/review 文档未改，旧 `cantong-*` 与
  `SHA256SUMS-cantong.txt` 未改（重新核对 0 个哈希不一致）。
- `go.mod`/`go.sum`/`vendor`：新增 Walk 直接依赖 `github.com/lxn/walk v0.0.0-20210112085537-c389da54e794`、
  `github.com/lxn/win v0.0.0-20210218163916-a377121e959e`，间接 `gopkg.in/Knetic/govaluate.v3 v3.0.0`；执行过
  `go mod tidy` 与 `go mod vendor` 并成功。Go 版本仍 1.25.0（工具链 1.27.5），`golang.org/x/sys v0.40.0` 未升级。

### 8.2 构建与验证

环境：Windows/amd64，Go `1.27.5`（`_go-toolchain\go\bin\go.exe`），`CGO_ENABLED=0`，`-mod=vendor`，
`GOPATH=..\_gopath-desktop`、`GOMODCACHE=..\_gomodcache-desktop`、`GOCACHE=..\_gocache-desktop`，
`GOPROXY=https://proxy.golang.org,direct`、`GOSUMDB=sum.golang.org`，`TEMP/TMP=.tmp\ctzip-desktop`。

在 `argoseal/`：

```powershell
# 原生 Windows GUI subsystem，单文件
..\_go-toolchain\go\bin\go.exe build -mod=vendor -trimpath -tags ctzip_desktop `
  -ldflags "-H=windowsgui -s -w" -o ..\cantong-cipher\bin\CTZIP.exe .\cmd\ctzip

# Windows console CLI（仍为 ctzip-windows-amd64.exe）
..\_go-toolchain\go\bin\go.exe build -mod=vendor -trimpath -ldflags "-s -w" `
  -o ..\cantong-cipher\bin\ctzip-windows-amd64.exe .\cmd\ctzip

# Linux 4 个目标不带 ctzip_desktop tag，分别 GOOS=linux GOARCH=amd64|arm64|loong64|mips64le
```

PE 验证（读 DOS `e_lfanew` → PE signature → COFF machine → optional header magic/subsystem）：

```text
bin/CTZIP.exe:                machine=0x8664 (AMD64), optional_magic=0x20b (PE32+), Subsystem=2 (WINDOWS_GUI)
bin/ctzip-windows-amd64.exe:   machine=0x8664, PE32+, Subsystem=3 (WINDOWS_CUI)
```

`CTZIP.exe` 是真正的 Windows GUI-subsystem，双击不弹控制台；CLI Windows 仍是 console。构建后实际运行
`bin/ctzip-windows-amd64.exe --version` 与解压出的 `cli\ctzip.exe --version` 均为 `ctzip 0.4.0-native`。

### 8.3 最终二进制

| 文件（`cantong-cipher/bin/`） | 字节 | SHA-256 |
|---|---:|---|
| `CTZIP.exe` | 15,332,896 | `a81cbba94c4b72e68687044302787c884d2070f79c1cdd60da3a2e625c867cd8` |
| `ctzip-windows-amd64.exe` | 10,756,640 | `54db538a614c99119565ac48f17b7129acdaf3eb7fe518b34190395d90baf80c` |
| `ctzip-linux-amd64` | 10,375,328 | `03457bbf2ccfd44891e97fd9b98a265c6f37536f6384e0f2e486a3105b1d0f0b` |
| `ctzip-linux-arm64` | 9,568,416 | `e668e3282f59799eeb466ea55de36f50d3ec4f0d21e334081ec09f4671caddb5` |
| `ctzip-linux-loong64` | 10,158,240 | `dcc616ac1e3409daaa5f8c305c51c117b70726440f27d9bfc09c91180b013b5d` |
| `ctzip-linux-mips64le` | 11,468,960 | `cdf12ee900099dee59d6b1afa2e67bdf197d8445d93bed2ae64585f18cf22a49` |

`bin/SHA256SUMS-ctzip.txt` 已更新为以上 6 行（`CTZIP.exe` + 5 个 `ctzip-*`）；`SHA256SUMS-cantong.txt` 与旧
`cantong-*` 不变。Linux 目标仅交叉编译并计算哈希，未在 Linux/UOS 真机运行。

**可复现性修正（独立复核 L-1）**：复核发现发布后仅改过 `main_cli.go` 的注释，导致旧 Windows CLI 哈希
`e807841c…66fa` 与最终源码重建结果不一致（只差 `.note.go.buildid` 40 字节）；桌面 `CTZIP.exe` 因带 tag 不编译
`main_cli.go`，重建哈希一致。本轮用当前最终源码重新构建了**全部 5 个无 tag CLI 目标**（CGO_ENABLED=0、
`-mod=vendor -trimpath -ldflags "-s -w"`，同一 Go 1.27.5 工具链），上表为重建后哈希，`SHA256SUMS-ctzip.txt`
及发行 ZIP 已同步；`CTZIP.exe` 重建前后仍为 `ae2d6ab3…d151`，未变化。

### 8.4 Windows 发行 ZIP

`release/CTZIP-0.6.0-windows-x64.zip`：**10,432,312 字节**，SHA-256
**`af0ae5ba4a9bda8c09d2ae308076edd04ebd96357edfbd8af7b9c1065ff93da1`**。

> 2026-12-26 后续签名更新：Windows 两个 exe 已附项目自签开发证书的 Authenticode 签名，`CTZIP.exe` 与 CLI 的字节/哈希随之变化；Linux 产物未变。发行 ZIP 新增 `certs/CTZIP-Dev-CodeSigning.cer` 并更新签名说明和内部哈希。证书与限制详见 [SIGNING.md](SIGNING.md)。

```text
CTZIP.exe           # 原生 GUI，解压后双击；已附自签开发 Authenticode 签名
cli\ctzip.exe       # 控制台 CLI；已附自签开发 Authenticode 签名
certs\CTZIP-Dev-CodeSigning.cer  # 签名证书公钥（非公开可信 CA）
QUICKSTART.txt      # 0.4.0 原生版中英说明、安全模型、代码签名提示
LICENSE             # Apache-2.0（取自工作区 CantongCipher-repo\LICENSE）
SHA256SUMS.txt      # 包内其它 5 个成员的 SHA-256
```

布局仍按 lead 确认的方式（根目录 GUI、`cli\ctzip.exe`）避免 Windows 大小写不敏感导致两个 exe 相互覆盖。
包内容解压到 `.tmp\ctzip-native\extract-test` 后核对：

| 成员 | 字节 | SHA-256 | 内层校验 |
|---|---:|---|---|
| `CTZIP.exe` | 15,332,896 | `a81cbba9…7cd8` | 一致；Subsystem=2；已签名 |
| `cli/ctzip.exe` | 10,756,640 | `54db538a…b80c` | 一致；Subsystem=3；已签名 |
| `certs/CTZIP-Dev-CodeSigning.cer` | 1,154 | `203e959a6792cccf9409c82b43223484c2963f82782ec27ad5cd12ff9c200e36` | 一致 |
| `QUICKSTART.txt` | 5,167 | `3ea2183723cc1845a442e8c3308d7606d0ff841a5942d2fa5bf5160c8b69bdb3` | 一致 |
| `LICENSE` | 11,358 | `cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30` | 一致 |
| `SHA256SUMS.txt` | 409 | `de9155e81b7bc7c31da11793f77115c6458749a59ef3ed38f840b1869370e74c` | — |

ZIP 内没有密钥、profile、构建缓存或日志；旧的 0.3.0 ZIP 已从 `release/` 移除（仅保留 0.4.0 发行包）。

## 9. 测试与真实运行证据

### 9.1 自动化测试（最终结果）

| 命令 | 结果 |
|---|---|
| `go test -mod=vendor -count=1 ./...` | **exit 0**：`argoseal` 14.947s、`cmd/argoseal` 3.631s、`cmd/ctzip` 5.027s、`internal/cantong` 10.713s、`internal/privatefs` 0.023s；其余无测试包正常 |
| `go vet -mod=vendor ./...` | **exit 0** |
| `go test -mod=vendor -tags ctzip_desktop -count=1 ./cmd/ctzip` | **exit 0**（4.068s；带 tag 的全部 `cmd/ctzip` 测试） |
| `go vet -mod=vendor -tags ctzip_desktop ./cmd/ctzip` | **exit 0** |
| `go test -mod=vendor -tags ctzip_desktop -run 'TestNative\|TestParseNative' -v ./cmd/ctzip` | **exit 0**：本轮 10 个新顶层测试 + 原有 `TestNativePackUnpackExtractCompatibility` 均 PASS |
| `go mod tidy` / `go mod vendor` | **exit 0**，Walk/win/govaluate 已入 vendor；随后所有构建和测试均带 `-mod=vendor` 通过 |

本轮新增的 10 个原生测试（前 9 个无 tag 也运行；`native_logic_test.go`）：

1. `TestNativeDictionariesCompleteAndBilingual`：中英字典键集合完全一致、90+ 键非空、关键安全/按钮/Confirm 文案存在，语言切换确实改变文案。
2. `TestParseNativeArgs`：默认 zh；`--lang en/zh`；`--help`/`--version`；非法语言、旧 `--listen`、位置参数、未知选项均拒绝；用法文本。
3. `TestNativePackArgs`：收件人按行去空白/空行、`--to`/`--output`/`--profile`、`--` 后源目录；fast/balanced/max/默认映射；必填/扩展名/数量上限错误键。
4. `TestNativeExtractArgs`：原生 `.ctar` 的 Vault+口令必填、第三方 ZIP 不要求 Vault、可选密码文件与 max-output、`.CTAR` 大小写、字段映射。
5. `TestNativeBridgeArgs`：目录模式不泄露隐藏 Vault 字段；`.ctar` 模式 `--input`/`--vault`/`--passphrase-file`；两种模式都要求 `--to`；输出 `.zip` 和必填错误。
6. `TestNativeUnlockArgs`：verify-only 与 reveal 互斥、`--portable`、必填字段。
7. `TestNativeBuildResultKeyHandling`：合法 reveal 的 key 只在专用 `Key` 字段、绝不在 Output/Message；verify 无 key；大小写/长度/前后缀异常 stdout 一律拒绝且不回显；失败/无诊断的退出码与错误键。
8. `TestNativeKeyStateClearing`：非 Key Tab 不接收 key；`Clear()` 清值并递增 epoch；切换/编辑造成的 epoch 变化丢弃挂起 reveal；verify-only 不保存 key。
9. `TestNativeEnsureExtensions`：`.ctar`、`.portable.zip` 自动补全（含大小写）与 Tab 标题 `&` 转义。
10. `TestNativeWorkflowEndToEnd`：把原生按钮生成的 argv 送入真实 `run()`：pack → extract 并核对恢复内容 → 目录模式 export-portable 并确认 `.ctkey` → 仅验证（`CTK1 OK`、无 key）→ reveal（合法 64 hex，Output/Message 不含 key）。

未 tag 的普通全仓测试也编译并运行了 `native_logic.go`、`native_i18n.go` 的测试，证明新增依赖/逻辑没有改变 CLI 行为；
`ctzip --version` 现为 `0.4.0-native`。

### 9.2 PE、图标与 ZIP 验证

- `CTZIP.exe` `Subsystem=2`、`machine=0x8664`、PE32+；Windows CLI `Subsystem=3`（见 §8.2）。
- 资源对象/图标/manifest 哈希见 §7；ZIP 解压后 `CTZIP.exe` 与 `cli\ctzip.exe` 哈希分别等于对应的 `bin` 文件，
  且彼此不同；内层 5 个 SHA-256 全部核对通过。签名后 PE 资源仍保留（签名附加在 PE 中）。
- `zipfile.testzip()` 无坏成员；ZIP 成员名使用 `cli/ctzip.exe`，在 Windows 解压为 `cli\ctzip.exe`。

### 9.3 真实窗口运行（最终构建）

使用 CUA 的 `cua.getApp(<绝对路径>)` 启动最终 `bin\CTZIP.exe`（非测试替身），实际观察到：

1. `cua.getWindows()` 返回 `appName: CTZIP`、标题 `CTZIP — 本地加密归档`、窗口 bounds 1026×860（窗口矩形约
   1040×867，位于桌面居中位置）；CUA 可访问性树可见 Win32 控件：`TabWidget`、四个 `TabItem`、`Edit`、
   `Document`、`ComboBox`、`PushButton`、`ProgressBar`、标题栏控制按钮。窗口截图见 §1。
2. 通过 CUA 调用 `English` 按钮（`Invoke`）后，窗口标题变为 `CTZIP — Local encrypted archives`，四个 Tab
   变为 `Secure archive` / `Open & Extract` / `WinRAR bridge` / `Bridge Key / passphrase`，字段标签、说明框、
   按钮、状态 “Ready.”、压缩配置选项及底部声明均切换为英文；输入字段值保留（第一次测试时输入的路径仍在）。
3. 通过 CUA 的 `SelectionItem.Select` 切换过四个 Tab；在 WinRAR bridge 页把输入类型切到
   “Authenticated .ctar → portable ZIP” 后，UIA 实际出现 `Input .ctar file:`、`Vault file:`、
   `Vault passphrase file:` 三行，目录输入行隐藏；切回目录模式后隐藏行不占位。Bridge Key 页实际显示只读 Key 栏
   （空）、“Verify only”、“Reveal key…”、“Copy（禁用）”、“Clear / hide”。
4. 点击标题栏的关闭按钮（CUA `Invoke`）后窗口列表清空，进程正常退出（无错误对话框、无遗留 `CTZIP` 进程）。
   上述启动/切语言/关闭最终构建实际做了两轮（锁定前和最终 close-guard 构建）；切四个 Tab 与 bridge 模式在
   少 closing guard 的同一 UI 构建上实测，最终构建重新启动、切英文、截图并关闭。
5. 运行期间没有启动 Edge/Chrome 或打开本地 HTTP 端口，也没有创建 `ctzip-desktop-*` 临时 profile 目录；
   原生 UI 完全由 `CTZIP.exe` 自身进程内的 Walk 控件构成。可用性树中未出现浏览器/网页控件。

证据边界：

- **CUA `getScreenshot()` 对两个构建均持续返回 `WINDOW_CHANGED`**（窗口矩形与可访问性树 bounds 有边框/DPI 差），
  所以截图由 Python ctypes `PrintWindow` 直接捕获本进程的 HWND 到 PNG，再以 `read_image` 检查；不是全屏截图，
  也没有读取其他应用的窗口。截图显示正常中文/英文布局、原生控件与字体。
- 本轮没有用真实鼠标在窗口内填写全部表单并点击 Create/Extract；CUA 的窗口定向 `click`/`paste` 对多行
  TextEdit 未能落入文本（焦点未进入子 Edit），遵循 CUA 限制未改用系统级合成输入。因此真实窗口主要验证了
  启动、绘制、双语实时切换、Tab 切换、bridge 模式切换与关闭；按钮回调所依赖的字段 → argv → `run()` → 结果/状态
  路径由 `TestNativeWorkflowEndToEnd`（真实后端、进程内）和结果/Key 状态单元测试覆盖，不冒充完整人工点击验收。
- 文件对话框（打开/保存/多选/选择文件夹）、`MsgBox` 确认/错误框、Key reveal 对话框、复制到剪贴板、操作中关闭
  保护未在真实窗口逐项点击；它们使用 Walk 标准原生控件，代码路径已编译，Key/结果逻辑由单元测试覆盖。完整人工
  验收仍建议由 lead/用户在一台普通 Windows 桌面完成。
- 未检测到旧 0.3.0 错误弹窗（旧 exe 已替换，旧发行 ZIP 已删除）；旧目录 `.tmp\ctzip-desktop` 中仅保留测试日志。

## 10. 已知限制与未完成项

1. **无安装器/自动更新/开始菜单或快捷方式；代码签名为项目自签开发证书**：`CTZIP.exe` 是便携单文件，
   已附项目自签开发证书的 Authenticode 签名（SHA-256 + 时间戳，见 [SIGNING.md](SIGNING.md)）；它不属于公开可信 CA，
   SmartScreen/杀软仍可能显示“未知发布者”或拦截，需用户从可信来源获取并核对哈希/证书。没有卸载器、托盘、单实例锁、
   文件关联/右键菜单、拖放到 exe、崩溃上报。
2. **操作中不可取消/无真实进度**：只显示 marquee 进度条和“处理中…”；关闭窗口在 busy 时被阻止，用户需等待
   `run()` 完成（时长由后端和 --max-output 等决定）。没有取消 API；不改现有后端语义。
3. **字段在 busy 时可编辑**：按钮已禁用且本次操作使用开始时构造的 argv，所以不会改变正在运行的操作；但 UI
   不锁输入框。文件对话框按钮也禁用，避免在操作中叠加模态对话框。语言按钮仍可切换；切换 Tab/编辑 Key 字段
   会使进行中的 reveal 结果被丢弃。
4. **语言不持久化**：每次启动默认中文或按 `--lang en`；不写 INI/注册表/APPDATA，不保存路径或 Key。页面里
   当前输入在本次进程关闭后不保留。
5. **原生控件/系统主题依赖**：Walk 版本较旧（2021）；UI 使用 Common Controls v6 与系统 DPI/字体，外观随
   Windows 主题变化。当前只构建 Windows/amd64，未做 32 位/arm64 Windows 或高对比度/键盘全流程人工验收。
6. **UOS/Linux 无桌面 exe**：`ctzip gui` 浏览器模式仍在 CLI 中；4 个 Linux 二进制只交叉编译，未真机验证。
   `README.md`/`ROADMAP.md`/旧 GUI 文档版本注记由 lead 单独整合，本轮未改。
7. **安全边界不变**：不是沙箱；本机同用户恶意程序、屏幕捕获、键盘记录、浏览器/剪贴板共享仍不在防护范围。
   原生 UI 不新增密码学；遗留 Medium 资源上限和 Portable Bridge 的降级限制同 GUI/CTZIP 文档。未外部审计。
8. **Key 内存擦除**：Go 字符串/GC 不做可靠零化；`clearKey()` 与 `nativeKeyState` 只保证界面引用被清除、
   挂起 reveal 不会重新出现。`nativeBuildResult` 的局部 stdout 字符串在 GC 前仍可能存在于堆中；未声称内存
   取证级清除。Key 不写日志/文件/网络，复制后剪贴板由 OS/其他应用共享且不会自动清空。
9. **错误文本**：后端 stderr 诊断原文主要为中文（与 CLI 一致）；状态前缀/按钮/框标题本地化，结果详情保留
   原文。输入路径可能出现在诊断中，但 Key/口令不应出现（reveal 成功只出 key 到只读栏，失败不回显 stdout）。

## 11. 本轮文件清单

新增：

- `argoseal/cmd/ctzip/native_windows.go`
- `argoseal/cmd/ctzip/native_logic.go`
- `argoseal/cmd/ctzip/native_i18n.go`
- `argoseal/cmd/ctzip/native_logic_test.go`
- `cantong-cipher/screenshots/native-zh.png`
- `cantong-cipher/screenshots/native-en.png`
- `cantong-cipher/release/CTZIP-0.4.0-windows-x64.zip`

修改：

- `argoseal/cmd/ctzip/main.go`（版本 0.4.0-native；其余业务不变）
- `argoseal/cmd/ctzip/main_cli.go`（仅注释指向 native_windows.go）
- `argoseal/cmd/ctzip/assets/ctzip.manifest`（Common Controls v6 + 0.4.0.0）
- `argoseal/cmd/ctzip/rsrc_windows_amd64.syso`（用新 manifest 重生成）
- `argoseal/go.mod`、`argoseal/go.sum`、`argoseal/vendor/`（Walk/win/govaluate 及 `modules.txt`）
- `cantong-cipher/DESKTOP.md`（重写为原生版）
- `cantong-cipher/bin/CTZIP.exe`、`ctzip-windows-amd64.exe`、4 个 `ctzip-linux-*`、`SHA256SUMS-ctzip.txt`

删除：

- `argoseal/cmd/ctzip/desktop.go`、`desktop_windows.go`、`desktop_test.go`、`desktop_windows_test.go`
  （0.3.0 浏览器壳；没有旧 `ctzip_desktop` main 残留）
- `cantong-cipher/release/CTZIP-0.3.0-windows-x64.zip`（避免误下载；历史见 git/lead 记录）

未改：`README.md`、`ROADMAP.md`、`GUI.md`、旧 review/design 文档、`gui_assets/*`、`gui.go`、归档/加密/CLI
业务代码、旧 `cantong-*` 与 `SHA256SUMS-cantong.txt`、图标源内容。测试日志/构建脚本位于工作区
`.tmp\ctzip-native\` 与 `.tmp\ctzip-desktop\`，不是发行物。
