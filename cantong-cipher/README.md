# 参同密码 / Cantong Cipher

> **下一代高安全、高压缩归档加密研究计划**  
> 2026-12-26 阶段快照 · 研究预印本，未经同行评审或外部密码学审计

**Cantong Cipher（参同密码）** 是一个双平面归档加密框架：**Cantong-S** 用一次性口令解锁的 Vault、X-Wing（X25519 + ML-KEM-768）混合接收者、每归档随机 AK、压缩帧与 XChaCha20-Poly1305 提供可部署的稳定骨架；**Cantong-X** 在同一信封内研究 64 字节宽块的 Even–Mansour 张量层 T64-2/TEM-512 rev.1。稳定平面与实验平面共享格式与工程，但**实验平面在 G3–G5 完成前不得作为默认路径**。

## 先读

- **[Cantong Cipher 研究预印本（中文）](papers/Cantong-Cipher-Preprint-2026-12-26.md)** — 汇总 2026-12-25/26 的全部设计、A2-S/A2-X 实现、G3.1–G3.6 分析、形式化结果、证据等级、局限与路线图。
- 同文 DOCX/PDF（若已生成）：`papers/Cantong-Cipher-Preprint-2026-12-26.docx` / `.pdf`。
- [命名说明：参同密码 / Cantong Cipher](NAMING.md)
- [路线图（G3.7 起至下一代算法）](ROADMAP.md)
- **新（2026-12-26 后续）**：[7z 压缩研究与极简软件设计](design/CANTONG-7Z-DESIGN.md) · [cantong 加密压缩原型实现与验证](PROTOTYPE.md) · [原型独立复核报告](PROTOTYPE-REVIEW.md) · 预编译原型在 [bin/](bin/)

## 最新进展：cantong 加密压缩原型（`0.1.0-prototype`）

为了把“高压缩”真正做出来，新增了纯 Go、CGO-free 的 **`cantong`** 原型（源码在 `argoseal/cmd/cantong/`，二进制在 [bin/](bin/)）：

```powershell
cantong pack   --to me.recipient.json -o docs.ctar --level 5 DIR
cantong unpack -i docs.ctar -o DIR.restored --vault me.avlt --passphrase-file pass.txt
```

- 外层仍是**未改动的 Cantong-S / A2-S（`ARGSEAL3` suite 4，opaque payload）**，Vault/X-Wing/XChaCha20-Poly1305 安全骨架完全复用；不把实验性的 T64-2 放进压缩数据路径。
- 加密载荷内是 **CTP1 10 字节头 + 单一 xz/LZMA2 流包裹的确定性 tar**（`github.com/ulikunitz/xz v0.5.18`，纯 Go）。整个 tar 一个 solid 流，字典窗口跨文件/跨原 1 MiB 边界；这是向 7-Zip 学习的第一阶段。
- 默认 level 5（16 MiB 字典）；`pack` 只写 CTP1 codec=1，`unpack` 显式按 CTP1 选码、`SingleStream`/`DictCap`/独立 `--max-output`/安全 tar 提取/私有 staging；仅完整 Footer、xz EOF 与限额全部通过后才提交新目录。
- 实测（Windows/amd64，重复源码语料 570 文件、9,133,302 B）：`cantong` 默认 705,454 B，旧 `a2pack --compress auto/zstd` 2,874,763 B、DEFLATE 3,382,523 B；对未重复源码树约比旧 `a2pack auto` 小 2.8%（单次采样）。数字证据可复核性被独立复核列为 Low（缺固定基准脚本/原始记录），不是产品性能承诺；限制和 UOS 矩阵见 [PROTOTYPE.md](PROTOTYPE.md) 与 [原型复核](PROTOTYPE-REVIEW.md)。
- 已知限制：无 `vault-init/vault-pub`、不支持单文件/管道/随机访问/多卷；Linux 产物仅交叉编译，未在真实 UOS/Linux 运行；尚未外部审计。后续 v4 草案（原始 LZMA2 块、BCJ 可选、逻辑内容流、加密 manifest）见 [设计报告](design/CANTONG-7Z-DESIGN.md)，**不是已实现格式**。

## CTZIP P0：可运行的实验原型（2026-12-26 后续）

- 设计：[CTZIP 总体架构决策](design/CTZIP-DESIGN.md) · [压缩升级与安全边界](design/CTZIP-COMPRESSION.md) · [WinRAR/后端可行性](design/CTZIP-FEASIBILITY.md)
- 实现与证据：[CTZIP P0 实现记录](CTZIP-P0-IMPLEMENTATION.md) · [独立复核](CTZIP-REVIEW.md) · [外部格式互操作夹具/结果](design/CTZIP-INTEROP-NOTES.md)
- **硬结论**：WinRAR 不识别 ARGSEAL3/A2-S，也没有自定义解密插件。若要求 WinRAR 直接解出原文，最后防线必然是标准 AES 容器；X-Wing/Vault/XChaCha 只能保护桥接口令，**不能同时保持为原文的最后防线**。
- **双轨实现**：默认原生 `.ctar` 保持 Cantong-S（suite 4 + CTP1/LZMA2 solid）；只有显式 `ctzip export-portable` 生成独立降级副本 **`name.portable.zip`**（WinZip AES-256 AE-2）+ **`name.portable.ctkey`**（A2-S 封装的 256-bit Bridge Key + manifest 胶囊）。`ctzip key-unlock --reveal` 显示 64 位 hex 口令供 WinRAR 输入；默认/`--verify-only` 不显示。`.portable.7z` 的 7z AES 仅设计后备，P0 未实现。
- **P0 命令**：`ctzip pack/unpack`（原生 `.ctar`，与旧 cantong 兼容）、`ctzip extract`（原生 `.ctar` 必须走 A2-S；结构化识别 tar/zip/7z/RAR4/5，含 WinZip AES ZIP AE-1/AE-2、加密 7z、加密 RAR；明确拒绝 ZipCrypto/混合加密明文 ZIP）、`export-portable`、`key-unlock`。`inspect` 未实现；`ctzip` 源码 `argoseal/cmd/ctzip`，共享核心 `argoseal/internal/cantong`；预编译二进制在 [bin/](bin/)（5 个 ctzip 目标 + 旧 cantong 目标）。
- **测试/互操作**：`go test -mod=vendor ./...`、`go vet` 通过；独立夹具探针 **22/22**（含 WinRAR 6.00 CLI 生成的 AES ZIP、WinRAR/7z 加密头 7z/RAR5、BCJ 7z、ZipCrypto 拒绝），独立 7-Zip 21.07 可解我们导出的 `.portable.zip`，pyzipper 未测；**本机 WinRAR 6.00 CLI 已实测打开 CTZIP 导出的 `.portable.zip`：`t`/`x` exit 0，9 文件/9 目录/2315 B，全部 SHA-256 一致**（见 [WinRAR CLI 验证](design/CTZIP-WINRAR-CLI-VALIDATION.md)）；**未做 WinRAR GUI/7.13+、UOS/Linux 真机或外部审计**。
- **独立复核最终状态**：0 Blocker / 0 High；H-1（7z 不校 CRC/错口令可提交）、M-1（混合加密/明文 ZIP 注入）、L-1/L-2 已修复并复跑。仍保留 2 个 Medium：M-2 7z 字典/KDF/内存无硬上限；M-3 AES ZIP 认证前整段密文缓冲（`--max-output` 只限明文/输出）。因此仅作为**内部实验原型**，不能称生产/已审计/不受信归档安全沙箱；WinRAR 兼容条款请以 `CTZIP-REVIEW.md` 和 `CTZIP-P0-IMPLEMENTATION.md` 为准。

## CTZIP P1：双语图形界面与资源加固（2026-12-26 后续）

- **启动**：`ctzip gui`（默认只绑定 `127.0.0.1:0` 并尝试打开默认浏览器；`--listen 127.0.0.1:PORT`、`--no-open`、`--lang zh|en` 可选）。这是内嵌纯 Go 的**本地浏览器图形界面**，不是原生窗口/系统文件对话框；无 Qt/WebView/第三方 GUI 依赖。窗口在浏览器里，内核/资源完全来自本地二进制。
- **界面**：4 个工作区——安全归档（目录 + 多收件人公钥 + quick/balanced/max → `.ctar`）、打开与解压（`.ctar` 用 Vault/口令；第三方 `.zip/.tar/.7z/.rar` 可选密码文件）、WinRAR 便携导出（目录或已认证 `.ctar` → `.portable.zip` + `.ctkey`）、Bridge Key（验证或显式 reveal）；**中文 | English** 实时切换、默认中文、记住语言偏好，表单状态不因切换丢失；内置路径浏览模态框；警告/状态/错误文案双语；[中文首屏](screenshots/gui-zh.png) / [English first screen](screenshots/gui-en.png) 已由无头 Chrome 实际渲染（仅首屏，完整交互验收未做）。
- **安全设计**：仅回环监听 + Host/Origin/Sec-Fetch 校验；每会话 32B CSPRNG token（`X-CTZIP-Token`、常量时间比较，URL fragment 传递且 JS `history.replaceState` 清掉）；精确 CSP（无内联/无 eval/无外部资源）；请求体 128 KiB 上限与 JSON 字段严格校验；action 白名单（pack/extract/export_portable/unlock）及单操作互斥；无 shell；浏览路径拒绝 `..`/控制字符/相对路径/符号链接；默认/verify-only 不返回 key，只有显式 Reveal 且前端二次确认后才在受保护字段显示 64-hex；不清进 localStorage/console/URL；密钥 DOM 在切换/隐藏/编辑/`pagehide` 时清空。GUI 强制要求 Vault `passphrase_file` 以避免 HTTP 请求卡在终端口令提示。
- **资源加固（部分缓解）**：7z 本地 fork 对 LZMA1/LZMA2 字典各加 **64 MiB/coder 硬上限**（超过 exit 7；AES KDF exponent 上游已有 24 上限）；AES ZIP 对单个成员声明压缩大小加 **256 MiB 上限**（超过 exit 7，不提交）。真实测试 `LZMA2:96m`/`LZMA:66m` 拒绝、64 MiB 边界通过、AES ZIP 超限与谎报大小拒绝。未关闭的风险：7z 的 PPMd/其他 codec、头解析、多 coder/folder 聚合内存、solid CPU/KDF 总次数无归档级硬上限；AES ZIP 仍整段缓冲，256 MiB 只是单成员上界，无全归档/进程内存上限。
- **复核**：[CTZIP GUI 实现记录](GUI.md) · [资源加固报告](CTZIP-HARDENING.md) · [P1 独立复核](CTZIP-GUI-REVIEW.md)。复核结果：**0 Blocker / 0 High**；新增 2 个 Low（自动打开浏览器时 token 短暂出现在子进程 argv；vendor 再生成多两份文档）；P0 的 M-2/M-3 降为**部分缓解**但仍为 Medium。**已用无头 Chrome 实际渲染中/英首屏截图**；真实浏览器中的模态框/焦点/剪贴板/多标签完整人工验收未做；UOS/Linux 真机、WinRAR GUI/7.13+、fuzz、外部审计仍未做。当前仍仅作为内部实验原型。

## CTZIP P2/P3：Windows 原生桌面可执行（`0.4.0-native`）

- **`CTZIP.exe`**（`0.4.0-native`）：单文件 Windows x64 **GUI-subsystem** 可执行（PE Subsystem=2，无控制台窗）。双击直接打开**原生 Win32 窗口**（Walk 控件），无需终端、无需浏览器、无需 Edge/Chrome/WebView2、无需本地 HTTP 服务或 `%TEMP%` 临时浏览器配置目录。
- 四个原生 Tab：安全归档（创建 `.ctar`：源目录、多行收件人公钥、压缩配置、输出 `.ctar`）、打开与解压（`.ctar` 用 Vault+口令文件；zip/tar/7z/RAR 自动识别、可选密码文件）、WinRAR bridge（目录或已认证 `.ctar` → `.portable.zip` + `.ctkey`，均需收件人公钥，ctar 模式另需 Vault）、Bridge Key（仅验证或确认后显式显示）。原生文件/目录选择对话框；`中文 | English` 实时切换全部标签/按钮/Tab/状态/对话框；后台执行现有 `run()`，模态进度/禁止并发，关闭时若忙碌会提示等待；Key 只读显示、确认后显示、切换/编辑/清空时清除。
- **旧浏览器壳已删除**：上一版 `CTZIP.exe` 依赖 Edge/Chrome `--app` 和 `%TEMP%` profile，导致用户报告 `Access is denied`；该桌面路径不再存在。浏览器 `ctzip gui` 仅作为 UOS/Linux/无原生界面平台的保留入口。
- **发行**：[CTZIP-0.4.0-windows-x64.zip](release/CTZIP-0.4.0-windows-x64.zip)（`CTZIP.exe` 原生、`cli/ctzip.exe`、QUICKSTART、LICENSE、SHA256SUMS）；Windows 大小写不敏感，CLI 位于 `cli\ctzip.exe`。旧 0.3.0 浏览器版发行包已从工作树移除（git 历史与旧 tag 保留）。图标/资源：自绘 6 档 ICO + manifest（Common Controls v6/PerMonitorV2/asInvoker）。
- **验证**：无 tag 与 `-tags ctzip_desktop` 的 Go 测试/vet；Walk 原生窗口实际启动（CUA/UIA 看到 Tab/Edit/ComboBox/Button，实际切换 English 并保留字段，切换四 Tab、关闭窗口、无残留进程）；两份独立环境打印窗口截图（[中文](screenshots/native-zh.png) / [English](screenshots/native-en.png)）；真实 `run()` pack→extract→export→verify→reveal 端到端测试；PE subsystem=2、资源/图标/发行 ZIP/重建哈希核对。**未完整鼠标操作所有文件对话框/确认框/复制/长操作关闭等人工验收**；未代码签名（SmartScreen 可能提示），无安装器/自动更新/托盘/文件关联/单实例/语言持久化；未在 UOS/Linux 真机运行，UOS/Linux 仍用 `ctzip gui`。独立复核见 [CTZIP-NATIVE-REVIEW.md](CTZIP-NATIVE-REVIEW.md)；旧 [CTZIP-DESKTOP-REVIEW.md](CTZIP-DESKTOP-REVIEW.md) 仅针对已废弃的浏览器壳，保留为历史。文档：[DESKTOP.md](DESKTOP.md)。

## 当前结论（一句话版）

- **Cantong-S**：功能、CLI、格式与 Go 测试已完成，作为 v3.0.0 参考实现（旧代码标识仍为 `argoseal`/`ARGSEAL3`）。尚无人类外部密码学审计；无静态前向保密；Vault 是单点；压缩存在长度侧信道。
- **Cantong-X / T64-2 rev.1**：实现、KAT、可逆性、受限统计与对称性分析通过；**G3 仍 PARTIAL/OPEN**。`B_byte(Λ)=B_lin(Λ)=20` 已由双求解器/MILP 闭合；`B_bit(Λ)` 仍 `20 ≤ B ≤ 32` 且 OPEN；GF(2)-线性对称已用 0-轨道张成定理完全闭合；仿射/非线性、全轮 trail、实际 EM 归约均 OPEN。**不得将 T64-2 宣称为已证明安全、后量子 PRP 或默认启用。**
- 下一步：G3.7 已把 P1 的 s=4 的 8 个 cube 报告为 UNSAT（DRUP 留证，RUP 未完整验证）、P3 增至 23,993 条割但主问题仍 Optimal 20；覆盖 32/240，**B_bit 仍 OPEN [20,32]**（见 [ROADMAP](ROADMAP.md) 与预印本附记）。稳定线可独立先行外部审计；最终目标是一个**高安全（可审计、标准化原语、可验证构造） + 高压缩（zstd/DEFLATE 逐帧、低开销）**的下一代归档算法。

## 参考实现与证据

现有 v3.0.0 参考实现、规范、测试、评审和全部原始日志位于 [`../argoseal/`](../argoseal/README.md)：

- 规范：[A2 规范](../argoseal/docs/SPEC-A2.md) · [T1/T1X 规范](../argoseal/docs/SPEC-T1.md) · [A1 规范](../argoseal/docs/SPEC.md)
- 阶段报告：[G3.6 汇总](../argoseal/review/G3.6_REPORT.md) · [G3.5 EM](../argoseal/review/G3.5_EM_REPORT.md) · [G3.4](../argoseal/review/G3.4_REPORT.md) · [G3.3](../argoseal/review/G3.3_REPORT.md) · [G3.2](../argoseal/review/G3.2_REPORT.md) · [G3.1](../argoseal/review/G3_T64_2_REPORT.md)
- 原始构建：[v3.0.0 发布包](../argoseal/release/argoseal-v3.0.0.zip) · [G3.6 分析包](../argoseal/release/argoseal-G3.6-analysis.zip)
- 复现入口：`../argoseal/README.md`（Go 1.25+，vendor；`a2*` 命令；`selftest`；三层 Python CLI 套件；独立协议复核脚本）。

## 命名与兼容

对外使用 **参同密码 / Cantong Cipher**；现有二进制、格式魔数和 Go 模块仍保留 `argoseal` / `ARGSEAL3` / `a2*` 作为历史与兼容标识（详见 [NAMING.md](NAMING.md)）。这不是偷偷改名：旧归档/旧命令继续有效；完整代码包与格式后缀的重命名将在兼容层和外部评审之后进行。

## 目录

```text
cantong-cipher/
  README.md          本页
  NAMING.md          名称、寓意、旧标识关系、备选
  ROADMAP.md         从 G3.7 到 G4/G5/G6 与下一代算法的路线
  PROTOTYPE.md       cantong 0.1.0-prototype 用法、格式、测试、基准与限制
  PROTOTYPE-REVIEW.md 独立复核（无未关闭 Blocker/High/Medium；F-01 已修复，余 Low 基准可复核性）
  design/            7z 压缩设计 CANTONG-7Z-DESIGN.md + 研究数据
  bin/               cantong 预编译原型（Windows + Linux 多架构）
  papers/            预印本 Markdown + DOCX/PDF
```

> 研究性声明：本计划中的 T64-2/TEM-512 是**实验研究候选**，不是生产密码算法。任何“安全/通过/可部署”的说法必须以独立、可复现的 G3/G4/G5 证据为前提；在证据不足时，正确结论就是 OPEN。
