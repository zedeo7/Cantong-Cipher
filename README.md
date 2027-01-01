# Cantong Cipher · 参同密码

**面向高安全、高压缩与可审计归档的开放研究项目。**

[中文](#中文) | [English](#english)

## 中文

Cantong Cipher（参同密码）是一套开放源码的归档加密研究项目，围绕认证加密、混合后量子接收者、高压缩归档以及与现有工具的互操作性展开。项目包含一个可用的稳定归档线、一个处于密码分析阶段的实验线，以及面向最终用户的 CTZIP 桌面与命令行软件。

### 项目组成

- **Cantong-S / A2-S** — 稳定归档线。保险库口令经 Argon2id 解锁本地 Vault；每个归档使用独立的随机 Archive Key；接收者槽使用 X-Wing（X25519 + ML-KEM-768）；载荷使用 XChaCha20-Poly1305、分块认证与带认证的 Footer。规范、KAT、Go 参考实现与 v3.0.0 验证证据位于 [`argoseal/`](argoseal/README.md)。
- **Cantong-X / T64-2** — 实验算法线。在相同信封内研究 64 字节宽的公开置换 `P_T` 与 Even–Mansour 外壳。该线处于 G3 密码分析阶段，默认关闭，尚未经过 G4/G5，未进入默认产品路径。
- **CTZIP** — 开源加密压缩软件。提供 Windows 原生桌面客户端和命令行工具，支持原生 `.ctar` 归档、常见归档格式解压，以及通过 `.ctkey` 胶囊交付的 WinRAR 兼容便携副本。

### Windows 客户端

Windows 用户可下载便携发行包并直接双击 `CTZIP.exe`：

[**下载 CTZIP 0.6.0 文献透镜版**](cantong-cipher/release/CTZIP-0.6.0-windows-x64.zip)

- 单文件原生 Win32 界面（Walk 控件），无需浏览器、WebView、外部运行时或控制台窗口。
- 中文与 English 可实时切换，覆盖标签、按钮、选项、对话框与状态文本。
- 五个工作区：安全归档、打开与解压、WinRAR 便携导出、Bridge Key / 兼容口令、文献检索（Literature Lens）。
- 原生文件与文件夹对话框、后台执行与进度提示、显式确认后显示 Bridge Key、切换或编辑时清除。
- Windows 可执行文件附有项目自签开发证书的 Authenticode 签名（SHA-256 + 时间戳）。该证书未列入 Windows 公开信任根，SmartScreen 仍可能提示未知发布者；详情与验证方式见 [SIGNING.md](cantong-cipher/SIGNING.md)。

![CTZIP 文献透镜原生 Windows 界面](cantong-cipher/screenshots/native-lens-zh.png)

Linux 与统信 UOS 目前提供纯 Go 命令行与本地浏览器模式 `ctzip gui`。预编译目标覆盖 amd64、arm64、loong64、mips64le；这些目标只完成了交叉编译与构建检查，尚需真实 Linux/UOS 机器验收。

### 主要能力

- **原生 `.ctar` 归档**：A2-S 信封内的 CTP1 头与单一 xz/LZMA2 solid 流，整个 tar 使用同一字典窗口，实现跨文件压缩。容器同时提供严格的元数据、解码上限、私有暂存与原子提交。
- **多格式解压**：结构化识别 `.ctar`、`.zip`、`.tar`、`.7z` 与 RAR4/RAR5；支持常见 WinZip AES ZIP、加密 7z 与加密 RAR。ZipCrypto、混合加密/明文 ZIP 与不安全的路径会被拒绝。
- **WinRAR 兼容便携副本**：显式导出 `*.portable.zip`（WinZip AES-256 AE-2）与 `*.portable.ctkey`（A2-S 封装的 256 位 Bridge Key 与清单）。接收者用 Vault 显示 Key 后可在 WinRAR 中打开便携副本。该副本采用标准归档加密，安全强度低于原生 `.ctar`。
- **文献透镜（CTZIP Lens）**：面向 `.ctar` 中纯文本文档的加密文献检索。通过 Vault 在内存中流式认证与读取文本，提供全文检索、列出文本文件和直接读取指定文件，支持 UTF-8 与 GBK/GB18030 自动识别、子串/正则与大小写选项。原生桌面和浏览器版 `ctzip gui` 都提供 Lens 页签；命令行使用 `--queries-file` 可在一次扫描中匹配最多 256 个关键词。归档成员不会解压到磁盘，结果只在整份归档的 Footer、xz 流与 tar 全部验证通过后输出。合成 16.8 MB 语料上，10 个关键词分别调用约 59.3 秒，一次多关键词扫描约 6.6 秒（约 9 倍；端到端时间主要来自 Argon2id 与固实 xz 解码）。
- **跨平台核心**：纯 Go、CGO-free 的核心可交叉编译到 Windows 与 Linux 多种架构；没有第三方压缩器运行时依赖。

### 研究进展

Cantong-X 的公开结果与证据保存在 [`argoseal/review/`](argoseal/review/)。当前主要结论如下：

- `B_byte(Λ) = B_lin(Λ) = 20` 已由双求解器 MILP 认证；`B_bit(Λ)` 仍为 `20 ≤ B ≤ 32` 的开放问题。
- 全空间 GF(2)-线性中心化子与线性不变子空间已经闭合；G3.8 将仿射对称研究推进到仿射超平面与一个 12 维自然平移候选空间，并对该候选空间做了穷尽检验，排除了其中的非平凡交换与反演候选。全空间仿射与非线性对称仍开放。
- 全轮 trail 方向仍无严格的 20 轮界；G3.8 的代数次数传播、积分 cube 与有限样本差分/线性筛选给出阴性结果，相关样本结果不能当作安全性证明。
- G3.8 给出了固定公开 Header 下的 2-query 支持集区分器（输入密钥支持集至多 2^256，离线约 2^256 工作量）。在“随机置换 + 密钥独立”的条件归约中，KI 项下界为 1−2^-256，使 2-query 条件上界在 2^256 工作量下失去具体内容：真实世界必接受，理想随机置换下假接受概率 ≤2^256/(2^512−1)，优势 >1−2^-255。该区分器需要裸 EM 访问，未构成对 CTZIP 外层 AEAD 的实际攻击，也未优于 256 位 Archive Key 穷举；T64-2 仍为实验线并默认关闭，实际全轮 EM/PRP 安全仍开放，进入默认路径需要新的 G4/G5。

### 安全边界

- 本项目属于研究软件，尚未经过同行评审或外部安全审计。
- Cantong-X / T64-2 仍处于 G3，默认关闭；其 G4 状态为 NO-GO。当前安全产品路径只使用 Cantong-S。
- 压缩能够减小密文体积、简化资源管理并支持认证元数据与限额；密码学强度来自经过评审的原语与构造。压缩长度侧信道、Vault 单点、缺乏静态前向保密等已知边界仍然适用。
- CTZIP 的 7z 读取对 LZMA1/LZMA2 字典设有 64 MiB/coder 上限；AES ZIP 对单个成员的声明压缩大小设有 256 MiB 上限。PPMd、聚合内存、solid CPU 与 AES ZIP 整段缓冲等残余资源风险仍在，当前版本属于内部实验原型。
- Windows 代码签名使用项目自签开发证书，尚未取得公开可信 CA 的签名证书；SmartScreen 可能继续提示。

### 文档入口

- [项目预印本（PDF）](cantong-cipher/papers/Cantong-Cipher-Preprint-2026-12-26.pdf) · [路线图](cantong-cipher/ROADMAP.md) · [安全策略](SECURITY.md)
- [CTZIP Windows 原生桌面版](cantong-cipher/DESKTOP.md) · [CTZIP 架构与格式设计](cantong-cipher/design/CTZIP-DESIGN.md) · [CTZIP 实现记录](cantong-cipher/CTZIP-P0-IMPLEMENTATION.md)
- [CTZIP 文献透镜（Lens）](cantong-cipher/LENS.md) · [原生文献检索页签](cantong-cipher/LENS-GUI.md)
- [浏览器 Lens 页签](cantong-cipher/LENS-WEBUI.md) · [检索加速与基准](cantong-cipher/LENS-SPEED.md)
- [CTZIP Lens 独立复核](cantong-cipher/CTZIP-LENS-REVIEW.md)
- [浏览器 Lens 与检索加速复核](cantong-cipher/CTZIP-LENS-WEBUI-REVIEW.md)
- [浏览器图形界面](cantong-cipher/GUI.md) · [CTZIP 互操作夹具](cantong-cipher/design/CTZIP-INTEROP-NOTES.md) · [代码签名](cantong-cipher/SIGNING.md)
- [独立复核](cantong-cipher/CTZIP-REVIEW.md) · [GUI 与加固复核](cantong-cipher/CTZIP-GUI-REVIEW.md) · [原生桌面复核](cantong-cipher/CTZIP-NATIVE-REVIEW.md)
- [G3.8 仿射/非线性对称](argoseal/review/G3.8_AFFINE_NONLINEAR.md) · [G3.8 全轮迹](argoseal/review/G3.8_FULLROUND_TRAILS.md) · [G3.8 Even–Mansour](argoseal/review/G3.8_EM_FIXED_PT.md) · [G3.8 复核](argoseal/review/G3.8_REFEREE.md)
- [Cantong-X G3.9 研究计划](cantong-cipher/design/CANTONG-X-G3.9-PLAN.md)
- [Cantong-X G3.9 执行结果](cantong-cipher/design/CANTONG-X-G3.9-EXECUTION.md) · [G3.9 独立复核](argoseal/review/G3.9_REFEREE.md)
- [Cantong-X G3.10 EM DP2 候选](cantong-cipher/design/CANTONG-X-G3.10-DP2.md) · [G3.10 独立复核](argoseal/review/G3.10_REFEREE.md)
- [Cantong-X G3.11 H512 与缩轮 trail](cantong-cipher/design/CANTONG-X-G3.11-EXECUTION.md) · [G3.11 独立复核](argoseal/review/G3.11_REFEREE.md)
- [Cantong-X G3.12 H512 规范 v1.1、KAT 与 G4 游戏](cantong-cipher/design/CANTONG-X-G3.12-EXECUTION.md) · [G3.12 独立复核](argoseal/review/G3.12_REFEREE.md)
- [Cantong-X G3.13 G4 证明冲刺与数学障碍](cantong-cipher/design/CANTONG-X-G3.13-EXECUTION.md) · [G3.13 独立复核](argoseal/review/G3.13_REFEREE.md)
- [Cantong-X G3.14 三个障碍的修复](cantong-cipher/design/CANTONG-X-G3.14-EXECUTION.md) · [G3.14 独立复核](argoseal/review/G3.14_REFEREE.md)
- [Cantong-X G3.15 研究方向：Cantong-X-RP](cantong-cipher/design/CANTONG-X-G3.15-PLAN.md)
- [A2 规范](argoseal/docs/SPEC-A2.md) · [参考实现与构建说明](argoseal/README.md)

### 仓库结构

```text
cantong-cipher/   项目文档、预印本、CTZIP 界面/格式/设计、截图、发行包与证书
argoseal/         A2/T1 参考实现、规范、测试、评审、G3 研究与小型证据
```

### 许可与引用

项目以 **Apache License 2.0** 发布，见 [LICENSE](LICENSE)。引用信息见 [CITATION.cff](CITATION.cff)。研究预印本提供了完整的构造、参数、实验与局限说明。

## English

Cantong Cipher is an open-source research project working toward high-security, high-compression and auditable archive encryption. It combines authenticated encryption, hybrid post-quantum recipients, solid compression, and interoperability with established archive tools. The repository includes a usable stable archive line, an experimental cryptanalysis line, and the CTZIP desktop and command-line software.

### Components

- **Cantong-S / A2-S** — the stable archive line. A Vault passphrase unlocks the local identity with Argon2id; each archive has an independent random Archive Key; recipient slots use X-Wing (X25519 + ML-KEM-768); payloads use XChaCha20-Poly1305 with block authentication, AAD-bound records, and an authenticated Footer. Specifications, KATs, a Go reference implementation, and v3.0.0 verification evidence live in [`argoseal/`](argoseal/README.md).
- **Cantong-X / T64-2** — the experimental algorithm line. It studies a 64-byte public permutation `P_T` with an Even–Mansour wrapper inside the same envelope. This line is in G3 cryptanalysis, disabled by default, and has not passed G4/G5. It stays outside the default product path.
- **CTZIP** — the open-source encrypted-compression software. It provides a native Windows desktop client and a command-line tool for native `.ctar` archives, common archive extraction, and WinRAR-compatible portable copies delivered through a `.ctkey` capsule.

### Windows client

Windows users can download the portable package and open `CTZIP.exe` directly:

[**Download CTZIP 0.6.0 Literature Lens**](cantong-cipher/release/CTZIP-0.6.0-windows-x64.zip)

- A single native Win32 application (Walk controls), with no browser, WebView, external runtime, or console window.
- Live switching between 中文 and English across labels, buttons, options, dialogs, and status text.
- Five workspaces: Secure archive, Open & Extract, WinRAR bridge, Bridge Key / passphrase, and Literature Lens.
- Native file and folder dialogs, background execution with progress and busy protection, explicit confirmation before showing a Bridge Key, and clearing when switching or editing.
- The Windows executables carry an Authenticode signature made with the project's self-signed development certificate (SHA-256 + timestamp). The certificate is not in the public Windows trust roots, so SmartScreen may still show an unknown-publisher warning; see [SIGNING.md](cantong-cipher/SIGNING.md) for details and verification.

[English native screenshot](cantong-cipher/screenshots/native-en.png).

Linux and UOS currently have a pure-Go command-line tool and a local browser mode (`ctzip gui`). Prebuilt CLI targets cover amd64, arm64, loong64, and mips64le; these have only been cross-compiled and build-checked, and still need validation on real Linux/UOS machines.

### Capabilities

- **Native `.ctar` archives**: an A2-S envelope containing a CTP1 header and a single xz/LZMA2 solid stream. The whole tar shares one dictionary window, giving cross-file compression. The container provides strict metadata, decode limits, private staging, and atomic commit.
- **Multi-format extraction**: structural detection of `.ctar`, `.zip`, `.tar`, `.7z`, and RAR4/RAR5, including common WinZip AES ZIP, encrypted 7z, and encrypted RAR archives. ZipCrypto, mixed encrypted/plain ZIPs, and unsafe paths are rejected.
- **WinRAR-compatible portable copies**: explicit export of `*.portable.zip` (WinZip AES-256 AE-2) and `*.portable.ctkey` (an A2-S-wrapped 256-bit Bridge Key and manifest). After revealing the key with the Vault, the recipient can open the portable copy in WinRAR. This copy uses standard archive encryption and offers lower assurance than native `.ctar`.
- **Literature Lens (CTZIP Lens)**: encrypted literature search for plain-text documents in `.ctar` archives. With a Vault, CTZIP streams authentication and reads text in memory, offering full-text search, listing text files, and reading a selected file, with automatic UTF-8 and GBK/GB18030 decoding, substring/regex matching, and case options. The native desktop and browser GUI (`ctzip gui`) both provide a Lens workspace; the CLI can match up to 256 keywords in one scan with `--queries-file`. Archive members are never extracted to disk, and results appear only after the Footer, xz stream, and tar have been fully verified. On a synthetic 16.8 MB corpus, ten keywords took about 59.3 seconds as separate calls and about 6.6 seconds in one multi-keyword scan (about 9×; end-to-end time is dominated by Argon2id and solid xz decoding).
- **Portable core**: the pure-Go, CGO-free core cross-compiles to multiple Windows and Linux architectures and requires no third-party compressor at runtime.

### Research status

Public results and evidence for Cantong-X are collected under [`argoseal/review/`](argoseal/review/). Highlights:

- `B_byte(Λ) = B_lin(Λ) = 20` is closed with a two-solver MILP certificate; `B_bit(Λ)` remains open with `20 ≤ B ≤ 32`.
- The full-space GF(2)-linear centralizer and linear invariant subspaces are closed. G3.8 advances the affine study to affine hyperplane partitions and exhaustively tests a 12-dimensional natural translation candidate space, excluding its non-trivial translation and inversion candidates. Full-space affine and nonlinear symmetry remain open.
- No strict full-round bound is known for trails. G3.8 supplies negative finite-sample and structural results from algebraic-degree propagation, integral cubes, and differential/linear screening; these observations are not security proofs.
- G3.8 gives a two-query support-set distinguisher for a fixed public Header (the input-key support has size at most 2^256, with about 2^256 offline work). In the random-permutation + key-independence conditional reduction, the KI term has lower bound 1−2^-256, leaving no concrete content in the two-query bound at the 2^256 work level: acceptance always occurs in the real world, while an ideal random permutation accepts with probability ≤2^256/(2^512−1), giving advantage >1−2^-255. The distinguisher requires raw EM access, does not constitute a practical attack on CTZIP's outer AEAD, and does not beat exhaustive search over the 256-bit Archive Key. T64-2 remains experimental and disabled by default; full-round EM/PRP security remains open, and adoption would require a new G4/G5.

### Security boundaries

- This is research software. It has not undergone peer review or an external security audit.
- Cantong-X / T64-2 remains at G3 and is disabled by default; its G4 status is NO-GO. The current product path uses Cantong-S.
- Compression reduces ciphertext size, simplifies resource management, and supports authenticated metadata and limits. Cryptographic strength comes from reviewed primitives and constructions. Known boundaries include compression length side channels, the Vault as a single point, and the absence of static forward secrecy.
- CTZIP's 7z reader caps LZMA1/LZMA2 dictionaries at 64 MiB per coder; its AES ZIP path caps each member's declared compressed size at 256 MiB. Residual resource risks remain for PPMd, aggregate memory, solid-stream CPU use, and full-member AES ZIP buffering. This release is an internal experimental prototype.
- The Windows code-signing certificate is self-signed and development-only; a publicly trusted CA certificate is still outstanding, so SmartScreen may warn.

### Documentation

- [Preprint (PDF)](cantong-cipher/papers/Cantong-Cipher-Preprint-2026-12-26.pdf) · [Roadmap](cantong-cipher/ROADMAP.md) · [Security policy](SECURITY.md)
- [CTZIP Windows desktop](cantong-cipher/DESKTOP.md) · [CTZIP design](cantong-cipher/design/CTZIP-DESIGN.md) · [CTZIP implementation](cantong-cipher/CTZIP-P0-IMPLEMENTATION.md)
- [CTZIP Literature Lens](cantong-cipher/LENS.md) · [Native Lens workspace](cantong-cipher/LENS-GUI.md)
- [Browser Lens tab](cantong-cipher/LENS-WEBUI.md) · [Search acceleration and benchmarks](cantong-cipher/LENS-SPEED.md)
- [CTZIP Lens independent review](cantong-cipher/CTZIP-LENS-REVIEW.md)
- [Browser Lens and acceleration review](cantong-cipher/CTZIP-LENS-WEBUI-REVIEW.md)
- [Browser GUI](cantong-cipher/GUI.md) · [Interop fixtures](cantong-cipher/design/CTZIP-INTEROP-NOTES.md) · [Code signing](cantong-cipher/SIGNING.md)
- [Independent review](cantong-cipher/CTZIP-REVIEW.md) · [GUI and hardening review](cantong-cipher/CTZIP-GUI-REVIEW.md) · [Native desktop review](cantong-cipher/CTZIP-NATIVE-REVIEW.md)
- [G3.8 affine/nonlinear symmetry](argoseal/review/G3.8_AFFINE_NONLINEAR.md) · [G3.8 full-round trails](argoseal/review/G3.8_FULLROUND_TRAILS.md) · [G3.8 Even–Mansour](argoseal/review/G3.8_EM_FIXED_PT.md) · [G3.8 referee](argoseal/review/G3.8_REFEREE.md)
- [Cantong-X G3.9 research plan](cantong-cipher/design/CANTONG-X-G3.9-PLAN.md)
- [Cantong-X G3.9 execution results](cantong-cipher/design/CANTONG-X-G3.9-EXECUTION.md) · [G3.9 independent review](argoseal/review/G3.9_REFEREE.md)
- [Cantong-X G3.10 EM DP2 candidate](cantong-cipher/design/CANTONG-X-G3.10-DP2.md) · [G3.10 independent review](argoseal/review/G3.10_REFEREE.md)
- [Cantong-X G3.11 H512 and reduced-round trails](cantong-cipher/design/CANTONG-X-G3.11-EXECUTION.md) · [G3.11 independent review](argoseal/review/G3.11_REFEREE.md)
- [Cantong-X G3.12 H512 spec v1.1, KAT and G4 game](cantong-cipher/design/CANTONG-X-G3.12-EXECUTION.md) · [G3.12 independent review](argoseal/review/G3.12_REFEREE.md)
- [Cantong-X G3.13 G4 proof sprint and mathematical obstructions](cantong-cipher/design/CANTONG-X-G3.13-EXECUTION.md) · [G3.13 independent review](argoseal/review/G3.13_REFEREE.md)
- [Cantong-X G3.14 fixes for the three obstructions](cantong-cipher/design/CANTONG-X-G3.14-EXECUTION.md) · [G3.14 independent review](argoseal/review/G3.14_REFEREE.md)
- [Cantong-X G3.15 research direction: Cantong-X-RP](cantong-cipher/design/CANTONG-X-G3.15-PLAN.md)
- [A2 specification](argoseal/docs/SPEC-A2.md) · [Reference implementation](argoseal/README.md)

### Repository layout

```text
cantong-cipher/   Project docs, preprint, CTZIP UI/format/design, screenshots, release package, certificate
argoseal/         A2/T1 reference implementation, specs, tests, reviews, G3 research, and small evidence sets
```

### License and citation

Released under the **Apache License 2.0**; see [LICENSE](LICENSE). Citation metadata is in [CITATION.cff](CITATION.cff). The preprint describes the constructions, parameters, experiments, and limitations in full.
