# 参同密码 / Cantong Cipher 路线图（2026-12-26 起）

> 北极星：一个 **高安全、高压缩、可审计、可离线使用**的下一代归档加密算法家族。  
> 当前工作名 **Cantong Cipher**；稳定线 Cantong-S（suite 4）已有参考实现，实验张量线 Cantong-X（suite 5，T64-2/TEM-512 rev.1）仍处于 G3。

## 0. 不再做的事

- 不把“未发现攻击”写成安全证明；不把 timeout/UNKNOWN 写成 UNSAT。
- 不在没有外部人类评审的情况下把 T64-2 设为默认或声称“后量子 PRP”。
- 不通过无限加层/加轮“修到通过”；候选失败则记录并回到设计。
- 不把 Zstd/DEFLATE 压缩说成加密；不隐藏压缩长度侧信道。
- 不在没有兼容层的情况下悄悄改格式魔数或破坏旧归档。

## 1. 已完成的可交付基线（截至 2026-12-26）

- **Cantong-S（A2-S）**：Vault（Argon2id 一次）+ X-Wing 多接收者 + 随机 AK + XChaCha20-Poly1305 + T1 压缩帧/Footer；Go 参考实现、CLI、格式规范、向量、独立黑盒测试、评审与发布二进制 v3.0.0。
- **Cantong-X（A2-X）**：A2-S + T64-2/TEM-512 rev.1（C20c/Λ/P_T + EM）实验层；显式 `--experimental`，非默认。
- **G3.1–G3.6 分析**：
  - B_byte(Λ)=B_lin(Λ)=20 闭合（solver-certified MILP：HiGHS + OR-Tools CP-SAT；正确 48 组 MDS 活动约束）。
  - B_bit(Λ) 当前 `20 ≤ B_bit ≤ 32`，OPEN；C_bit 偶码（K31≡K≤30）；s≤3 的 24 个 cube 局部 UNSAT/DRUP（RUP 9/24 完成）；无 <32 见证。
  - Λ 的 GF(256)/GF(2) 中心化子、65 个 GF(256) 不变子空间、GF(2) 中心化子维数 4096、Fix(Λ) 256 个常量块、GF(2)-不变子空间精确计数。
  - C20c/P_T 的**全部 GF(2)-线性交换子与线性不变子空间闭合**（0-轨道张成定理）；仿射/非线性仍 OPEN。
  - EM 定理级：随机 P 的经典条件界、固定公开 P 无通用 PRP 归约（Q=1 反例）、条件组合与密钥编排审计；H_full 依赖 AK（含 raw AK 的 header_tag），实际 EM 安全未证明。
  - G3.6 六条 B_bit 路线全部执行，P1 局部 DRUP、P2 MaxSAT、P3 Benders、P4 代数、P5 偶码、P6 搜索；独立裁判复核。

## 2. 当前前沿：G3.7（已启动，2026-12-26）

| 工作线 | 目标 | 成功判据 | 状态 |
|---|---|---|---|
| G3.7 P1 | 把 cube 分治从 s≤3 扩到 s≥4；改进证明/缓存/并行 | 更多 s 类得到可检查证的 DRUP/第二求解器证据；不把局部当全局 | **s=4 的 8/8 个 WLOG cube 在 K≤30 下 UNSAT，生成 8 个 DRUP（25,917,377 行，2.66 GB）；RUP 0/8 完整通过（7/8 部分检查≥400k additions 无失败），整体覆盖 32/240；s≥5 未启动**（子智能体报告，独立终审待做） |
| G3.7 P3 | rank-aware/更强主问题与割，覆盖更多 s+t 类 | 新割合法；理想为完整闭合 B_bit=32 | 新增 10,926 条 sound 层子集割（去重后总计 23,993 行，第二套 GF(2) 实现复核 0 bad）；加回主问题仍 **Optimal 20**，无新下界；s+t=20 未穷尽（子智能体报告） |
| 理论线 | 低符号重码字分类、编码论界、仿射/非线性对称 | 可证明结论或明确 OPEN | 延续 G3.6 |
| 独立裁判 | 每个新主张复核 | 无新过度声称；证据等级明确 | 持续 |

**停止规则**：每条线超出预算仍 UNKNOWN 就记录，不无限加时；若若干轮仍无结构性进展，应改换问题表述/架构，而非继续消耗同一搜索。

**G3.7 首批快照（2026-12-26 更晚）**：P1 已把 s=4 的 8 个 WLOG cube 全部证为 UNSAT（DRUP 留证；RUP 未完成完整独立检查，因此证据等级为 solver/DRUP-produced，部分 RUP 支持），K≤30 的 `(w0,s)` 网格覆盖由 24/240 提升到 **32/240**，s≥5 未开始。P3 新割把并集提升到 23,993 行，主问题重放仍 Optimal 20，**B_bit 仍 OPEN [20,32]、无新下界、无 <32 见证**。这些是子智能体收尾报告，尚未经独立终审；不可比 G3.3/G3.4 的已闭合结论。

## 2C. G3.8（2026-12-26 后续，`T64-2` 仍 EXPERIMENTAL、默认关闭）

- 报告：[G3.8 仿射/非线性对称](../argoseal/review/G3.8_AFFINE_NONLINEAR.md) · [G3.8 全轮迹](../argoseal/review/G3.8_FULLROUND_TRAILS.md) · [G3.8 固定公开 P_T 的 EM](../argoseal/review/G3.8_EM_FIXED_PT.md) · [独立复核](../argoseal/review/G3.8_REFEREE.md)。
- **EM（proof，条件边界）**：固定公开 Header 时，`K_in` 的支持集至多 2^256；存在 2-query 支持集区分器（离线 ≤2^256 次 KDF + ≤2^257 次正向 P_T，真实世界必接受；理想随机置换下假接受 ≤2^256/(2^512−1)、优势 >1−2^-255）。这使“随机 P + KI”条件归约在 2^256 工作量下失去具体内容（KI 项 ≥1−2^-256），但不是对 A2-X 外层 AEAD 的实际攻击，也不优于 256-bit AK 穷举；实际全轮 EM/PRP 安全仍 OPEN。独立复核已确认证明与 toy 结果。
- **仿射（proof 有限类）**：`h²`-轨道张成证书证明 `P_T`、`C20c` 没有保持或交换的仿射超平面划分（只覆盖余维 1）；自然 12 维平移候选 U 的全部 4095 个非零候选及 1024 随机样本中，q=1 交换子与 q=-1 反演子均 0 幸存；`a=0` 的线性反演由秩 511 证书排除。初版 q=-1 实现方向错误已作废并修正（`superseded_qm1_wrong/`、报告 §9）；全空间 `C_aff(P_T)`、一般仿射共轭/两侧等变与非线性对称仍 OPEN，未给出 `C_aff(P_T)={I}`。`Λ` 的 255 个仿射超平面划分保持性不能直接外推到 `P_T`。
- **全轮迹（NEGATIVE / OPEN）**：E1 逐位代数次数上界传播在第 1 轮即饱和到 512（平凡上界）；E2 26 个 cube、约 6.9M 次求值，无 all-zero cube；E3 有限差分/线性/旋转/重量筛选无信号。全部阴性样本不构成 20 轮 trail/差分/线性界；仍无严格全轮结果。建议停止扩展随机 cube/spot 搜索，下一最小路线是先做可验证的小轮 ARX-SAT/MILP 基准并才考虑扩到全轮。
- **结论不变**：G3 仍 PARTIAL/OPEN、G4 NO-GO；T64-2 为 suite 5 实验线、默认关闭。没有新 B_bit 界、区分器用于实际 AEAD 或可用非线性对称。

**G3.9 研究计划（小步、可证伪、可落地）**：[CANTONG-X-G3.9-PLAN.md](design/CANTONG-X-G3.9-PLAN.md)。优先级为 EM 白化密钥熵修复方案 → 缩轮可校准 trail 基准 → 一次有界的仿射/非线性延伸 → 只有过 G4 才进入新 suite；每个工作包都有预算、交付物与停止条件。

**G3.9 执行结果（2026-12-26）**：[CANTONG-X-G3.9-EXECUTION.md](design/CANTONG-X-G3.9-EXECUTION.md)。EM X-Seed 的 AK/X-Wing 封装被独立红队与总复核判为 BLOCKER，原“支持集到 2^512”结论已撤回；无 r≤3 trail 解；Λ 得到初等联合界（相邻层和≥5、总和≥25，边界 B_byte=20 仍为 imported），仿射对合 8,160 类全部阴性。G3.9 = PARTIAL/OPEN，G4 仍 NO-GO，T64-2 仍 EXPERIMENTAL / suite 5 / 默认关闭；本轮只落地报告/脚本/复核，不改生产。

**G3.10 EM 白化密钥 DP2（2026-12-30）**：[CANTONG-X-G3.10-DP2.md](design/CANTONG-X-G3.10-DP2.md)。X-Seed-DP2 canonical v1（每接收者两次独立 X-Wing、双 HMAC 掩码、联合 HMAC-SHA512 tag、secret-key HMAC）在窄模型下把 G3.8 的 2-query 支持集攻击从约 2^256 推到约 2^512；但整体受 X-Wing 约 128-bit、AK 256-bit、known-X 2^256 MITM、固定公开 P_T 等限制。判定 **CONDITIONAL CANDIDATE / OPEN-G4**；G4 仍 NO-GO，suite 6 不冻结/不实现，suite 5 默认关闭，生产未改。

**G3.11 H512 + 缩轮 trail（2026-12-30）**：[CANTONG-X-G3.11-EXECUTION.md](design/CANTONG-X-G3.11-EXECUTION.md)。单 512-bit-key HMAC-SHA512 掩码 H512 在明示 PRF 模型中移除 DP2 的已知-X 2^256 两表 MITM（通用约 2^512），成为新的 primary conditional candidate；z3 solver 成功给出 raw C20 r1 min weight 0（概率1高比特线性结构）、r1 单bit=2、r2 任意=2；r2 单bit ≥20、r3 ≥4 仍 OPEN。仅 raw C20 r≤2，未涉及 P_T/20轮；G4仍 NO-GO，suite 6 不冻结/不实现，生产未改。

**G3.12 H512 规范 v1.1 + KAT + G4 游戏（2026-12-30）**：[CANTONG-X-G3.12-EXECUTION.md](design/CANTONG-X-G3.12-EXECUTION.md)。X 归档级共享、零基 ctx、统一大端收口；规范检查 41/41，Python/Go/独立第三实现核心 KAT 一致。G4 仅有随机 P + 组合 jPRF 的条件归约/游戏，真实 HMAC、固定 P_T、完整 Header A6、多目标紧界仍 OPEN；撤回旧多目标 2^504（逐槽 ctx/nonce 不同，成本仍约2^512）。KEM 上限仍 X-Wing ~128-bit；G4 NO-GO，suites6 不冻结/不实现、生产未改。

**G3.13 G4 证明冲刺（2026-12-30）**：[CANTONG-X-G3.13-EXECUTION.md](design/CANTONG-X-G3.13-EXECUTION.md)。条件定理：ideal jPRF + random P + CT-only 下 H512 的 random-P 两-key EM 归约，q_E=2 项 min{1,4q_P/2^512}；support-only EM 界被 C1/C2 反例否定；固定公开 P_T 有 P=id 反例且随机-P 模型不能迁移；Codex 外部数学输入用于 joint-PRF/EM 基准。**G4 仍 NO-GO；条件理论/小 n toy，不生产。**

**G3.14 三个障碍修复（2026-12-30）**：[CANTONG-X-G3.14-EXECUTION.md](design/CANTONG-X-G3.14-EXECUTION.md)。H512 canonical v1.2（K_ak=Trunc32(HMAC-SHA512)，suite7/transform4，核心标签/v1、信封/AK标签/v2）消除跨哈希 joint 障碍，KAT三方一致；support-only 反例只适用于受限/相关密钥模型，不适用于真实独立均匀 X；固定 P_T 只能走理想置换假设、换 keyed 标准原语、放弃独立 EM 或继续 P_T-specific 证明。**G4 NO-GO；v1.2 条件候选，不生产。**
**G3.15 新研究方向 Cantong-X-RP（2027-01-01）**：[CANTONG-X-G3.15-PLAN.md](design/CANTONG-X-G3.15-PLAN.md)。下一阶段改为**每归档采样公开随机置换 P_pub（Threefish-512 类/标准 wide-block 备选）**，把随机-P EM 归约从“证明固定 P_T 随机性”改为可审查的 ideal-cipher/PRP 假设 + H512 v1.2；计划包含 R0 形式化、R1 原语审查、R2 格式、R3 参考实现/KAT、R4 独立评审；失败回退为放弃独立 EM 层。**计划，不是结果；G4 仍 NO-GO。**

## 2A. 高压缩工作流（2026-12-26 后续，独立于 G3）

- **设计**：[CANTONG-7Z-DESIGN.md](design/CANTONG-7Z-DESIGN.md) 已梳理 7z 的 LZMA2 solid、BCJ/BCJ2、Delta、PPMd、BZip2、DEFLATE、zstd 的取舍；建议第一阶段只采用 **LZMA2 solid**（保留 raw/DEFLATE/zstd），BCJ x86/ARM64 只作为后续可选过滤器，PPMd/BZip2/Delta/BCJ2 不进入首版 v4；不采用 7z AES/容器。设计还给出独立 **CANTONG4/version4/suite6** 草案（加密 manifest、逻辑内容流、块级格式），**未冻结、未实现**。
- **原型**：[PROTOTYPE.md](PROTOTYPE.md) 与 `argoseal/cmd/cantong/` 实现 `cantong 0.1.0-prototype`：`.ctar` = 未改动的 A2-S suite 4 opaque payload 内 CTP1 10B + 单一 xz/LZMA2 确定性 tar solid 流；纯 Go（`github.com/ulikunitz/xz v0.5.18`）、CGO-free；5 个目标交叉编译（Windows/Linux amd64、Linux arm64/loong64/mips64le）；无 T64-2。
- **证据（当前原型实测）**：570 文件/9,133,302 B 重复源码语料，`cantong --level 5` 705,454 B vs `a2pack auto/zstd` 2,874,763 B、DEFLATE 3,382,523 B；非重复源码树 476,434 B vs auto 490,241 B（单次采样，非审计结论）。测试：`go test -mod=vendor ./...` 与 `go vet` 通过；`cmd/cantong` 15 顶层/129 PASS 事件；独立复核 [PROTOTYPE-REVIEW.md](PROTOTYPE-REVIEW.md) 无未关闭 Blocker/High/Medium（F-01 错误优先级已修复并复跑；F-02 设计稿差异已用头部对齐说明关闭；只剩 Low 基准原始证据不足与 Info mtime 措辞）。 
- **UOS 兼容边界**：首发目标是 **linux/amd64、linux/arm64**（纯 Go 静态、CGO_ENABLED=0）。`linux/loong64` 需内核 5.19+/ABI2.0，旧 UOS ABI1.0 需 Loongnix 工具链和真机；`linux/mips64le` 为次级端口；`linux/sw64` 不在上游 Go 架构列表。**尚未在真实 UOS/Linux 上运行**，不能对全部国产平台声称已验证。
- **下一步**：独立复核（安全/实现）、真实 Linux/UOS 真机测试、公开 A/B 基准（cantong xz/none vs a2pack auto/none/zstd）、v4 设计评审后才考虑新格式；不把“高安全已实现”写成已发生事实。

### 2B. CTZIP P0（2026-12-26 后续，**已实现、可运行实验原型**）

- 设计：[CTZIP-DESIGN.md](design/CTZIP-DESIGN.md)、[CTZIP-COMPRESSION.md](design/CTZIP-COMPRESSION.md)、[CTZIP-FEASIBILITY.md](design/CTZIP-FEASIBILITY.md)。实现/复核：[CTZIP-P0-IMPLEMENTATION.md](CTZIP-P0-IMPLEMENTATION.md)、[CTZIP-REVIEW.md](CTZIP-REVIEW.md)、[互操作夹具](design/CTZIP-INTEROP-NOTES.md)、[WinRAR CLI 验证](design/CTZIP-WINRAR-CLI-VALIDATION.md)、[GUI](GUI.md)、[加固](CTZIP-HARDENING.md)、[GUI 复核](CTZIP-GUI-REVIEW.md)、[桌面版](DESKTOP.md)、[桌面复核](CTZIP-DESKTOP-REVIEW.md)。
- **WinRAR 互操作边界**：`.ctar` 默认仍是 A2-S，WinRAR 不能直接解原文。兼容性只能走显式**便携桥**：`*.portable.zip`（WinZip AES-256 AE-2）+ `*.portable.ctkey`（A2-S 封装的 256-bit Bridge Key）；7z AES 仅显式后备（P0 未实现）。WinRAR 模式的安全最后防线是标准 AES ZIP，而不是 X-Wing/Vault/XChaCha；80-bit 认证、明文文件名等风险必须明示，不能称“同等安全”。
- **已实现的 P0（实验）**：`ctzip pack/unpack`（原生 `.ctar`，与旧 cantong 兼容）、`extract`（原生 A2-S 链；tar/zip/7z/RAR4/5 结构化识别；WinZip AES ZIP、加密 7z/RAR；拒绝 ZipCrypto/加密-明文混合 ZIP）、`export-portable`（目录或已认证 `.ctar` 输入）、`key-unlock`（默认/verify-only 不泄 Key，`--reveal` 才显示）。共享实现 `argoseal/internal/cantong` + `cmd/ctzip`；实际二进制 `ctzip-*` 在 `bin/`。`inspect` 未实现；不读普通 ZipCrypto，无 RAR/7z 写入，无 `.portable.7z`。
- **证据/复核**：完整 Go 测试/vet 通过；独立夹具探针 22/22（含 WinRAR 6.00 CLI 生成的 AES ZIP、WinRAR/7z 加密 7z/RAR5、BCJ 7z、ZipCrypto 拒绝）；7-Zip 21.07 可读本实现导出的 `.portable.zip`；本机 **WinRAR 6.00 CLI `t`/`x` exit 0，9 文件/9 目录/2315 B，SHA-256 全对**。独立复核 **0 Blocker / 0 High**；H-1（7z CRC/错口令可提交）、M-1（混合 ZIP 注入）、L-1/L-2 已修复复跑。**P0 的 M-2/M-3 已部分缓解但仍为 Medium**（见下），仅作内部实验原型，不是不受信归档安全沙箱/生产版本。
- **P1（2026-12-26 后续）**：`ctzip gui` 双语本地 Web 界面（4 个工作区，纯 Go/CGO-free，回环 + 会话 token + CSP + Host/Origin 校验，默认/verify-only 不显示 Bridge Key，显式 reveal 才显示）；资源加固：7z LZMA1/LZMA2 字典各 64 MiB/coder 上限、AES ZIP 单成员声明压缩大小 256 MiB 上限，超限 exit 7 不提交。P1 复核 **0 Blocker / 0 High、2 Low**；仍有 M-2（PPMd/其它 codec、聚合内存、solid CPU 无归档级硬上限）与 M-3（AES ZIP 仍整段缓冲，仅单成员上限）。已用无头 Chrome 实际渲染中/英首屏截图；其余真实浏览器模态框/焦点/剪贴板等完整手工验收、UOS/Linux 真机、WinRAR GUI/7.13+、fuzz、外部审计未做。
- **P2→P3 原生桌面版（2026-12-26 后续）**：用户反馈 P2 浏览器壳（Edge/Chrome `--app` + `%TEMP%` 临时 profile）报 `Access is denied`；已删除浏览器壳，重做为 **Walk/Win32 原生控件** `CTZIP.exe 0.4.0-native` —— 单文件 Windows x64 GUI-subsystem、无控制台、无浏览器/WebView2/HTTP/临时 profile，四 Tab 中英双语，原生文件对话框，直接调用 `run()`；`ctzip gui` 浏览器模式仅保留给 UOS/Linux。新发行包 `release/CTZIP-0.4.0-windows-x64.zip`（原生 `CTZIP.exe` + `cli/ctzip.exe`）；旧 0.3.0 包已移除。真实原生窗口已启动，UIA 验证中英切换/四 Tab/字段保留/正常关闭；截图见 `screenshots/native-{zh,en}.png`。原生测试/复核见 [DESKTOP.md](DESKTOP.md) 与 [CTZIP-NATIVE-REVIEW.md](CTZIP-NATIVE-REVIEW.md)（旧 [CTZIP-DESKTOP-REVIEW.md](CTZIP-DESKTOP-REVIEW.md) 仅为浏览器壳历史）。仍未做完整人工点击所有文件对话框/确认/复制/长操作关闭、未签名、无安装器/自动更新/托盘/文件关联/单实例/语言持久化；UOS/Linux 仍无原生 GUI。
- **压缩与安全边界**：压缩不提升密码学强度；只能通过资源节约、认证压缩元数据、严格限额、可选 padding 设计来辅助安全。T64-2 不进入默认数据路径；v4/CANTONG4 未冻结/未实现。
- **发布前必须做**：普通 Windows 上原生 CTZIP.exe 完整人工点击验收（文件/目录对话框、确认/复制、长操作、关闭保护、失败对话框、中文/English 全控件）；代码签名/SmartScreen/供应链与安装器评估；WinRAR 7.13+ GUI/CLI 与 UOS/Linux 真机验收；真实浏览器 DOM/焦点/复制/清除/响应式验收（仅 `ctzip gui` 保留模式）；fuzz/资源压测（7z 上限/聚合内存、AES ZIP 缓冲）；外部密码学/工程审计；补 M-2/M-3 剩余风险。未过门槛前不称生产/高安全已实现。

## 3. 通向 Cantong Cipher 下一代算法：四个工作流

### 3.1 安全理论（G3→G4）
- 闭合 B_bit=32（或找到 <32 见证）；完成全轮 20 轮差分/线性/积分/代数 trail、滑动/相关密钥/多盐。
- 仿射/两侧等变、非线性对称；Λ 的 GF(2)-不变子空间格逐项分类。
- EM 定理级：实际固定 P_T 的 PRP/全轮分析；HKDF/HMAC 在公开盐、H_full 依赖 AK、四用途、跨 SHA-256/512、多盐/多用户下的联合 PRF游戏；完整归档组合。
- 只有这些加上**独立人类密码学者**评审，才可讨论 G4；G4/G5 未过不进入 G6。

### 3.2 稳定线 Cantong-S 产品化
- 继续独立安全评审/外部审计（不等待 T64-2）。
- 重命名兼容层：公开品牌 Cantong-S，保留旧 `argoseal` 二进制/格式标识；新版本统一 CLI/文档/模块名需 majors 兼容方案。
- 真实 Linux/macOS 运行、攻击面审计、打包签名/可复现构建、Vault 备份/恢复 UX、侧信道指导（`--compress none`）。
- 是否把 Cantong-S 作为“下一代默认”由用户 G4/G5/G6 决定；当前只是参考实现。

### 3.3 高压缩能力
- 现有：1 MiB 帧，raw/DEFLATE/zstd 逐帧候选、严格单成员解码、1 MiB 解码上限、逐帧认证；短帧/尾部规则。
- **新原型**（2026-12-26 后续）：`.ctar` 用 CTP1 + 单 xz/LZMA2 solid 流跨越整个 tar（跨文件窗口不受 1 MiB 帧限制），A2-S 外层保持逐 1 MiB AEAD；纯 Go/LZMA2 的压缩优势已实测，见 [PROTOTYPE.md](PROTOTYPE.md)。下一步是独立的 UOS 真机测试、完整 A/B 基准和后续 v4 草案评审（加密 manifest、块级压缩 ID、可选 BCJ）。
- 计划：公开基准（文本/二进制/随机/混合；压缩率、吞吐、内存、对抗压缩长度），确认哪些负载采用哪种压缩策略；考虑更细流式编码与 header 开销（单接收者 1272 B 目前可接受，需量化）。
- 压缩**始终在 AEAD 内层**且不改变侧信道事实；高压缩目标不以牺牲密码学验证为代价。

### 3.4 宽块张量/高安全实验线（Cantong-X）
- T64-2/TEM-512 rev.1 是当前唯一候选；G3 未过、G4 未做，**不能是默认或产品化依赖**。
- 若 G3/G4 失败：按原计划另立设计阶段，评估 **4D 宽 SPN 后备**、或改为标准原语组合的宽块模式/更宽公共置换；不得无限打补丁。
- 若通过：仍需 G5 组合/外部审计与 G6 产品晋升；在 AEAD 内不声称可分离的额外安全位数，不声称 PQ-PRP。
- B_bit 是当前最近的可证目标；解决后仍需全轮 trail/EM/KI 及人类评审。

## 4. 里程碑与门槛

| 里程碑 | 必须满足 | 禁止/不自动 |
|---|---|---|
| G3.7 | B_bit=32 闭合或新见证 + 对称/EM/全轮分项报告；独立裁判确认 | 不因局部 cube 成功就称 G3 完成 |
| G3 全范围 | B_bit、仿射/非线性、Λ 格、20 轮 trail、EM/KI 归约完整 | 不能降低门槛/改判据 |
| G4 | 独立人类密码学者公开评审与修正 | 不是内部子智能体代替 |
| G5 | 组合、实现、工程、侧信道、外部审计 | 不以“无发现”代替 |
| G6 | 用户决定产品晋升；完整兼容/发布 | 不自动晋升、不自动默认 |

## 5. 当前“下一代高安全高压缩算法”的定义（待实现验证）

- **高安全**：标准/成熟原语 + 明确假设 + 可检查规范 + 可复现 KAT/负向测试 + 经独立密码学评审；安全边界诚实，默认保守（实验特性显式 opt-in）。
- **高压缩**：逐帧最优 raw/DEFLATE/zstd；可按负载选择；保持 AEAD 内认证与解码上限；压缩收益与侧信道取舍公开。
- **可用**：Vault 一次解锁、X-Wing 多接收者、离线发送仅需公钥包、流式/不覆盖/私有 staging/限额/CLI/跨平台。
- **可迁移**：新名称 Cantong Cipher / 兼容旧 ARGSEAL3；旧归档可读；不强制自动迁移，格式变更需新版本/明确门槛。

> 目前最诚实的定位：**Cantong-S 是可用的参考实现，Cantong-X 是公开接受审查的实验候选；下一代默认算法尚未诞生，必须靠 G3–G6 的证据而不是命名来定义。**
