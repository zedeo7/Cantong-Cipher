# Cantong Cipher: A Dual-Plane Archive Encryption Framework with Vault-Bound Hybrid Recipients, Framed Compression, and an Experimental Even–Mansour Tensor Layer

**中文题名：参同密码：双平面归档加密——Vault 绑定的混合接收者、压缩帧与实验性 Even–Mansour 张量层**

**Cantong Cipher Project**  
预印本版本 0.9 · 2026-12-26 · 未经同行评审、未经外部人类密码学者审计

> **状态声明。** 本文同时记录已实现的设计/工程结果、可复核的数学/计算机辅助结论与大量未闭合问题。Cantong-S 是稳定参考路线，但尚无外部认证；Cantong-X/T64-2 是**实验研究候选**，G3–G5 未完成，不得作为默认路径或用于真实高价值秘密。文中任何“安全”都指明确假设下的目标或条件命题，不是无条件的现实保证。

**关键词：** 归档加密；X-Wing；ML-KEM-768；Even–Mansour；ChaCha；MDS 扩散层；可验证计算；压缩侧信道；开放研究

---

## Abstract

ArgoSeal v3.0.0 的 A2 升级（本文以 **Cantong Cipher** 作为下一代研究计划的公开名称）试图同时解决三个问题：口令加密在每归档重复 KDF 的成本、单接收者模式无法实现离线多收件人、以及归档级压缩与后量子混合封装之间的组合安全。本文给出一个双平面框架：**Cantong-S**（suite 4，稳定）以本地 Vault 把 Argon2id 降为一次解锁成本，用固定版本 X-Wing（X25519 + ML-KEM-768）把每个归档独立随机的 256-bit Archive Key 封装给 1–256 个接收者，载荷复用 T1 的 1 MiB 逐帧 raw/DEFLATE/zstd 压缩和链式 XChaCha20-Poly1305；**Cantong-X**（suite 5，实验）在同一信封内加入 64 字节宽块的 T64-2/TEM-512 rev.1，其公开置换由 20 轮 ChaCha 公共置换、AES MDS 三模张量层与公开常量置换组成，外层为双密钥 Even–Mansour。

本文系统汇总截至 2026-12-26 的实现与密码分析证据：A2-S/A2-X 规范、Go 参考实现、独立 CLI 测试、对拍与评审；T64-2 rev.0→rev.1 的零固定点修正；Λ 的精确结构、字节分支数 `B_byte=B_lin=20` 的 solver-certified 证明；位分支数 `B_bit` 的 `[20,32]` 双侧界与 G3.6 六条并行搜索；全空间 GF(2)-线性对称的轨道张成定理；以及 Even–Mansour 在“随机公开置换”与“固定公开 P_T”之间不可混用的形式边界。我们还报告失败/撤回的证明路线与未闭合问题（特别地，`B_bit` 仍 OPEN，全轮 trail、仿射/非线性对称与 EM 定理级工作均未完成），并给出通向下一代高安全、高压缩算法的分阶段路线。本文不以“通过验证”或“已被证明安全”作为结论；它是一份对当前证据边界负责的研究快照。

---

## 1. 引言

### 1.1 动机

一个实用的长期归档系统同时需要：

1. **口令可用性但不把口令直接变成每个归档的长期密钥**：用户希望一个本地口令解锁设备身份，随后可以打开多个归档；每归档仍有独立随机密钥与撤销边界。
2. **离线多接收者**：发送者应只需接收者的公开公钥包，无需口令、无需交互、无需接收者在线。
3. **后量子混合封装**：ML-KEM-768 与经典 X25519 组合，避免单一公钥算法的风险；但组合必须是固定规范、可测试的，而不是自创拼接。
4. **高压缩与可验证完整性**：大归档需要收益明显的压缩、流式处理、解码上限和先认证后解压。
5. **可分析的宽块实验层**：仅靠标准 AEAD 已能保护载荷；若研究额外宽块/张量层，必须明确其增益假设、可验证代码和失败条件。

ArgoSeal v2 的 T1 路线使用 Argon2id + ROM 混合 + AEAD + 压缩帧，较适合单口令文件，但每个归档重复 KDF、缺少混合接收者语义。Cantong-S 重整密钥层级；Cantong-X 则是在稳定信封内、严格隔离的宽块张量实验。

### 1.2 贡献

- **规范与实现**：冻结 A2 字节规范（Header 48 字节 + 每槽 1208 字节 + 16 字节 header_tag；Vault 68 字节头）。A2-S/A2-X 的 Go API、CLI、Vault、多槽、pack/unpack 与自测均已落地；发布 v3.0.0 参考二进制（[SPEC-A2](../../argoseal/docs/SPEC-A2.md)）。
- **新密码分析结果**：证明/复核 `B_byte(Λ)=B_lin(Λ)=20`；把 `B_bit(Λ)` 收窄到 `[20,32]` 并证明 `C_bit` 是偶码（因此 K=31 等价 K≤30）；用 0-轨道张成定理闭合 C20c/P_T 的全部 GF(2)-线性交换子与线性不变子空间；计算 Λ 在 F256/F2 上的中心化子与不变子空间链；给出固定公开置换不能套用通用 EM/PRP 归约的严格反例。
- **负结果与证据纪律**：记录并撤回多种不成立的证明路线（rev.0 零固定点、错误活跃线 CNF、无效“P_T PRP”条件归约、无法形成有限键别的 EM 过程等）；区分证明、solver-certified、证书检查、有限统计和 OPEN。
- **路线图**：将稳定线产品化与实验线 G3→G4→G5→G6 解耦；把压缩、高安全与命名的下一步明确化。

### 1.3 命名

新计划公开名称为 **参同密码 / Cantong Cipher**。参同密码是四象之一、北方守护神，龟蛇相缠，兼顾“坚实封装”和“混合/灵活性”，对应稳定/实验双平面与 X-Wing 混合接收者。旧代码、格式魔数 `ARGSEAL3`、模块 `argoseal` 与历史报告保留用于兼容；详见 [NAMING.md](../NAMING.md)。本文在技术层仍使用 `A2-S/A2-X` 等既有族名。

---

## 2. 背景与相关工作

### 2.1 混合 KEM 与多接收者归档

X-Wing 将 X25519、ML-KEM-768 与 SHA3-256 组合为一种混合 KEM；其封装公钥 1216 B、密文 1120 B（ML-KEM-768 密文 1088 B + X25519 密文 32 B）、共享秘密 32 B。本文使用固定版本 `filippo.io/mlkem768 v0.0.0-20260214141301-2e7bebc7d88d` 的 `xwing` 子包（实现 draft-connolly-cfrg-xwing-kem-07）；X-Wing 仍是 Internet-Draft，不是已发布 RFC，也不是发送者认证 KEM（[XWing]、[MLKEM]、[FIPS203]）。

传统混合归档常用“每个收件人分别加密文件密钥”的槽结构；安全性取决于槽包装的认证、槽与文件头的绑定、接收者提示不用于身份认证。Cantong-S 的槽设计在 §4.2 详述。

### 2.2 Even–Mansour 与宽块置换

单轮双密钥 Even–Mansour 定义 `E_{K1,K2}(x)=P(x⊕K1)⊕K2`。当 `P` 是独立均匀随机置换且白化密钥独立均匀时，经典自适应查询模型有生日型 PRP 界；对 `n=512`，t=1 紧安全性尺度约 `2^{n/2}=2^256` 查询（平衡查询 `q_E≈q_P≈2^256`），等价条件 `q_E q_P≈2^512`。已知文献包括 Even–Mansour [EM91]、Dunkelman–Keller–Shamir 的 Slidex/重新审视 [DKS12]、Chen–Steinberger 的紧界 [CS14]、Mennink–Neves 的 invariant permutation 研究 [MN21]、Alagic–Bai–Katz–Majenz 的后量子 Even–Mansour [ABKM22]、Mouha–Luykx 的多密钥变体 [ML15]。

**关键区别**：这些定理把 `P` 作为随机（公开）置换或特定共享随机置换；它们不是对任意固定公开 `P_T` 的定理。Cantong-X 的 `P_T` 是固定、公开、可离线计算的。本文 §6.4 严格说明为什么“让 P_T 满足 PRP 假设”在标准 PRP game 下对公开固定函数是空洞的，并只保留明确假设的理想化条件命题。

### 2.3 压缩与 AEAD

T1/Cantong Cipher 使用 1 MiB 帧，对每帧在 raw、raw DEFLATE、zstd 间按 `--compress auto` 选择最小者；帧编码进 AEAD 记录。先认证再解压，严格单成员/无尾随/上限 1 MiB，防止解压炸弹与多流歧义。压缩不是加密；压缩长度泄露与明文可压缩性相关的信息（CRIME/BREACH 类），交互/可注入负载应使用 `--compress none`。Zstandard 见 [RFC8878]，DEFLATE 见 [RFC1951]；XChaCha20-Poly1305 见 [XChaCha]。

---

## 3. 威胁模型与证据分级

### 3.1 范围

- **对手能力**：拥有归档/公开 Header/接收者公钥包，可离线计算、篡改、截断、重排、拼接、选择消息；可以看到长度与压缩后尺寸；可获得旧归档/旧密钥但不拥有 Vault 口令。
- **不在范围内**：终端被完全攻陷/恶意软件、Vault 或口令泄露、侧信道物理攻击、弱口令、流量分析、发送者认证、匿名收件人、多签/门限、抗整档回滚、抗重放、静态前向保密。
- **Cantong-S**：口令只解锁本地 Vault；每归档独立随机 AK；接收者槽用 X-Wing 封装 AK；载荷用 XChaCha20-Poly1305 链式记录；Header 绑定槽与 Header tag。
- **Cantong-X**：在 AEAD 内对 Frame 加 T64-2；必须显式 `--experimental`；接收者槽/Header 相同；不提供默认可选性，不因本文而获得安全宣告。

### 3.2 证据等级

本文严格区分：

- **数学证明**：给出定理/引理与证明（如轨道张成、偶码、固定公开 P 的区分器、Λ 的 Jordan 结构）。
- **solver-certified**：例如 HiGHS/OR-Tools 对正确模型的 Optimal/Infeasible 及独立重跑；不是 DRUP/LRAT 日志，正文明确标注。
- **证书检查**：DRUP/RUP 通过独立检查器（但只覆盖对应模型/范围）。
- **有限统计/枚举**：明确样本、种子和中立范围；不晋升为全称结论。
- **OPEN**：未闭合，不能用“没找到”代替“不存在”。

---

## 4. Cantong-S：稳定平面

### 4.1 Vault

Vault 文件 `ARGVAULT`：68 字节固定头（magic、version=1、kdf_id=1、flags、Argon2id 的 m/t/p、salt 16 B、nonce 24 B）后接 XChaCha20-Poly1305 密文（至少 16 B tag）。口令先做 UTF-8/NFC 规范化与新 Vault 最少 12 码点检查；密钥：

```
A_v = Argon2id(password_NFC, salt, time, memory=m KiB, threads=p, 32,
               version=0x13, type=id)
VK  = HKDF-SHA-256(IKM=A_v, salt=salt, info="ARGVAULT/key/v1\\0", L=32)
plaintext = XChaCha20-Poly1305.Open(VK, nonce, ciphertext, AAD=vault_header[0:68])
```

明文为版本化 JSON，只含 32 字节 X-Wing 种子（`identity_seed`）。X-Wing 私钥由 `xwing.NewKeyFromSeed(seed)` 恢复；公钥和 hint 由它导出。一个 Vault 一个身份；多设备/多身份使用多个 Vault。Vault 没有 keyfile 支持；keyfile 仍属于旧 A1/T1 命令。错误口令/篡改统一认证失败；所有 KDF 成本参数在 Argon2id 分配前按硬范围和本地 Limits 检查。Vault 是本地单点：丢失且无离线备份即不可恢复；口令只解锁 Vault，不直接派生归档密钥。

### 4.2 Header、槽与绑定

```
A2Header = prefix(48) || slot[0..N-1] || header_tag(16)
header_len = 48 + 1208*N + 16,  N∈[1,256]
```

前缀（大端）：`magic="ARGSEAL3"(8) || version=3(2) || suite∈{4,5}(2) || flags=0(2) || payload_kind∈{1,2}(1) || transform_id (0 for suite4, 2 for suite5)(1) || header_len(4) || chunk_size=1,048,576(4) || nonce_prefix(16) || slot_count(2) || reserved0(2) || reserved1(4)`。

每槽 1208 B：`recipient_hint[16] || slot_nonce[24] || kem_ct[1120] || wrapped_ak[48]`（公开部分 1160 B）。`recipient_hint = first16(SHA-256("ARGSEAL3/recipient-hint/v1\\0" || X-Wing public key))`。公钥包是严格 JSON（schema `argoseal-recipient-v1`、base64 1216 B 公钥、hex hint）；提示不是身份认证。

```
HBIND = SHA-256(L_HBIND || prefix || slot_0.public || ... || slot_{N-1}.public)
K_slot_i = HKDF-SHA-256(ss_i, slot_nonce_i,
                        L_SLOTKEY || HBIND || BE16(i), L=32)
AAD_slot_i = L_SLOTAAD || HBIND || BE16(i)
wrapped_ak_i = XChaCha20-Poly1305.Seal(K_slot_i, slot_nonce_i, AK(32),
                                       AAD_slot_i)
header_tag = XChaCha20-Poly1305.Seal(AK, nonce_prefix||C0...C0,
                                    empty, L_HTAG || header_without_tag)
H_full = SHA-256(header_bytes)
```

`header_tag` 覆盖前缀与全部槽（包括 wrapped_ak）；槽 AAD 只覆盖公开部分，`H_full` 再把全部槽/标签绑定进记录。每槽 ss_i 由 X-Wing.Encap 独立产生；N 个接收者解码尝试受 256 槽上限约束。任何 Header/槽/标签失败都统一 `ErrAuthentication`；不得在认证失败前处理载荷。

### 4.3 记录、帧与 Footer

每条数据记录 `i`：

```
Frame = 8-byte frame_version=1 || codec || flags || reserved || decoded_len ||
        encoded_payload
R_i = 0x01 || 0 || 0x0000 || BE32(encoded_len + 24)
nonce_i = nonce_prefix || BE64(i)
AAD_i = L_CHUNK || R_i || H_full || BE64(i) || prevTag
(C_i,T_i) = XChaCha20-Poly1305.Seal(K_aead, nonce_i, Frame*, AAD_i)
prevTag <- T_i
```

其中 `K_aead=HKDF-SHA-256(AK, nonce_prefix, L_AEADKEY||H_full)`；Frame* 在 suite 4 为 Frame，在 suite 5 先经 T64-2。非末条 decoded_len 必须为 1 MiB；末条 1..1 MiB；短帧后只允许 Footer；空输入只有 Footer。codec `0=raw,1=raw DEFLATE,2=zstd`，`auto` 只选择已编码候选，`none/deflate/zstd` 限制候选；解码严格单成员精确消耗，无 raw 回退，1 MiB 硬上限。Footer 绑定 `L_EOF(16)||BE64(n)||BE64(total_plain)`、`R_f`、`H_full` 与 `prevTag`，tag 后必须 EOF；累计输出超过 `MaxOutputBytes` 返回资源限额错误。pack/unpack 复用 A1 的 tar 路径安全、限额、staging 私有创建、原子提交与不覆盖规则。

### 4.4 实现与兼容

Go 模块 `argoseal` 的参考实现（v3.0.0）声明 `go 1.25.0`，最终构建用 Go 1.27.5；`filippo.io/mlkem768 v0.0.0-20260214141301-2e7bebc7d88d`、`x/crypto v0.32.0`、`x/sys v0.29.0`、`x/text v0.21.0`、`klauspost/compress v1.17.9` 均 vendored，可离线构建。新 CLI 为 `vault-init/vault-pub/a2seal/a2open/a2pack/a2unpack/a2x*`；A1/T1/T1X 旧命令保持；`inspect` 自动识别 `ARGSEAL3` 并声明 `authenticated:false`。v3.0.0 参考二进制与规范未在后续分析轮次中更改（[SPEC-A2]、[README]）。

---

## 5. Cantong-X：T64-2 / TEM-512 rev.1 实验层

### 5.1 公开置换 Λ

状态是 64 字节 `4×4×4` GF(2^8) 张量（AES 多项式 `0x11B`）。`M` 为 AES MixColumns 循环 MDS 矩阵，三 mode 依次沿三个轴应用，随后做固定坐标置换 `σ(n)=(5n+17) mod 64`（输出位置 σ(n) 接收输入位置 n 的字节）。记 `Λ=σ∘(M⊗M⊗M)`。每个 mode 的 MDS 分支数为 5；整体 Λ 的分支数由 §6.1 给出 `B_byte=20`。

### 5.2 T64-2 rev.1

- `C20`：对 16 个 little-endian uint32 应用 20 轮 ChaCha 公共置换（10 个 double-round，先列后斜线，标准 QuarterRound `a+=b; d^=a; d=rotl16; c+=d; b^=c; b=rotl12; a+=b; d^=a; d=rotl8; c+=d; b^=c; b=rotl7`，无加法常量/密钥/计数器）。`C20^{-1}` 为逆序逆操作。
- **rev.1 公开常量硬化**：`RC=SHAKE256("ARGSEAL3/tensor64-v2/perm-const/v1\\0",128)`，`RC0=RC[0:64]`、`RC1=RC[64:128]`；`C20c(X)=C20(X⊕RC0)⊕RC1`，`C20c^{-1}(Y)=C20^{-1}(Y⊕RC1)⊕RC0`。
- `P_T(X)=C20c(Λ(C20c(X)))`；`P_T^{-1}=\ C20c^{-1}∘Λ^{-1}∘C20c^{-1}`。
- 白化：`K_in,K_out=HKDF-SHA-512(IKM=AK, salt=H_full, info=L_T64IN/OUT||P_T64, L=64)`，`P_T64=BE16(5)||BE16(2)||BE16(1)||BE16(1)`。`E_K(X)=P_T(X⊕K_in)⊕K_out`，`D_K(Y)=P_T^{-1}(Y⊕K_out)⊕K_in`；仅处理完整 64 B 块，尾部原样。
- 在 suite 5 中：Frame → T64-2（仅 64 B 整块）→ XChaCha20-Poly1305；解密先验 AEAD tag，再逆 T64-2，再解析 Frame/解压。suite 4 不派生/不调用 T64-2；A2-X 的 `a2x*` 必须带 `--experimental`，成功也打印警告；A2 命令拒绝 suite 5，A2-X 拒绝 suite 4。

### 5.3 rev.0 的零固定点与修订

rev.0（无 RC）满足 `C20(0)=0`、`Λ(0)=0`，因此 `P_T(0)=0` 是结构性零固定点；这不是随机置换的偶发固定点。虽然单个固定点本身不构成对 EM 的实际攻击，但它削弱“P_T 近似理想随机”的启发式。rev.1 加入公开常量后 `P_T(0)=696e15b8...afd45c`（非零）；这仍只是有限探针，**不能宣称无固定点**。rev.0 的旧 KAT/证明不得进入 rev.1 期望。

---

## 6. 密码分析结果

### 6.1 字节分支数：B_byte(Λ)=B_lin(Λ)=20

**命题 1（solver-certified）。** 对 Λ 的字节 Hamming 重量，`B_byte(Λ)=min_{x≠0}(wt_byte(x)+wt_byte(Λx))=20`；对预登记对偶定义 `B_lin(Λ)=min_{x≠0}(wt_byte(x)+wt_byte(Λ^T x))` 亦有 20。

**证明结构。**
- 上界：`x=0e090d0b||0^60` 给出 `wt_byte(x)=4`、`wt_byte(Λx)=16`，和为 20；多套独立 GF(256) 实现复算。
- 下界：只使用 MDS 的必要条件。令 3 次实际转移分别使用 mode0、mode1、mode2 的 16 条线（共 48 组），变量 `a_l[p]` 为 4 层、每层 64 个字节活性位，`z_l[q]` 为每次转移的线活性；约束 `a_in_i≤z`、`a_out_i≤z`、`Σa_in+Σa_out≥5z`，目标 `Σa0+Σa3`。WLOG `a0[0]=1`（三轴 Z4 循环平移与 M 作用交换、在 64 格上传递）；无 WLOG 版本同样求解。该 304 元变量/433 条约束的 ILP 是真实问题的松弛，因此松弛最优 20 推出真实 `B_byte≥20`。
- 双求解器：HiGHS 1.16.1（g33-code/g33-milp/裁判三套独立建模）得到 Optimal 20、dual bound 20、gap 0、K=19 Infeasible；OR-Tools CP-SAT 9.15.6755 独立重建模型得到 OPTIMAL 20 / K=19 INFEASIBLE。此前 G3.2 的 144 组 CNF 错误已撤回（§7 历史）；这是正确 48 组模型的结果。证据等级为 computer-assisted/solver-certified，不是 DRUP/LRAT 日志。

不能把重量-1 子集的 65 当成整体分支数；整体已知上界 20，§6.1 现已证明精确 20。

### 6.2 位分支数与偶码：20≤B_bit≤32 OPEN

**命题 2（偶码）。** C_bit 的 512 个 GF(2) 生成列重量为 `{103,127,195,255}`（全部奇数），因此每个码字 `(bits(x), bits(Λx))` 的重量 `wt_bit(x)+wt_bit(Λx)` 必为偶数。故 `B_bit` 只能取偶数值，且 K=31 的“不存在位重量和≤31”等价于 K≤30。

当前良好界：
- 上界：`wt_bit(x)=22`、`wt_bit(Λx)=10` 的真实见证，和 32（同时 `wt_byte=12+8=20`）；多种独立 SPEC 实现复算。
- 下界：`wt_bit(z)≥wt_byte(z)`，故 `B_bit≥B_byte=20`（无条件）。
- 目前仍 `20≤B_bit≤32`，精确值 OPEN。

G3.3–G3.6 搜索（均未给出 UNSAT/更低见证）：24 个 K=31 CMS 原生 XOR 长跑（约 31,000 thread-seconds/8.6 thread-hours）与多组 CP-SAT 900 s 配置全部 UNKNOWN；G3.6 在 P5 偶码约束下改 K≤30 后，P1 固定首活跃字节与 `s=wt_byte(x)=1..3` 的 24 个 cube 互斥覆盖 s≤3 并全部 UNSAT，产生 24 个 DRUP（20,448,545 行，1.25 GB）；独立 RUP 检查 9/24 PASS、15 待完成、0 失败；CMS 对 s=2 也 8/8 UNSAT，但 s=3 的 8 个 60 s 均 UNKNOWN；s=4..11 的 K30 补跑 8/8 UNKNOWN。**s≥4 的 216/240 个以上网格未覆盖（>90%）**，因此不能合成全空间 B_bit=32。

其他路线：P3 生成 13,067 条合法 Benders 支撑割（2,245 个平移轨道，全部 s+t=20；13,025 条 dim=0 秩证 + 42 条 dim=8 精确 min∈{34..60}）；加回主问题仍 Optimal 20 并返回新支撑对，远未穷尽。P2 RC2 MaxSAT 8 个配置全部非终态；solver partial lb≤17<20 无证书，不作下界。P4 修正 MDS 线型表、做有限活动/对称枚举，未给出全空间证明。P6 23 个运行（约 8,170 单核秒）未找到 <32 见证。

### 6.3 Λ 的代数与全空间 GF(2)-线性对称

**命题 3（Λ 的 Jordan 结构，精确）。** 在 GF(2^8) 上，`N=Λ+I` 满足 `N^64=0`，`dim_{F256} ker N^k=k`（k=1..64），`e0` 为循环向量：Λ 是单个 64 阶 Jordan 块 `J64(1)`。因此：
- `C_{F256}(Λ)=F256[Λ]≅F256[ε]/(ε^64)`，维数 64；
- F256-线性不变子空间恰 65 个：`0=V0⊂V1⊂…⊂V64=V`，`V_k=ker N^k`，`dim_F2 Vk=8k`；
- 在 GF(2) 上，`dim_F2 ker N^k=8k`，Jordan 型 `J64(1)^{⊕8}`；`C_{GF2}(Λ)≅M8(F2[ε]/(ε^64))`，维数 4096；Fix(Λ)=V1 是 8 维 / 256 个常量块。

Λ 的全部 GF(2)-不变子空间（不仅是 F256-线性）计数已由子模计数 DP 得到（Fix(Λ) 的子空间数为 417,199；完整总数是一个 310 位十进制数，见 [G3.4 对称报告](../../argoseal/review/G3.4_SYMMETRY.md)）；逐项分类仍 OPEN。Λ 的 GF(2)-不变格不能由 65 个 F256 子空间穷尽。

**命题 4（轨道张成定理）。** 设 h 是 F2^512 上的任意置换（不要求线性/仿射）。若 `{h^k(0): k≥0}` 张成整个 F2^512，则任何与 h 交换的 GF(2)-线性映射 L 必为 I，且 h 的 GF(2)-线性不变子空间只有 {0} 与 V。证明：L(0)=0，故 L(h^k(0))=h^k(0)，L 在张成集上逐点固定；任一 h-不变线性子空间含 0，故含整条轨道，张成后只能是 V。

独立证书/裁判重算：C20c 与 C20c^{-1} 的 0-轨道前 513 个点秩 512；P_T 与 P_T^{-1} 的前 514 个点秩 512。故 `C_{GF2}(C20c)=C_{GF2}(P_T)={I}`，且与 `C_{GF2}(Λ)` 的交集均为 {I}；C20c/P_T 的 GF(2)-线性不变子空间只有 {0},V。这覆盖所有 512×512 GF(2)-线性映射（含不可逆/低秩）。注意：这是线性结论；仿射/两侧等变与非线性对称仍 OPEN。小反例 `h(x)=x+1 mod 8` 有 C_lin(h)={I} 但存在非平凡仿射交换子，说明线性闭合不能推出仿射只有平移。

C20c 仍有两侧仿射协变：`g(λx⊕d)=λg(x)⊕e`，`d=(I+λ)RC0`、`e=(I+λ)RC1`，d≠e；同一 (d,e) 对 P_T 在 x=0 失败，但未证明不存在其他两侧等变。Λ 的固定子空间（256 个常量块）不被 C20c/P_T 保持：`g(C)∩C=∅`（256/256），故不能直接成为 P_T 固定点或不变集；其对 EM 外层的利用仍属 OPEN。有限自然类中（1536 个字网格仿射置换、367 个自然线性置换等）C20c/P_T 只见恒等，但全空间非线性/仿射未分类。

### 6.4 Even–Mansour 的边界

**标准条件结论（随机 P）。** 若 P 是独立均匀随机公开置换，K1,K2 独立均匀 512-bit，经典自适应对手查询 `E,E^{-1},P,P^{-1}`（q_E,q_P 计数），单轮双密钥 EM 有生日型 PRP 界，t=1 紧安全性尺度约 `2^{n/2}=2^256` 查询（平衡 `q_E≈q_P≈2^256`）、等价 `q_E q_P≈2^512`（[CS14]、[DKS12]、[ABKM22]；精确常数不锁定）。若 P 随机且**没有 P oracle**，则 E 的分布对任意固定/相关白化密钥仍是精确均匀随机置换；有 P oracle 时此结论不成立。量子模型下 Q1/Q2 结论不同，T64-2 不是后量子 PRP（[ABKM22]）。

**固定公开 P 的不可归约性。** 对任何固定公开 P，标准 PRP game 中 Q=1 的对手查 `O(0)` 是否等于公开 `P(0)`，优势 ≥1−2^{-512}。因此 `Adv^prp_{P_T}` 是固定公开 P_T 的恒≈1、不是有用假设；初版“P_T 的 PRP 假设下非循环条件归约”是空洞的，已撤回。反例 P=identity：`E_K(x)=x⊕(K1⊕K2)`，两次 E 查询检查 `E(0)⊕E(1)=1` 即可区分。故不存在对所有固定公开 P 的通用 EM 小界；实际 P_T 必须做具体 PRP/全轮/结构分析，而目前没有完成（[G3.5 EM 报告](../../argoseal/review/G3.5_EM_REPORT.md)）。

**仅保留的（理想化）条件命题。** 若把 P_T 建模为独立均匀公开随机置换（研究性假设，实际不满足）并假设白化密钥 KI，则 EM 优势 ≤ `Adv^KI + Adv^EM_ideal(q_E,q_P)`；在三元组 KI 下对仅含 `(K_aead,K_in,K_out)` 的 AEAD 部分，`Adv^AEAD ≤ Adv^KI3 + Adv^XChaCha20-Poly1305`，**无 T64-2 的 EM 加性项**。这仅说明若密钥独立均匀，公开可逆预处理不改变外层 AEAD 的安全；T64-2 无可分离端到端增益。KI/完整归档 game（raw AK/header_tag、X-Wing 槽、压缩、Footer、多接收者）均未完成（[G3.5 EM 报告]、[G3.5 EM 实例](../../argoseal/review/G3.5_EM_INSTANCE.md)）。

**密钥审计更正。** `H_full=SHA-256(完整 Header)`，Header 含由 raw AK 直接作 key 的 `header_tag` 与 `wrapped_ak`；故 H_full **依赖 AK**，不是独立公开盐。raw AK 至少用于 header_tag、K_aead、K_in、K_out 四用途；HKDF-Extract 以公开盐作 HMAC key、秘密 AK 作 message，标准 secret-key PRF 陈述不能直接套用；跨 SHA-256/512、多盐/多用户/相关密钥需联合假设。此前把 H_full 当独立公开盐/三元组 KI 的隐含假设需更正。

### 6.5 全轮 trail 与组合

截至本文，没有 20 轮 C20/C20c/P_T 的差分/线性/积分/代数 trail 概率界或区分器；只有 toy/缩轮方法验证（不构成 ChaCha 结果）。G3.1 的 Z3 是固定单比特输入差分的 r=1/r=2 等缩轮最小输出重量可行性搜索，不是概率界，也不能外推。固定密钥/固定置换下不能把 trail weight 当然逐加相乘；20 轮为 80 QR、320 次 32-bit 模加。全轮分析是 G4 前最大未完成项之一。

---

## 7. 实现、验证与工程评估

### 7.1 参考实现与发布

- Go 参考实现 v3.0.0，声明 Go 1.25.0，构建用 Go 1.27.5；依赖固定并 vendored（X-Wing/MLKEM、x/crypto、x/sys、x/text、klauspost/compress），离线 `-mod=vendor` 构建。CLI 保持 A1/T1/T1X 旧命令，新增 Vault/A2/A2X 命令；`inspect` 自动识别；`selftest` 覆盖 A1、T1/T1X、A2 Vault/KEM 槽、A2-S/A2-X 往返与篡改。
- 参考二进制：Windows `argoseal.exe` 5,402,112 B，SHA-256 `40f698e9121b28d9ca3c21c6c07397f0927282a3838660e68850fc79a710835a`；Linux amd64 5,148,832 B，SHA-256 `1c834030ad9a40eb6af57ceaf6c6327a6dd03f2314a2098d78264d527a355adb`。发布包 v3.0.0 的大小/哈希见 [release](../../argoseal/release/SHA256SUMS.txt) 与 [README]。
- A2 独立安全评审：未发现 Blocker/High/Medium；唯一 Low 为 `Vault.Close` 的“清零”说明强于实际（vendored X-Wing 无 zeroization API），已改为准确的 GC best-effort 注释/文档。A2 独立协议复核确认 Header/槽/KDF 向量与 T64-2 rev.1 KAT，但未独立实现 X-Wing 解封装端到端认证、未独立复算 Vault KDF/完整 CLI 负向矩阵（由独立 CLI 套件覆盖），见 [A2 安全评审](../../argoseal/review/A2_SECURITY_REVIEW.md)、[A2 协议复核](../../argoseal/review/A2_PROTOCOL_REVIEW.md)。

### 7.2 测试结果

| 验证 | 结果 |
|---|---|
| Go 全量离线测试（`GOFLAGS=-mod=vendor`、`GOPROXY=off`） | **943 pass 事件、100 个顶层 pass、1 skip、0 fail**；`go vet` 通过 |
| A1 旧 CLI 黑盒 | **221 PASS / 0 FAIL / 1 SKIP**（大小写碰撞文件在 Windows 不能创建；恶意 tar 由 Go 测试覆盖） |
| T1/T1X CLI 黑盒 | **341 PASS / 0 FAIL / 0 SKIP** |
| A2/A2X CLI 黑盒（独立脚本） | **627 PASS / 0 FAIL / 0 SKIP**（46 用例 + 全局残留扫描，约 20 s） |
| A2 向量独立纯 Python | 82+ 项 PASS（带 Go helper 最多 84 项）；X-Wing 公钥/hint 用固定库核对 |
| T64-2 rev.1 独立 Python | 47 项 PASS；KAT/置换/逆/尾部/固定点/对称性 |
| A2 `selftest` | 退出 0：A1 + T1/T1X + A2 Vault/KEM 槽、A2-S/A2-X 往返/篡改 |
| 安全评审 | 无 Blocker/High/Medium；Low 已处置；无外部审计 |

跳过项：Go `TestWindowsPrivateDACLIsNotInheritedFromBroadParent`（受限沙箱不能设宽泛父目录 DACL；受保护 DACL 创建/主体/继承由另一测试覆盖）；A1 CLI 的大小写碰撞源文件（Windows 文件系统限制）。A2/T1 套件无 skip。

### 7.3 性能与证据成本

- T64-2 单线程基准（Go 1.27.5，Windows amd64，Ryzen 9 5900X，16 MiB×3，含分配/拷贝）：forward 39.52 MB/s、inverse 42.38 MB/s。具体机器/日志见 [T64-2 验证报告](../../argoseal/review/A2_T64_2_VALIDATION.md)。
- B_byte=20 MILP：HiGHS/CP-SAT 各约 0.8–2.4 s（433 行/304 列）；K=19 Infeasible。B_bit 搜索的负结果花费大量资源：24 个 CMS K=31 运行约 31,000 thread-seconds（8.6 thread-hours）；G3.6 P3 三个运行各约 13.7 分钟；P6 8,170 单核秒；这些成本说明继续单靠同类 timeout 不是有效路线。
- 证据包：[v3.0.0 发布包](../../argoseal/release/argoseal-v3.0.0.zip)、[G3.1 分析包](../../argoseal/release/argoseal-G3.1-analysis.zip)、[G3.2](../../argoseal/release/argoseal-G3.2-analysis.zip)、[G3.3](../../argoseal/release/argoseal-G3.3-analysis.zip)、[G3.4](../../argoseal/release/argoseal-G3.4-analysis.zip)、[G3.5 EM](../../argoseal/release/argoseal-G3.5-EM-analysis.zip)、[G3.6](../../argoseal/release/argoseal-G3.6-analysis.zip)。全部原始日志保留在 `argoseal/review/g3/`。

### 7.4 工程安全边界

沿用 A1 的先认证后解释、1 MiB 输出硬上限、严格帧长度/单成员/尾随检查、私有 staging 创建、原子不覆盖提交、路径/链接/tar 安全规则；A2 的新命令对 Vault/接收者包严格解析，槽/索引/hint 绑定到 HBIND/H_full，失败路径不进入 T64-2/解压。`Vault.Close` 只失效引用；X-Wing 内部私钥留给 Go GC，不保证安全清零。压缩长度侧信道、Vault 单点、无静态前向保密、无发送者认证/匿名槽/抗回滚/门限恢复均是明确范围外。

---

## 8. 局限与开放问题

| 项目 | 状态 | 说明 |
|---|---|---|
| A2-S 外部密码学审计 | **OPEN** | 仅内部/独立子智能体评审；新组合需人类外部审计 |
| X-Wing | 固定伪版本、Internet-Draft | 不是 RFC；不是发送者认证 KEM；依赖固定库/组合假设 |
| 静态前向保密 | 不支持 | 长期 X-Wing 私钥泄露可解历史归档 |
| Vault | 单点 | 丢失/口令泄露无恢复；无门限/恢复进入核心 |
| 压缩 | 长度侧信道 | 交互/可注入场景用 `--compress none` |
| 跨平台 | 部分验证 | Windows 实际测试；Linux 交叉编译；真实 Linux/macOS/无回显终端未完整实测 |
| B_byte/B_lin | **CLOSED = 20** | solver-certified（HiGHS/CP-SAT；非 DRUP/LRAT） |
| B_bit | **OPEN [20,32]** | 偶码；K≤30 与 K31 等价；s≤3 局部 DRUP；s≥4 未闭合 |
| Λ F256/F2 中心化子、Jordan | **CLOSED** | 单 Jordan 块、中心化子维数 64/4096；F256 不变子空间 65 |
| C20c/P_T GF(2)-线性对称 | **CLOSED** | 轨道张成定理：只有 I；线性不变子空间只有 {0},V |
| 仿射/两侧等变、非线性 | **OPEN** | 小反例说明线性闭合不推出仿射平凡；C20c 两侧协变 |
| Λ 的 GF(2)-不变子空间格 | **OPEN** | 精确总数已算（310 位），逐项分类未完成 |
| 全轮 20 轮 trail/积分/代数 | **OPEN** | 无结果；仅 toy/缩轮 |
| 实际 T64-2 EM 安全 | **OPEN** | 随机-P 条件界；固定公开 P 无通用归约；KI/联合 PRF 未证 |
| H_full/密钥编排 | 审计发现 | H_full 依赖 AK；raw AK 四用途；联合 KI 未证 |
| T64-2 G3/G4/G5 | **PARTIAL / OPEN** | 无 G4 专家评审、无 G5 外部审计；T64-2 不默认 |
| 代码/品牌重命名 | 部分 | 新文档/研究用 Cantong Cipher；旧格式/模块保留兼容，完整迁移待办 |

---

## 9. 向下一代高安全高压缩算法前进

### 9.1 设计原则

1. **稳定线先独立成立**：Cantong-S 不依赖 T64-2；其安全与工程可先外部审计/产品化。不要把实验张量层当成稳定线的必要条件。
2. **高安全来自清晰假设与可复核证据，不来自命名/层数**：标准原语、最小化组合、公开规范、KAT/负向测试、独立人类评审；T64-2 在 G4/G5 之前不进入默认/G6。
3. **高压缩来自逐帧最优、流式和可度量**：保留 1 MiB raw/DEFLATE/zstd 框架，公开基准（压缩率/吞吐/内存/侧信道），不以关闭安全为代价。
4. **失败可记录**：G3/G4 失败就停/回设计；不无限加层、不降低门槛、不修改判据。

### 9.2 路线

- **G3.7（当前）**：P1 把 s≤3 的 DRUP cube 分治推进到 s≥4；P3 强化 rank-aware 主问题/割；继续理论线（低符号重码字分类、编码论界、仿射/非线性对称）；独立裁判复核。目标先闭合 B_bit，再回到全轮 trail/EM/KI。
- **G3 全范围**：B_bit、仿射/两侧/非线性对称、Λ 格、20 轮 trail、实际 EM/KI 与完整 archive game；由独立人类密码学者评审 G4。
- **G5**：组合/实现/外部审计；**G6**：用户决定产品晋升。
- **稳定线并行**：Cantong-S 外部审计与兼容重命名；真实平台/无回显终端测试；打包/签名/可复现构建；Vault 备份/恢复 UX。
- **高压缩**：在现有帧格式上建立公开基准和参数指南；若格式/模块改名，需新版本/迁移计划与旧归档可读承诺。

### 9.3 后备选项

若 T64-2 在 G3/G4 失败，按原设计另立阶段评估 **4D 宽 SPN** 或其他标准原语组成的宽块模式（不是加层修补）；任何新候选须从头完成 G0–G5。Cantong-S（Vault/X-Wing/压缩/AEAD）作为稳定环线继续可独立演进。

---

## 10. 结论

Cantong Cipher 当前最重要的成果不是“已经安全”，而是把一套有野心的密码工程拆成可检验命题并诚实地推进到了证据边界：A2-S 有可用的规范/实现/测试；T64-2 的公开置换与字节分支数有可复核的代数结构与精确结果；GF(2)-线性对称已被轨道张成定理完整闭合；B_bit 有严格上下界与偶码约束；EM 的条件边界和固定公开 P 的不可归约性已澄清；多条看似可能的证明路线被独立验证否决。与此同时，位分支数、仿射/非线性对称、全轮 trail、实际 EM 定理级归约和外部人类审计仍未完成，因此 **T64-2 仍是实验、不能默认，下一代默认算法尚未诞生**。本文为下一步（G3.7 及后续 G4/G5）提供了可复现、可证伪的基础与路线。

---

## 附记：G3.7 首批结果（预印本定稿时新增，尚未独立终审）

在本文预印本定稿的最后阶段，G3.7 的两个接续子智能体已给出首批报告；这些结果比 G3.6 更新，尚未完成独立裁判终审，但为完整起见记录如下（同样不改变 T64-2 的实验状态）：

- **P1 s=4**：以固定首个活跃字节 `w0=1..8`、输入字节重 `s=4`、K≤30 的 8 个 WLOG cube，全部由 CaDiCaL195 报告 UNSAT，并生成 8 个 DRUP（共 25,917,377 行 / 2,657.7 MiB）。**RUP 完成度为 0/8 完整 PASS**：独立检查器对其中 7/8 至少验证了 400,000 条 additions 无失败、但未导出空子句；w3 未完成 RUP。因此本轮只把 K≤30 的 `(w0,s)` 网格覆盖从 24/240 提高到 **32/240**，剩余 **208/240**（s≥5 未启动）；不能称全空间 B_bit=32。另有加强模型（端点 byte≤30 + P5 逐线位重域割）在 7/8 cube 上有 UNSAT JSON，但未完成独立 RUP，不计入覆盖。
- **P3 强化**：对所有 11 个非单层字节活性子集（包含端点 (0,3)、中间投影 (0,2)/(1,3)、三层/四层）做 GF(2) rank/精确最小位重判定，新增 **10,926 条 sound 割**（去重后与 G3.6 合计 **23,993 行**；第二套 GF(2) 实现对种子与新增割复核 0 bad、标签失配 0）。但把全部割加回主问题后用 CP-SAT 重放仍 **Optimal 20 / dual 20** 并返回新 s+t=20 候选；s+t=21..30 尚未触及，**无新下界**。

因此截至本附记：**B_bit 仍 OPEN，`20 ≤ B_bit ≤ 32`，无 <32 见证，无全空间 K≤30 UNSAT**；G3.7 子智能体报告仍需独立审核，T64-2 保持 EXPERIMENTAL、suite 5、默认关闭，G3 仍 PARTIAL/OPEN，NO-GO for G4。P1 的 s=4 DRUP 与 P3 新割是下一步继续分治/精简的可用基础，但不应被引用为闭合证明。

---

## 参考文献

[EM91] S. Even and Y. Mansour. *A construction of a cipher from a single pseudorandom permutation.* ASIACRYPT 1991, LNCS 739, pp. 210–224 (1993); journal version J. Cryptology 10(3), 151–161 (1997). DOI: 10.1007/3-540-57332-1_17 / 10.1007/s001459900025.

[DKS12] O. Dunkelman, N. Keller, and A. Shamir. *Minimalism in Cryptography: The Even–Mansour Scheme Revisited.* EUROCRYPT 2012, LNCS 7237, pp. 336–354. DOI: 10.1007/978-3-642-29011-4_21; IACR ePrint 2011/541.

[CS14] S. Chen and J. Steinberger. *Tight Security Bounds for Key-Alternating Ciphers.* EUROCRYPT 2014, LNCS 8441, pp. 327–350. DOI: 10.1007/978-3-642-55220-5_19; IACR ePrint 2013/222.

[ML15] N. Mouha and A. Luykx. *Multi-Key Security: The Even–Mansour Construction Revisited.* CRYPTO 2015, LNCS 9215, pp. 209–223. DOI: 10.1007/978-3-662-47989-6_10; IACR ePrint 2015/101.

[MN21] B. Mennink and S. Neves. *On the Resilience of Even–Mansour to Invariant Permutations.* Designs, Codes and Cryptography 89(5), 859–893 (2021). DOI: 10.1007/s10623-021-00850-2.

[ABKM22] G. Alagic, C. Bai, J. Katz, and C. Majenz. *Post-Quantum Security of the Even–Mansour Cipher.* EUROCRYPT 2022, LNCS 13277, pp. 458–487. DOI: 10.1007/978-3-031-07082-2_17; IACR ePrint 2021/1601; arXiv:2112.07530.

[XWing] *X-Wing: general-purpose hybrid post-quantum KEM*, IETF CFRG Internet-Draft draft-connolly-cfrg-xwing-kem-07 (work in progress). Implemented by `filippo.io/mlkem768/xwing` at v0.0.0-20260214141301-2e7bebc7d88d.

[FIPS203] NIST. *FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM).* 2024.

[RFC9106] A. Biryukov, D. Dinu, D. Khovratovich, and S. Josefsson. *Argon2 Memory-Hard Function for Password Hashing and Proof-of-Work Applications.* RFC 9106, 2021.

[RFC8439] Y. Nir and A. Langley. *ChaCha20 and Poly1305 for IETF Protocols.* RFC 8439, 2018.

[XChaCha] *XChaCha: eXtended-nonce ChaCha and AEAD_XChaCha20_Poly1305*, IETF CFRG draft-irtf-cfrg-xchacha-03.

[RFC5869] H. Krawczyk and P. Eronen. *HMAC-based Extract-and-Expand Key Derivation Function (HKDF).* RFC 5869, 2010.

[RFC8878] Y. Collet and M. Kueltz. *Zstandard Compression and the 'application/zstd' Media Type.* RFC 8878, 2021.

[RFC1951] P. Deutsch. *DEFLATE Compressed Data Format Specification version 1.3.* RFC 1951, 1996.

[FIPS197] NIST. *FIPS 197: Advanced Encryption Standard (AES).* 2001 (updated 2023).

[Sharma24] Sharma et al. *On Improved Cryptanalytic Results against ChaCha for Reduced Rounds ≥ 7.* INDOCRYPT 2024; IACR ePrint 2025/428. (Reduced-round, not a 20-round break.)

### 本项目技术报告与数据

[SPEC-A2] [ArgoSeal A2 / Cantong-S/X 规范（v3.0 冻结实现基线）](../../argoseal/docs/SPEC-A2.md)

[G3.1] [T64-2 G3.1 报告](../../argoseal/review/G3_T64_2_REPORT.md) · [G3.2](../../argoseal/review/G3.2_REPORT.md) · [G3.3](../../argoseal/review/G3.3_REPORT.md) · [G3.4](../../argoseal/review/G3.4_REPORT.md) · [G3.5 EM](../../argoseal/review/G3.5_EM_REPORT.md) · [G3.6](../../argoseal/review/G3.6_REPORT.md)

[P1–P6] [G3.6 P1](../../argoseal/review/G3.6_P1_SAT.md) · [P2](../../argoseal/review/G3.6_P2_MAXSAT.md) · [P3](../../argoseal/review/G3.6_P3_DECOMP.md) · [P4](../../argoseal/review/G3.6_P4_ALGEBRA.md) · [P5](../../argoseal/review/G3.6_P5_CODE_LP.md) · [P6](../../argoseal/review/G3.6_P6_SEARCH.md) · [裁判](../../argoseal/review/G3.6_REFEREE.md)

[README] [v3.0.0 实现与使用说明](../../argoseal/README.md) · [全部测试结果](../../argoseal/test-results/README.md)

---

## 附录 A：证据地图与命名

- 规范与代码/测试在 `argoseal/`；新品牌与预印本在 `cantong-cipher/`；旧名称兼容说明见 [NAMING.md](../NAMING.md)。
- 发布包：`argoseal/release/argoseal-v3.0.0.zip`（参考实现）与 `argoseal-G3.1…G3.6-analysis.zip`（逐轮分析证据）。
- 本轮预印本本身是**未审稿研究材料**；发现错误请以可复现证据为准，勿把预印本当作产品安全声明。

## 附录 B：复现命令（节选）

```powershell
# 在 argoseal 目录；Go 1.25+（最终构建 Go 1.27.5）
go test -mod=vendor -count=1 ./...
go vet ./...
.\dist\argoseal.exe selftest
python tests\test_cli.py --exe .\dist\argoseal.exe --timeout 60
python tests\test_t1_cli.py --exe .\dist\argoseal.exe --timeout 150
python tests\test_a2_cli.py --exe .\dist\argoseal.exe --timeout 150
python review\a2verify\verify_a2_vectors.py
python review\a2verify\verify_t64_2.py

# 注：分析用 z3/PySAT/HiGHS/OR-Tools 装在 review/g3/_pydeps，仅分析时使用，不进入产物；
# 各轮脚本见 review/g3/ 对应目录与各报告 §复现入口。
```

**数据与代码可用性。** 本文结论来自本地可复现实验与公开规范/库；所有重大负面/失败结果和撤回记录均保留在对应报告中。未提供人工审稿人或外部审计签名；`Cantong Cipher Project` 是研究计划署名，不是一组真实人类作者。
