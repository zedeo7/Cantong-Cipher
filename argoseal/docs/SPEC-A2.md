# ArgoSeal A2 / Axiom 规范（v3.0 冻结实现基线，阶段 1）

> 状态：已获用户确认，进入阶段 1 实现。本文冻结 A2 的字节布局、密钥派生、Vault、接收者槽、T64-2/TEM-512 与 CLI/API 约束。**T64-2 是未验证的实验核**：它只出现在 A2-X（suite 5）且必须显式实验；通过 G0–G3 并另行评审前不得进入默认。A1/T1/T1X 既有格式、KAT、命令行为保持不变。
>
> 设计来源：[升级提案](../design-t2/00-upgrade-proposal.md)、[架构设计](../design-t2/01-axiom-architecture.md)、[红队评审](../design-t2/02-redteam.md)。

## 0. 范围与不变量

- **A2-S（suite 4）**：稳定平面。口令只解锁本地 Vault；每个归档有随机 32 字节 Archive Key（AK）；接收者槽用固定版本 X-Wing（X25519 + ML-KEM-768）封装 AK；载荷沿用 T1 的 1 MiB 逐帧压缩（raw/DEFLATE/zstd）和链式 XChaCha20-Poly1305/Footer。不含 T64。
- **A2-X（suite 5）**：实验张量平面。相同 Header/槽/压缩/记录，但 AEAD 明文 Frame 先经 **T64-2 / TEM-512** 置换；解密先验证 AEAD tag，再逆 T64-2，再解析 Frame。必须显式实验入口，不默认。
- **兼容**：A1、T1、T1X 的读取/写入路径与 KAT 不变；新文件 magic 为 `ARGSEAL3`，旧版拒绝；不自动迁移。
- **安全边界**：X-Wing 草案不是 RFC；X-Wing 不是发送者认证 KEM；没有静态归档前向保密、抗整档回滚、匿名接收者、门限恢复；压缩长度侧信道仍在；全部未外部正式审计；T64-2 尚未通过密码分析门禁。
- **工具链**：本项目升级为 `go 1.25.0`（构建用 Go 1.27.5 验证）；依赖 `filippo.io/mlkem768 v0.0.0-20260214141301-2e7bebc7d88d` 的 `xwing` 子包，固定并 vendor，不使用 `@latest` 浮动。

## 1. 固定常量与标签

```
A2Magic       = "ARGSEAL3"           // 8 字节
A2Version     = 3                    // u16
A2SuiteStable = 4                    // u16：A2-S
A2SuiteTensor = 5                    // u16：A2-X
A2TransformNone = 0                  // suite 4
A2TransformT64V2 = 2                 // suite 5（transform_id=2）
A2ChunkSize   = 1,048,576            // 1 MiB
A2HeaderPrefixSize = 48
A2SlotPublicSize   = 1160            // hint 16 + nonce 24 + kem_ct 1120
A2SlotSize         = 1208            // public + wrapped_ak 48
A2MaxSlots         = 256
A2HeaderTagSize    = 16
A2HeaderSize(N)    = 48 + 1208*N + 16  // N=1..256，最大 309,312
```

所有多字节整数都是大端序，除非明确标为 ChaCha 内部的 32-bit little-endian word。ASCII 标签末尾的 `\x00` 是标签的一部分：

```
L2_HBIND   = "ARGSEAL3/header-bind/v1"
L2_SLOTKEY = "ARGSEAL3/slot-key/v1"
L2_SLOTAAD = "ARGSEAL3/slot-aad/v1"
L2_HTAG    = "ARGSEAL3/header-tag/v1"
L2_AEADKEY = "ARGSEAL3/aead-key/v1"
L2_CHUNK   = "ARGSEAL3/chunk/v1"
L2_FOOTER  = "ARGSEAL3/footer/v1"
L2_EOF     = "ARGSEAL3/eof/v1"        // 8+4+3+1 = 16 字节
L2_T64IN   = "ARGSEAL3/tensor64-v2/key-in/v1"
L2_T64OUT  = "ARGSEAL3/tensor64-v2/key-out/v1"
VAULT_KEY  = "ARGVAULT/key/v1"
```

## 2. A2 Header

### 2.1 固定前缀（48 字节）

| 偏移 | 长度 | 字段 | 规则 |
|---:|---:|---|---|
| 0 | 8 | magic | `ARGSEAL3` |
| 8 | 2 | version | 3 |
| 10 | 2 | suite_id | 4（A2-S）或 5（A2-X） |
| 12 | 2 | flags | 0；非零拒绝 |
| 14 | 1 | payload_kind | 1 不透明字节；2 规范 tar；其他拒绝 |
| 15 | 1 | transform_id | suite 4→0；suite 5→2；其他组合拒绝 |
| 16 | 4 | header_len | 必须等于 `48 + 1208*slot_count + 16` |
| 20 | 4 | chunk_size | 必须为 1,048,576 |
| 24 | 16 | nonce_prefix | CSPRNG 每归档随机 |
| 40 | 2 | slot_count | 1..256；其他拒绝 |
| 42 | 2 | reserved0 | 0 |
| 44 | 4 | reserved1 | 0 |

### 2.2 接收者槽（每个 1208 字节）与 header_tag

第 `i` 个槽从偏移 `48 + 1208*i` 开始：

| 相对偏移 | 长度 | 字段 | 规则 |
|---:|---:|---|---|
| 0 | 16 | recipient_hint | 接收者公钥派生；不作身份证明 |
| 16 | 24 | slot_nonce | CSPRNG 每槽随机；同时作 AK 包装的 XChaCha nonce |
| 40 | 1120 | kem_ct | X-Wing 密文（ML-KEM-768 1088 B \|\| X25519 32 B） |
| 1160 | 48 | wrapped_ak | 32 B AK 密文 + 16 B tag |

槽公开部分 = 槽前三项共 1160 字节。全部槽之后是 16 字节 `header_tag`（偏移 `48 + 1208*slot_count`）。

```
prefix_len = 48 + 1208*slot_count
HBIND = SHA-256(L2_HBIND || header[0:48] ||
                for i=0..N-1: header[48+1208*i : 48+1208*i+1160])
```

`HBIND` 覆盖前缀（含 header_len、slot_count、suite、transform、nonce_prefix、payload_kind）和所有槽的公开部分，**不覆盖**任何 `wrapped_ak` 与 `header_tag`。

```
header_tag = XChaCha20-Poly1305.Seal(AK, nonce_prefix || BE64(0xC000000000000000),
                                    empty, L2_HTAG || header[0:prefix_len])
```

`header_tag` 覆盖完整槽（含 wrapped_ak）与前缀。构造 Header 时应先填好全部槽公开部分计算 HBIND，再派生槽密钥填入 wrapped_ak，最后计算 header_tag。完整 Header = `prefix(48) || slots || header_tag(16)`；`H_full = SHA-256(完整 Header)`。

**解析顺序**：读 48 字节前缀 → 校验 magic/version/suite/flags/transform/payload_kind/保留字段/chunk_size/slot_count → 计算并校验 header_len 在 [48+1208+16, 309312] 且精确 → 分配并读取其余字节 → 解析槽边界 → 计算 HBIND/H_full。任何不合法组合在 KDF/解封装/AEAD/解压前拒绝。

### 2.3 接收者公钥与提示

- 接收者公钥是 1216 字节 X-Wing 封装公钥（`dk.EncapsulationKey()`）。公钥包（文件）是 UTF-8 JSON，最多 16 KiB，字段固定：
  `{"schema":"argoseal-recipient-v1","public_key":"<base64-1216B>","hint":"<hex16B>"}`；拒绝未知字段/尾随 JSON/无效 base64/长度不符。
- `hint = SHA-256("ARGSEAL3/recipient-hint/v1\x00" || public_key)[0:16]`。提示不是秘密、不是认证；接收者用 Vault 公钥计算 hint 并筛选匹配槽，再做 X-Wing 解封装。

## 3. A2 密钥封装与派生

**创建归档（输入：一个或多个接收者公钥）**：

1. `AK ← CSPRNG(32)`；`nonce_prefix ← CSPRNG(16)`；每槽 `slot_nonce ← CSPRNG(24)`。
2. 对每个接收者 `j`：`(kem_ct_j, ss_j) ← X-Wing.Encapsulate(pk_j)`；一个归档可有多个槽（1..256）。重复公钥不禁止，但 CLI 可拒绝重复提示。
3. 设 `header[0:48]` 的前缀字段为最终值，槽公开部分填入 hint/slot_nonce/kem_ct；计算 `HBIND`。
4. 每槽：

```
K_slot_j = HKDF-SHA-256(IKM=ss_j, salt=slot_nonce_j,
                        info=L2_SLOTKEY || HBIND || BE16(j), L=32)
AAD_slot_j = L2_SLOTAAD || HBIND || BE16(j)
wrapped_ak_j = XChaCha20-Poly1305.Seal(K_slot_j, nonce=slot_nonce_j,
                                       plaintext=AK, AAD=AAD_slot_j)
```

5. 填入所有 wrapped_ak 后，计算 `header_tag`（§2.2）并追加；得到完整 Header 和 `H_full`。

```
K_aead = HKDF-SHA-256(IKM=AK, salt=nonce_prefix[16], info=L2_AEADKEY || H_full, L=32)
```

6. 仅 suite 5（A2-X）：固定 `P_T64 = BE16(5)||BE16(2)||BE16(1)||BE16(1)`，

```
K_in  = HKDF-SHA-512(IKM=AK, salt=H_full, info=L2_T64IN  || P_T64, L=64)
K_out = HKDF-SHA-512(IKM=AK, salt=H_full, info=L2_T64OUT || P_T64, L=64)
```

`K_in/K_out` 各 64 字节，只用于 T64-2；与 `K_aead` 域不同。suite 4 不派生、不保存、不调用 T64-2。

**打开归档（Vault 提供 X-Wing 私钥种子）**：解析 Header 并计算 HBIND → 用 Vault 公钥计算 hint，遍历匹配槽（按文件顺序）→ 对每个候选 `ss ← X-Wing.Decapsulate(sk, kem_ct)`、派生 `K_slot`、`Open(wrapped_ak)`；失败继续下一候选；成功解出 32 字节 AK 后验证 `header_tag`（AAD=`L2_HTAG||header[0:prefix_len]`，nonce=`nonce_prefix||C0..`）；失败继续其他候选；所有候选失败统一 `ErrAuthentication`。成功后计算 `H_full`、`K_aead`（及 suite 5 的 `K_in/K_out`），进入记录解析。**不能**在 Header/槽/header_tag 验证前进入载荷、解压或 T64。

## 4. 记录、Frame、压缩与 Footer

记录/Frame 语义沿用 T1（[SPEC-T1](SPEC-T1.md) §3–§4），但使用 A2 的密钥、标签与 H_full：

- 记录头 8 字节 `R = type(1)||flags(1)||reserved(2)||body_len(u32 BE)`；flags/reserved 必须 0。数据 `type=1`，`body_len∈[25,1,048,600]`；Footer `type=2`，`body_len=48`。
- Frame 8 字节：`frame_version=1 || codec_id || flags=0 || reserved=0 || decoded_len(u32 BE)`，随后 `encoded_len` 字节 payload；`encoded_len = body_len - 24`；codec 0=raw、1=raw DEFLATE、2=zstd，编码/严格解码规则与 T1 §4.2 完全一致（raw 回退、候选由 `--compress auto|none|deflate|zstd` 控制、解码只按已认证 codec、不回退、1 MiB 硬上限、单成员精确消费）。
- 数据记录 `i=0..`，`prevTag` 初始 0^16；非末条 `decoded_len=1 MiB`，末条 1..1 MiB；短帧后只能 Footer；空输入只有 Footer。

```
Frame* = Frame                                    // suite 4
       = T64_2_apply(Frame; K_in, K_out)          // suite 5，仅完整 64B 块；尾部 <64B 原样
R_i   = 0x01 || 0x00 || 0x0000 || BE32(encoded_len + 24)
nonce_i = nonce_prefix || BE64(i)
AAD_i = L2_CHUNK || R_i || H_full || BE64(i) || prevTag
(C_i,T_i) = XChaCha20-Poly1305.Seal(K_aead, nonce_i, Frame*, AAD_i)
prevTag <- T_i
```

Footer（`n` 条数据记录，`total_plain` 为所有 decoded_len 之和）：

```
R_f   = 0x02 || 0x00 || 0x0000 || BE32(48)
P_f   = L2_EOF(16) || BE64(n) || BE64(total_plain)
nonce_f = nonce_prefix || BE64(0x8000000000000000)
AAD_f = L2_FOOTER || R_f || H_full || BE64(n) || BE64(total_plain) || prevTag
(C_f,T_f) = XChaCha20-Poly1305.Seal(K_aead, nonce_f, P_f, AAD_f)
```

Footer tag 后必须验证：明文 32 字节、L2_EOF 前缀、两个计数、Footer 后 EOF/无尾随；短帧后仅 Footer；数据/Footer AEAD 失败统一 `ErrAuthentication`；Header/槽/Header tag 失败也统一认证失败（结构错误另按格式错误）。`MaxOutputBytes` 零值=64 GiB，累计 decoded 输出超过限额返回 `ErrResourceLimit`；`T1Unpack` 的 tar 安全规则/ExtractLimits 在 A2 unpack 中复用，Header 的 payload_kind 必须为 2；A2Open 接受 kind 1/2。

## 5. T64-2 / TEM-512（仅 suite 5，实验）

### 5.1 公开置换 `P_T`

T64-2 是 64 字节宽块置换，状态为 `4×4×4` 的 `GF(2^8)` 张量，使用与 T1/T64-1 相同的域：`p(x)=x^8+x^4+x^3+x+1`（0x1B），AES `M`/`M^{-1}` 矩阵与字节布局 `flat[16*i+4*j+k]`。

- `C20`：512-bit ChaCha 公共置换。把 64 字节按 little-endian 解为 16 个 uint32 word，执行 **20 轮**（10 个 double-round）：每个 double-round 先对列 `(0,4,8,12),(1,5,9,13),(2,6,10,14),(3,7,11,15)`，再对斜线 `(0,5,10,15),(1,6,11,12),(2,7,8,13),(3,4,9,14)` 应用 ChaCha QuarterRound（`a+=b; d^=a; d=rotl(d,16); c+=d; b^=c; b=rotl(b,12); a+=b; d^=a; d=rotl(d,8); c+=d; b^=c; b=rotl(b,7)`，加法 mod 2^32）。**不**加入 ChaCha 密钥/计数器/常量；输入 64 字节就是初始 16 words，输出再按 little-endian 序列化。`C20^{-1}` 用逆序逆操作（先逆 double-round 的斜线再列，每 QuarterRound 逆序 `b=rotr(b,7); b^=c; c-=d; d=rotr(d,8); d^=a; a-=b; ...`），或等价的逆轮。
- **rev.1 公开常量硬化**：定义 `RC = SHAKE256(L_RC, 128)`，`L_RC = "ARGSEAL3/tensor64-v2/perm-const/v1" || 0x00`，`RC0=RC[0:64]`、`RC1=RC[64:128]`；`C20c(X)=C20(X ⊕ RC0) ⊕ RC1`，`C20c^{-1}(Y)=C20^{-1}(Y ⊕ RC1) ⊕ RC0`。原因：无常量时 `C20(0)=0`、`Λ(0)=0` 导致原候选有平凡固定点 `P_T(0)=0`；rev.1 在首次 G0/G2 实现中发现并修订，旧 KAT 不再适用。RC 是公开常量，不是秘密或安全强度来源；它仅消除必然而非偶然的零固定点，不声称 P_T 没有其他固定点。
- `Λ_tensor`：对 `X` 先做三模态 MDS（mode 0、1、2 顺序；`Y_i=⊕_j M[i][j]·X_j`，同 T64-1 §3.4），再做固定坐标置换：`σ(n) = (5n + 17) mod 64`，输出位置 `σ(n)` 接收输入位置 `n` 的字节（`Y[σ(n)] = X[n]`；逆用 `n=13*(m-17) mod 64` 计算 `X[n]=Y[m]`）。所有操作公开、可逆。
- `P_T(X) = C20c( Λ_tensor( C20c(X) ) )`，`P_T^{-1}(Y) = C20c^{-1}( Λ_tensor^{-1}( C20c^{-1}(Y) ) )`。两处 C20c 是同一个公开函数（相同固定算法与公开常量，无秘密）；`Λ_tensor` 是公开线性夹层。这是 T64-2 rev.1 的冻结定义（取代早先无 RC 的临时草稿）。

### 5.2 Even–Mansour 与帧处理

```
T64_2_Enc(K_in,K_out,X) = P_T(X ⊕ K_in) ⊕ K_out
T64_2_Dec(K_in,K_out,Y) = P_T^{-1}(Y ⊕ K_out) ⊕ K_in
```

- 密钥 `K_in/K_out` 按 §3 第 6 步派生（各 64B）；T64-2 不接收 nonce/序号，归档内所有块使用同一对密钥。
- `T64_2_apply(Frame)` 对 `floor(len(Frame)/64)` 个完整 64B 块依次加密，末尾 `len(Frame) mod 64` 字节原样拷贝；逆同理。长度不变，不处理空/不足 64B 的块。与 T64-1 一样，只能作为 AEAD 内部预处理，禁止单独 ECB 使用/当作 AEAD。
- **安全定位**：这是 T64-2 研究候选（TEM-512），不是已证明安全的生产原语。Even–Mansour 外壳在经典理想置换模型有标准生日界 PRP 论证候选；实际 `P_T` 不是已证明理想置换，ChaCha 的已知列旋转不变性/裸 EM–ChaCha 的约 2^128 查询级区分结果必须经 G2–G4 检查；白化密钥由 256-bit AK 派生，非 512-bit 独立熵；不是后量子 PRP；不得声称额外安全位数或替代 AEAD。T64-1/T1X 继续原样保留用于兼容/对照。
- **KAT**：固定 `AK=000102...1f`、`H_full=SHA-256(ASCII("ArgoSeal A2 T64-2 KAT header"))`、`P_T64=0005000200010001`，按 §3 第 6 步 derive K_in/K_out，输入 64 字节 `00..3F`；输出/KAT（rev.1，含 RC 常量）写入 `docs/vectors-a2-t64.json`，并以独立 Python 实现复核；不得在实现中临时改变输入定义。rev.1 发现前的旧 KAT 只保留为失败/修订历史，不得作为测试期望。另测试 C20 与独立 RFC 8439 20 轮置换实现一致、RC/C20c 与 C20c^{-1} 互逆、T64-2 正逆/尾部/边界/输入不变。

## 6. Axiom Vault

### 6.1 Vault 文件布局

Vault 文件 = 68 字节头 + AEAD 密文（至少 16 字节 tag）；文件大小上限 1 MiB，明文身份记录上限 64 KiB：

| 偏移 | 长度 | 字段 | 规则 |
|---:|---:|---|---|
| 0 | 8 | magic | `ARGVAULT` |
| 8 | 2 | version | 1 |
| 10 | 2 | kdf_id | 1 |
| 12 | 2 | flags | 0 |
| 14 | 2 | reserved0 | 0 |
| 16 | 4 | memory_kib | 同 A1 的 m 硬范围 |
| 20 | 4 | time | 1..64 |
| 24 | 1 | threads | 1..16 |
| 25 | 3 | reserved1 | 0 |
| 28 | 16 | salt | CSPRNG |
| 44 | 24 | nonce | CSPRNG；只用于 Vault AEAD |
| 68 | 余下 | ciphertext+tag | 68 字节头 + 解密失败 → 认证失败 |

Vault KDF（**每个 Vault 解锁一次**，不在每个归档重复）：

```
A_v  = Argon2id(password_NFC, salt, time, memory=m KiB, threads=p, keyLen=32, v=0x13, id)
VK   = HKDF-SHA-256(IKM=A_v, salt=salt, info=VAULT_KEY, L=32)
plaintext = XChaCha20-Poly1305.Open(VK, nonce, ciphertext, AAD=vault_header[0:68])
```

- 新 Vault 口令：合法 UTF-8、NFC、原始 ≤16,384 B、规范化后 1..4096 B、至少 12 个 Unicode 码点；解锁不强制最小长度（兼容既有）但空口令拒绝；`m,t,p` 在 Argon2id 分配前按硬范围和本地 Limits 检查。Vault 不保存 ROM rounds（只需 Argon2id 参数）。Argon2id 只在这里调用一次；A2 归档密钥不直接由口令派生。
- Vault 明文是 UTF-8 JSON（AEAD 保护；大小/未知字段严格限制）：`{"version":1,"identity_seed":"<base64 of 32-byte X-Wing seed>"}`。一个 Vault 一个身份；多个设备/身份使用多个 Vault 文件。`identity_seed` 由 `xwing.NewKeyFromSeed(seed)` 恢复私钥，公钥由 `dk.EncapsulationKey()` 得到；hint 按 §2.3 计算。禁止记录/错误信息泄露 seed。
- 口令错误/keyfile/密文改动 → 统一 `ErrAuthentication`（退出码 3）；Vault 头损坏 → 格式/不支持错误。Vault 无 keyfile 支持；keyfile 仍只属于旧 A1/T1/T1X 命令。

### 6.2 Vault/接收者 CLI 语义

- Vault 是新的本地单点：必须离线备份；丢失且无备份即无法解密对应身份的归档。没有门限恢复进入本轮核心。
- 支持一个 Vault 一个身份；发送者只需公开接收者 bundle，无需口令/Vault；打开归档时才解锁 Vault。
- `vault-init` 用前向安全口令确认（交互两遍）或 `--passphrase-file`；`vault-pub` 需解锁 Vault 后导出 recipient bundle。`--profile fast|balanced|paranoid` 只设置 Vault 的 Argon2id 参数（m/t/p），不改变归档格式。

## 7. Go API 与 CLI（阶段 1 必须提供）

### 7.1 Go API（package argoseal；导出名可微调但语义必须一致）

```go
const (
    A2Version = 3
    A2SuiteStable = 4
    A2SuiteTensor = 5
    A2TransformT64V2 = 2
)
type A2Header struct {
    Version, Suite, Flags uint16
    PayloadKind, TransformID uint8
    ChunkSize uint32
    NoncePrefix [16]byte
    SlotCount uint16
    HeaderLen uint32
    // 可按需增加 Hints [][16]byte 等公开字段；不要暴露 AK/K_slot/私钥
}
type A2SealOptions struct { Codec T1CodecPolicy } // 零值 auto；复用 T1 codec 常量
type A2OpenOptions struct { MaxOutputBytes uint64 }
type A2UnpackOptions struct { MaxOutputBytes uint64; ExtractLimits ExtractLimits }
type RecipientPublic struct { PublicKey []byte; Hint [16]byte }
type Vault struct { /* opaque */ }

func CreateVault(passphrase []byte, params Params, limits *Limits) (vaultBytes []byte, recipient *RecipientPublic, err error)
func ParseVault(vaultBytes, passphrase []byte, limits *Limits) (*Vault, error)
func (v *Vault) Recipient() *RecipientPublic
func (v *Vault) Close()
func (r *RecipientPublic) Marshal() ([]byte, error)       // JSON recipient bundle
func ParseRecipientPublic(data []byte) (*RecipientPublic, error)

func A2Seal(dst io.Writer, src io.Reader, recipients []*RecipientPublic, opts *A2SealOptions) (*A2Header, error)
func A2Open(dst io.Writer, src io.Reader, vault *Vault, opts *A2OpenOptions) (*A2Header, error)
func A2Pack(dst io.Writer, srcDir string, recipients []*RecipientPublic, opts *A2SealOptions) (*A2Header, error)
func A2Unpack(dstDir string, src io.Reader, vault *Vault, opts *A2UnpackOptions) (*A2Header, error)
func A2Inspect(src io.Reader, limits *Limits) (*A2Header, error) // 只解析 suite 4/5，不认证
func A2SelfTest() error

// 实验：只写/读 suite 5 / transform 2；调用者必须显著标注 EXPERIMENTAL，CLI 强制 --experimental。
func A2XSeal(...); func A2XOpen(...); func A2XPack(...); func A2XUnpack(...)
```

- 错误哨兵沿用 A1；`A2Seal`/`A2XSeal` 不接收口令/密钥，只收接收者公钥；`A2Open`/`A2XOpen` 收已解锁的 `*Vault`（不得自动解锁/读口令）。`A2X*` 拒绝 suite 4，`A2*` 拒绝 suite 5；`A2Inspect` 可解析两者。
- `RecipientPublic.Marshal` 生成 §2.3 JSON；`ParseRecipientPublic` 严格校验 schema/长度/hint。`CreateVault` 默认 `params` 全零→DefaultParams；返回的 `recipient` 与解锁后 `v.Recipient()` 一致。`ParseVault` 的 `vaultBytes` 可能来自不可信文件，必须先校验再 Argon2id 分配。
- `A2Open`/`A2Unpack` 的 `MaxOutputBytes` 零值=64 GiB；`ExtractLimits` 零字段默认；等于上限合法。Tar/路径/阶段提交规则复用 A1 §6。`A2Inspect` 不读正文、不派生 AK/KEM，只读 header 并检查结构/上限。
- 保留 T1/A1 导出 API 不变；新增内部包或文件可自由组织。T64-2 实现必须放独立文件（建议 `t64_2.go`），并导出/保留测试钩子做 G0–G3。

### 7.2 CLI（软件版本 3.0.0）

保留 A1/T1/T1X 全部命令；新增：

```text
argoseal vault-init  -o VAULT [--profile fast|balanced|paranoid] [--passphrase-file FILE]
argoseal vault-pub   -i VAULT -o RECIPIENT [--passphrase-file FILE]
argoseal a2seal      -o OUT --to RECIPIENT [--to RECIPIENT ...] [--compress auto|none|deflate|zstd] INPUT
argoseal a2open      -i ARCHIVE -o OUT --vault VAULT [--passphrase-file FILE]
argoseal a2pack      -o OUT --to RECIPIENT [...] [--compress ...] DIR
argoseal a2unpack    -i ARCHIVE -o NEWDIR --vault VAULT [--passphrase-file FILE]

argoseal a2xseal     --experimental ...（同 a2seal）
argoseal a2xopen     --experimental -i ARCHIVE -o OUT --vault VAULT ...
argoseal a2xpack     --experimental ...（同 a2pack）
argoseal a2xunpack   --experimental -i ARCHIVE -o NEWDIR --vault VAULT ...

argoseal inspect [--json] INPUT    # 自动识别 A1/T1/T1X/A2/A2X；不认证
argoseal selftest                  # A1 + T1/T1X + A2/A2X 自测；成功 0，失败 8
```

- 参数可交错、支持 `--flag=value`；`--to` 可重复（顺序=槽顺序），至少一个；`vault-init`/`vault-pub` 不需要 `--to`。`a2*` 的 `--vault`/`--to` 路径须为普通文件（拒绝目录；符号链接按普通路径解析规则处理，须在文档说明）。`--profile` 只用于 `vault-init`（以及旧命令），不用于 `a2seal/a2pack`（因为归档不再有 KDF 成本参数）。
- `a2*` 不需要口令（`--vault` 命令用 Vault 口令解锁）。`a2open/a2unpack` 的口令交互与 `--passphrase-file` 语义沿用 A1（两遍仅在创密命令；解锁一次）。`vault-init` 需确认口令；`vault-pub`/`a2open`/`a2unpack` 只输入一次。
- `a2x*` 无 `--experimental` 退出 2，stderr 含实验/`EXPERIMENTAL` 警告；带标志时成功 stderr 也打印实验警告。`a2*` 拒绝 suite 5 文件，`a2x*` 拒绝 suite 4，不能交叉读取。
- 输出文件默认不覆盖；`vault-init`/`vault-pub` 与旧命令一样写 staging 后提交（不替换）；`vault` 是私有文件，POSIX 0600；Windows 私有 staging/文件规则沿用现有私有创建实现。输入/输出重叠检查、`--force` 不支持、退出码 2/3/4/5/6/7/8 沿用 A1。
- `inspect --json` 对 A2 必须含 `authenticated:false`、`format`（如 `"ArgoSeal-A2"`/`"ArgoSeal-A2-X"`，或稳定 `"ArgoSeal-A2"` + suite；测试按字段接受）、`version:3`、`suite_id`、`transform_id`、`payload_kind`、`slot_count`、`experimental`（suite 5=true，否则 false）、`warning`；不显示 seed/AK，不读取正文。A1/T1/T1X 的 inspect 输出字段保持兼容。
- 版本：`argoseal 3.0.0`；旧 Python 测试的版本断言更新为 3.0.0（不改变其它断言）。`--help` 列出新命令及实验警告。
- 新命令统一使用 `a2` 前缀；旧 `seal/open/pack/unpack`（A1）、`c*`（T1）、`x*`（T1X）保持原语义。

## 8. 验收测试矩阵（阶段 1）

**Vault/接收者**
- CreateVault/ParseVault 往返；错误口令/改密文/改头/截断/未知字段失败；空口令、缺少终端、口令文件换行规则；Argon2id 参数在分配前检查；Vault 文件无法被误当 A1/T1/A2 归档。多个 Vault 身份互不能解开对方槽。
- RecipientPublic JSON 往返/严格校验/错误 hint/错误长度/base64/未知字段/截断；加密端不需要 Vault，只用公钥包。
- AS1：换错 Vault、改 hint、改 slot_nonce、改 kem_ct、改 wrapped_ak、改 header_tag、改 header_len/slot_count/flags/transform、删/插/重排槽、把 suite 4 Header 改成 suite 5 等全部失败且不输出最终明文。
- Vault 备份/恢复（同一文件复制）可用；丢失 Vault/口令无法解密（不可恢复）。A2-S 不调用 T64-2。

**A2 容器/密钥**
- 新 `ARGSEAL3` Header/槽/HBIND/H_full 的 KAT 与独立实现；X-Wing 组合向量/KAT（固定库版本）；每槽独立解密与多接收者（2-3 个 Vault，任一可打开，错误 Vault 不行）。
- A2-S 与 T1 相同大小序列往返（empty/1B/1MiB±1/2MiB+777），压缩 auto/none/deflate/zstd，随机 raw 回退不膨胀，c/a2 命名空间互斥。
- 记录/帧严格解码（复用 T1 的全部负向测试：截断、尾随零、第二 zstd frame、flate 第二流/尾随、输出少/多、未知 codec、长度约束、短帧后数据帧）；篡改/重排/删除/截断/尾随/Footer 替换/跨文件拼接均失败；`MaxOutputBytes` 等于允许/超过拒绝；payload_kind 1/2 语义；A2Inspect 不认证不读正文。
- A2 旧命令 A1/T1/T1X 全部回归（旧 Go + Python CLI 套件）；A2 文件被旧工具/旧 suite 命令拒绝，反之亦然。所有对象/错误信息不含 seed/AK。`--to` 缺失/重复参数/不存在文件/坏 JSON、输出已存在、staging 残留、无终端等 CLI 错误码与清理。

**A2-X / T64-2**
- T64-2 独立文件实现；C20 与 RFC 8439 20 轮公共置换对照；Λ/M/M^-1/σ 可逆；KAT（输入/派生见 §5）；64B 整块、尾部 <64B 原样、输入不变；不同 AK/H 输出不同；篡改/错误密钥不可逆；slot/header/记录顺序仍先 AEAD 后逆 T64（测试在 AEAD 失败路径不调用 inverse）。
- A2-X 要求 `--experimental`，成功有警告；A2-S 拒绝 suite 5、A2-X 拒绝 suite 4；A2X inspect 字段；A2X pack/unpack 往返；旧 T1X/T64-1 仍可用且互不混用。
- **验证 harness（G0–G3）**：至少实现并运行 (G0) 可逆/KAT/边界/独立向量校验；(G1) 实现正确性、fuzz/负向、性能基准；(G2) 统计雪崩/偏差/固定点/已知 ChaCha 列旋转不变性在 P_T 上检查/低秩线性对称性检查的最小脚本；(G3) 记录哪些自动化分析已做、哪些未做（不声称完整密码分析）。结果写入 `review/A2_T64_2_VALIDATION.md` 与 `test-results/`；G4/G5 产品化不在阶段 1。

## 9. 阶段 1 不实现/必须保留的声明

- 不实现门限 Vault、ML-KEM-1024、自组合 KEM、4D 宽 SPN T64-2-A、AEAD 替换、签名/匿名槽/前向保密/抗回滚。
- **T64-2/TEM-512 在 G0–G3 工作完成并经用户再次确认前，不是默认；即使做完也仍需 G4/G5 外部评审/审计。** 不得声称“张量=极端安全”“T64-2 已证明安全/已晋升/比 XChaCha 更强”“512-bit 块=512-bit 安全”“后量子 PRP”“门限/份额让归档信息论安全”。唯一可称信息论的是未来可选门限份额的隐私（本轮不实现）。
- A2-S 的安全依据是标准原语 + 固定 X-Wing 规范组合；其新组合/实现仍需独立评审。A2 新格式、Vault 与 T64-2 都未经外部正式密码学审计。
