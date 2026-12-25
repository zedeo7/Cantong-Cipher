# ArgoSeal-T1 / T1X 规范（v2.0，冻结实现基线）

> 状态：供实现、测试与独立评审使用的冻结规范。A1（[SPEC.md](SPEC.md)）保持原样；T1/T1X 是**新格式**，不是 A1 的字节兼容扩展。设计依据：[张量设计](../design-t1/01-tensor-design.md)、[压缩实测](../design-t1/02-compression.md)、[红队评审](../design-t1/03-redteam.md)。

## 0. 定位与声明纪律

- **T1（生产候选、默认新功能）**：标准 Argon2id + 公开 ROM + HKDF-SHA256 + XChaCha20-Poly1305 的认证加密容器；新增经认证的逐帧无损压缩（raw / DEFLATE / zstd）。**T1 不含任何自制密码原语，不声称比 A1 密码学更强**；价值是体积更小、仍保持原等级的标准密码学边界与流式/失败清理语义。
- **T1X（实验性、默认不启用）**：在 T1 基础上，对每条记录的已编码帧应用自制可逆 64 字节张量 SPN 置换 **T64-1**，再做标准 AEAD。T64-1 的**可逆性/双射**有初等依据；其 PRP/抗差分/线性/积分/侧信道性质**完全未验证**，**不提供额外安全声明**，不得计入安全位数，也不得用于真实高价值秘密。CLI 必须显式传 `--experimental` 才运行，并在成功/帮助/JSON 中醒目标注。
- 已否决的方向：自创 AEAD/分组密码替代 Argon2id/XChaCha；把张量层放进默认 T1；用实数 SVD/量化做有损“压缩”；keyless 低秩/差分预处理作为默认 codec；brotli/xz 作为默认自动候选（解码器窗口/依赖/匹配器缺陷，见压缩报告）。T1X 的 T64 是**唯一**例外研究构造，隔离在 suite=3 和独立命令后。
- 压缩改变**密文长度**：每条记录密文长度只泄露编码后长度，而压缩后的长度与明文可压缩性相关（CRIME/BREACH 类风险）。本格式面向静态归档；若攻击者可注入明文并观察长度，使用 `--compress none`。不能声称压缩不影响机密性。
- 未经过外部正式密码学审计；T1/T1X 的评审为 AI 子智能体独立复核，不等于人类正式审计。

## 1. 版本、套件与标识

| 项目 | A1（保持） | T1（新） | T1X（实验） |
|---|---|---|---|
| magic（8 字节） | `ARGSEAL1` | `ARGSEAL2` | `ARGSEAL2` |
| version | 1 | 2 | 2 |
| suite_id | 1 | **2** | **3** |
| kdf_id | 1 | **2** | **2** |
| transform_id（偏移 17） | reserved0=0 | **0** | **1** |
| 密码核心 | 标准 | 标准 | 标准 + T64-1（AEAD 内） |

- 新软件版本：`argoseal 2.0.0`；A1 命令/格式/KAT/旧归档继续工作且字节不变。
- 拒绝规则：magic/version/suite/kdf/flags/transform 组合必须精确匹配上表；未知组合、非零 flags、未知 codec、保留位非零、错误长度一律在分配/派生/解码前拒绝。A1 工具拒绝 T1/T1X，T1 工具拒绝 A1/T1X，T1X 工具拒绝 A1/T1。T1/T1X 写入命令不能静默回退到 A1。

## 2. T1 Header（134 字节）与域分离

字段偏移与 A1 相同，但解析器、magic、version、suite、标签全新；偏移 17 为 `transform_id`（A1 为保留零）。

| 偏移 | 长度 | 字段 | T1 / T1X 规则 |
|---:|---:|---|---|
| 0 | 8 | magic | `ARGSEAL2` |
| 8 | 2 | version | 2 |
| 10 | 2 | suite_id | 2（T1）或 3（T1X） |
| 12 | 2 | kdf_id | 2 |
| 14 | 2 | flags | 0 |
| 16 | 1 | payload_kind | 1 不透明字节；2 规范 tar；其他拒绝 |
| 17 | 1 | transform_id | T1=0；T1X=1；其他组合拒绝 |
| 18 | 4 | header_len | 134 |
| 22 | 4 | chunk_size | 1,048,576（1 MiB，固定） |
| 26 | 4 | memory_kib `m` | 同 A1 硬范围/限额 |
| 30 | 4 | time `t` | 同上 |
| 34 | 1 | threads `p` | 同上 |
| 35 | 1 | reserved1 | 0 |
| 36 | 2 | rom_rounds | 8..256，同 A1 限额 |
| 38 | 16 | salt | CSPRNG；16 字节 |
| 54 | 16 | nonce_prefix | CSPRNG；16 字节 |
| 70 | 48 | wrapped_dek | 32 字节密文 + 16 字节 tag |
| 118 | 16 | header_tag | 空明文 XChaCha20-Poly1305 tag |

```
KCTX2 = header[0:54]              // magic 至 salt 结束
H     = SHA-256(header[0:134])     // 完整 Header，含 wrapped_dek 与 header_tag
```

KDF 参数合法范围/默认值与 A1 完全相同；默认档位仍：fast(64 MiB,t=2,p=1,rom=32)、balanced(256 MiB,t=3,p=2,rom=64)、paranoid(1 GiB,t=4,p=4,rom=128)。本地 `Limits` 语义同 A1：字段为零取默认，最大只能收紧；在 Argon2id 分配前检查。`T1Header` 的所有字段都必须先严格校验，再做 KDF。

## 3. KDF-T1

标签均为 ASCII + 末尾 `\x00`：

```
L2_PRE="ARGSEAL2/prehash/v1"        L2_KF="ARGSEAL2/keyfile/v1"
L2_ROM="ARGSEAL2/public-rom/v1"     L2_RSEL="ARGSEAL2/rom-select/v1"
L2_RMIX="ARGSEAL2/rom-mix/v1"       L2_KEK="ARGSEAL2/kek/v1"
L2_WRAP="ARGSEAL2/wrap/v1"          L2_HEADER="ARGSEAL2/header/v1"
L2_CHUNK="ARGSEAL2/chunk/v1"        L2_FOOTER="ARGSEAL2/footer/v1"
L2_EOF="ARGSEAL2/eof/v1"            // 可见 15 字节 + NUL = 恰好 16 字节
```

构造形状与 A1 §4 相同，但全部使用上述标签与 `KCTX2`：

```
P0 = SHA-512(L2_PRE || KCTX2 || flagByte || BE32(len(pw)) || pw || tail)
ROM = SHAKE256(L2_ROM) 的前 4,194,304 字节，64 字节/块，65,536 块
对 j=0..rom_rounds-1:
    sel_j = HMAC-SHA-512(P0, L2_RSEL || KCTX2 || BE32(j))
    idx_j = BE16(sel_j[0:2])
    T = T || sel_j[0:2] || ROM[idx_j*64:(idx_j+1)*64]
P1 = HMAC-SHA-512(P0, L2_RMIX || KCTX2 || BE32(rom_rounds) || T)
A  = Argon2id(password=P1, salt=salt[16], time=t, memory=m KiB, threads=p,
              keyLen=32, version=0x13, type=id)       // 恰好一次
KEK = HKDF-SHA256(IKM=A, salt=salt[16], info=L2_KEK || KCTX2, L=32)
```

口令处理（UTF-8、NFC、原始 ≤16,384、规范化后 1..4,096 字节、新加密最少 12 码点）、可选 keyfile（nil/未提供 vs 非 nil 空=错误；1..16 MiB；KF 公式同 A1）、预哈希 `tail` 与 `flagByte`、ROM 选块/混入方法、一次性 Argon2id 与中间秘密清零要求全部与 A1 §4 相同，只是标签/上下文换成 T1。ROM 表与 A1 表因标签不同而不同，各自 4 MiB；可分别缓存只读。T1 不增加第二个内存困难 KDF。

### 3.1 包装、Header 标签、nonce 域

```
nonce_wrap   = nonce_prefix || BE64(0x4000000000000000)
AAD_WRAP     = L2_WRAP || KCTX2 || nonce_prefix
wrapped_dek  = XChaCha20-Poly1305.Seal(KEK, nonce_wrap, DEK[32], AAD_WRAP)
nonce_header = nonce_prefix || BE64(0xC000000000000000)
AAD_HEADER   = L2_HEADER || header[0:118]
header_tag   = XChaCha20-Poly1305.Seal(DEK, nonce_header, empty, AAD_HEADER)
```

DEK 为每归档独立 CSPRNG 32 字节。数据记录 nonce 高两位 `00`、Footer `10`、包装 `01`、Header `11`；跨域/同域不得复用 nonce。T1X 的 T64 密钥从 DEK 与完整 H 派生，见 §5。

## 4. 记录、认证帧与 Footer

### 4.1 外层记录

记录布局与 A1 相同：8 字节 `R = type(1)||flags(1)||reserved(2)||body_len(u32 BE)`，后接 body（密文后附 16 字节 tag）。外层 body_len 只反映**编码后**帧长度。

- 数据记录 `type=1`，flags=reserved=0，`body_len ∈ [25, 1,048,600]`。`encoded_len = body_len - 24`，范围 `1..1,048,576`；`len(Frame)=8+encoded_len`；`body_len = encoded_len + 24 = len(Frame)+16`（8 字节 frame 头 + 16 字节 tag）。**body_len 不包含 8 字节 `R`。**
- Footer `type=2`，flags=reserved=0，`body_len=48`。其他类型/长度/保留值直接格式错误。先按上述硬界读取 body，不能按不可信长度分配更大缓冲。
- 空明文没有数据记录，只有 Footer：`n=0,total_plain=0,prevTag=0^16`。

### 4.2 Frame（AEAD 明文的逻辑内容）

```
Frame = frame_version(1) || codec_id(1) || flags(1) || reserved(1)
        || decoded_len(u32 BE) || encoded_payload[encoded_len]
frame_version=1, flags=0, reserved=0
codec_id: 0=raw, 1=raw DEFLATE, 2=zstd（其他拒绝）
```

- `decoded_len` 为解压后的原始块长度，`1..1,048,576`；`encoded_len` 由外层 `body_len - 24` 得到，`1..1,048,576`。
- raw（0）：必须 `encoded_len = decoded_len`，payload 即原文字节。
- DEFLATE（1）：必须 `1 ≤ encoded_len < decoded_len`，payload 是 **raw DEFLATE（RFC 1951）** 单个流：无 zlib/gzip 外壳、无预设字典、固定 32 KiB 窗口。编码使用 Go `compress/flate` level 9。
- zstd（2）：必须 `1 ≤ encoded_len < decoded_len`，payload 是**单个 zstd frame**，无字典、可选 frame CRC（编码器启用 CRC）、窗口不超过 1 MiB。编码使用 `github.com/klauspost/compress v1.17.9`，`SpeedBestCompression`、并发 1、窗口 1 MiB、CRC 开。zstd 库的“best”在同一版本内确定；不承诺跨版本编码字节一致，只要求标准 zstd 帧可解码。
- 编码器按策略对完整原始块尝试候选并取**最小 encoded 长度**：auto = {raw, DEFLATE-9, zstd-best}，raw = {raw}，deflate = {raw, DEFLATE-9}，zstd = {raw, zstd-best}。平局顺序 raw → DEFLATE → zstd。压缩候选只有严格更小才胜出；因此输出永不因压缩而膨胀。帧头长度固定，不受选择影响。`decoded_len` 必须与实际解出字节数完全一致。
- 解码器**只按已认证的 codec_id 选择一个解码器**；未知 codec 返回不支持，绝不尝试其他 codec 或 raw 回退。
- **先认证、后解释、整帧成功才释放**：先验证外层 AEAD tag；T1X 再逆 T64；然后解析 Frame 头、检查约束、解压到至多 `decoded_len+1` 字节缓冲；实际输出必须恰好为 `decoded_len`。任何截断、额外输出、解码器错误、尾随字节/第二成员都失败。
- DEFLATE 严格性：必须精确消费 `encoded_payload` 的 `encoded_len` 字节（不接受尾随零、第二流或未消费字节）。参考实现可以用自身计数的 `io.Reader+io.ByteReader` 传给 `flate.NewReader` 并核对计数；必须测试 valid、截断 1 字节、追加 4 个零字节、拼接第二流。若实现无法证明精确消费，不得启用该 codec。
- zstd 严格性：解码器必须设 `WithDecoderConcurrency(1)`、`WithDecoderMaxWindow(1<<20)`、`WithDecoderMaxMemory(64<<20)`、低内存模式；读取至多 `decoded_len+1` 字节，实际必须恰好 `decoded_len` 且无解码器错误；必须验证输入只包含一个 frame 且所有 `encoded_len` 字节被消费（拒绝尾随垃圾、第二 frame、截断；如果库自动拼接 frame，由输出 >decoded_len 拒绝）。编码器默认 `WithEncoderConcurrency(1)`、`WithEncoderCRC(true)`、`WithWindowSize(1<<20)`。
- 解码阶段的错误（在 AEAD tag 已通过后）归为 `ErrFormat`/`ErrUnsupported`，不归为认证失败；AEAD tag 失败始终 `ErrAuthentication`。

### 4.3 分块规则、链式 tag 与 Footer

数据记录序号 `i` 从 0 递增，`i < 2^62`。第一条 `prevTag=0^16`。

- 非最后一条数据记录必须 `decoded_len = 1,048,576`；最后一条为 `1..1,048,576`。解码器若已遇到 `decoded_len<1 MiB` 后下一条仍是数据记录，立即 `ErrFormat`；空块不存在。只有真正到达原始输入 EOF 后才写 Footer。恰为 1 MiB 整数倍的明文，最后一块仍是 1 MiB，随后直接 Footer，不加空数据记录。
- T1（suite 2）：`Frame* = Frame`。T1X（suite 3）：`Frame* = T64_apply(Frame)`，对完整 64 字节块逐块置换，末尾 `len(Frame) mod 64` 字节保持原样（见 §5）。T64 不改变长度，不作用于 Header、Footer、tag 或 wrapped DEK。

```
R[i]   = 0x01 || 0x00 || 0x0000 || BE32(encoded_len + 24)
nonce_i = nonce_prefix || BE64(i)
AAD_i   = L2_CHUNK || R[i] || H || BE64(i) || prevTag
(C_i,T_i) = XChaCha20-Poly1305.Seal(DEK, nonce_i, Frame*, AAD_i)
body_i = C_i || T_i,   prevTag <- T_i
```

Footer（`n` 数据记录数；`total_plain` 为**解码后明文总字节数**，`uint64` 累计并检查溢出）：

```
R[f]  = 0x02 || 0x00 || 0x0000 || BE32(48)
P[f]  = L2_EOF(16) || BE64(n) || BE64(total_plain)
nonce_f = nonce_prefix || BE64(0x8000000000000000)
AAD_f = L2_FOOTER || R[f] || H || BE64(n) || BE64(total_plain) || prevTag
(C_f,T_f) = XChaCha20-Poly1305.Seal(DEK, nonce_f, P[f], AAD_f)
```

解码在 Footer tag 验证后必须检查：明文长度 32、前 16 字节精确等于 `L2_EOF`、两个计数等于实际值、Footer 后**没有更多字节**（任何尾随→`ErrTrailingData`；到 EOF 前没读到 Footer→`ErrTruncated`）。`body_len` 中的编码后长度不额外进入 Footer；它已由 `R_i`/H/prevTag 的 AAD 认证。T1 不支持随机访问、断点续传、原地改密或只重包装 DEK；升级/改密必须解密后重新加密。

## 5. T1X 的 T64-1 实验张量层（规范，仅 suite=3）

T64-1 是定义在 64 字节块上的 16 轮 SPN 式可逆置换；**不是 AES**，只使用公开的 AES S-box/AES MixColumns 矩阵作为组件；没有抗差分/线性/积分/侧信道等分析结论。完整推导见 [01-tensor-design](../design-t1/01-tensor-design.md) §3。

### 5.1 代数与基本映射

- 域 `GF(2^8)`：AES 不可约多项式 `x^8+x^4+x^3+x+1`（`0x1B`），加法 XOR；乘法普通多项式乘后约简。校验：`0x57·0x83=0xC1`，`0x53^{-1}=0xCA`，AES `S(0x53)=0xED`。
- S-box：FIPS 197 AES S-box `S`，逐字节作用；逆用 AES inverse S-box。S-box 查表会带来缓存/时序侧信道风险，T1X 不声称抗侧信道。
- 状态：`X[i][j][k] = flat[16*i+4*j+k]`，`i,j,k∈0..3`，共 64 字节。
- 模 0/1/2 扩散 `Λ`：依次对每个轴用固定 AES MixColumns 矩阵 `M=[[02,03,01,01],[01,02,03,01],[01,01,02,03],[03,01,01,02]]` 做 `Y_i=⊕_j M[i][j]·X_j`：先 mode 0（固定 j,k，对 i 收缩），再 mode 1（固定 i,k，对 j），再 mode 2（固定 i,j，对 k）。`Λ^{-1}` 用 `M^{-1}=[[0E,0B,0D,09],[09,0E,0B,0D],[0D,09,0E,0B],[0B,0D,09,0E]]` 按 mode 2、1、0 反向收缩。
- 坐标置换 `π_r(n) = (5n + 17(r+1)) mod 64`，`r=0..15`；正向 `Y[π_r(n)] = X[n]`，逆向 `X[n] = Y[π_r(n)]`（等价 `π_r^{-1}(m)=13*(m-17(r+1)) mod 64`，负数取正模）。
- 字节块下标是固定扁平顺序 `n=16i+4j+k`，不涉及整数溢出。

### 5.2 密钥、轮常量与算式

```
P = BE16(3) || BE16(1) || BE16(16) || BE16(1)      // suite=3, transform=1, R=16, profile=1
L2_T64_KEY   = "ARGSEAL2/tensor64/key/v1" || 0x00
L2_T64_RK    = "ARGSEAL2/tensor64/round-keys/v1" || 0x00
L2_T64_CONST = "ARGSEAL2/tensor64/round-constants/v1" || 0x00
H = SHA-256(完整 T1X Header)
TK = HKDF-SHA256(IKM=DEK, salt=H, info=L2_T64_KEY || P, L=32)
OKM = HKDF-Expand(PRK=TK, info=L2_T64_RK || P, L=18*64)
K_pre=OKM[0:64]; K_r=OKM[(r+1)*64:(r+2)*64] (r=0..15); K_post=OKM[17*64:18*64]
C = SHAKE256(L2_T64_CONST || BE16(16) || BE16(1), 64*16); C_r=C[64r:64(r+1)]
```

- 正向 T64（只对完整 64 字节块）：`X ^= K_pre`；对 r=0..15：`X = S^64(X)`（逐字节 S）、`X = Λ(X)`、`X = π_r(X)`、`X ^= K_r ^ C_r`；最后 `X ^= K_post`。
- 逆向 T64：`X ^= K_post`；对 r=15..0：`X ^= K_r ^ C_r`、`X = π_r^{-1}(X)`、`X = Λ^{-1}(X)`、`X = S^{-1,64}(X)`；最后 `X ^= K_pre`。
- 每轮顺序不可交换；轮密钥/常量异或、S-box、Λ、π 都是双射，因此正向有明确逆。**KAT（只证明算术一致）**：DEK=`000102...1f`，H=`SHA-256(ASCII("ArgoSeal-T1 design KAT header"))`=`9CF6168C2A17C44B7A3342596EA9CDA2D16E3C36BED7E87E8BDCC83D458C5834`；TK=`E6739BAE8CF55C5AF48836858F612FD20AD13AECFF83875D72B583B891BF964A`；输入两行 `000102...1f 202122...3f`（即 0x00..0x3F）的 64 字节输出为 `DEB205865D746823C6F3C41D206D04975E3C95680E9EBC7186F2B21B74326209 19EE18BAB624D350934018DC8601102691DFE9E1E184C7E0651BF6A65E933842`。还要测试 GF 基础例、`S`/`S^{-1}` 互逆、`M·M^{-1}=I`、π 互逆、T64 正逆往返、空/全零/全一/64 字节边界与不足 64 字节尾部不变。
- T64 是归档级、记录级同一组轮密钥，无 tweak；相同 64 字节明文块产生相同中间块，必须由外层 XChaCha 唯一 nonce/AEAD 隐藏。不得脱离 AEAD 单独使用。

## 6. 流式、资源限额与错误语义

- 每帧解码输出上限 1 MiB；T1Open/T1Unpack 的 `MaxOutputBytes` 默认 64 GiB（零值取默认），累计 `total_plain` 超过即 `ErrResourceLimit`；累计/偏移在 `uint64` 中无溢出。
- 编码器：T1 1 MiB 原始缓冲；满块即可编码写出；最后不足 1 MiB 的块在 `Close()` 写出；空输入只写 Footer；关闭顺序：压缩/写入完成 → T1 writer Close 写 Footer → 不关闭调用方 dst。错误后不得写 Footer，应 `Abort()`/清理。
- 解码器：先读/校验 T1 Header，再做 KDF/解包/Header tag；数据记录逐条 AEAD 验证、T1X 逆 T64、Frame 解码，整帧成功后才把该帧明文交给 `Read`；`Close()` 必须排空未读的解码明文字节并验证 Footer、计数、尾随/EOF，幂等。`Read` 可能在后续返回认证/截断/格式错误；全有或全无由调用者 staging 保证。
- `T1Unpack` 只接受 payload_kind=2；`T1Open` 接受 kind 1/2（原始解码后字节）。`T1Inspect` 只读取并解析 T1 Header（任一 suite 2/3），不认证、不派生、不读正文。CLI `inspect` 按 magic 自动分派 A1/T1/T1X，仍只报告未认证声明。`T1X*` 函数只接受 suite=3；`T1*` 写入只写 suite=2，读取只接受 suite=2。
- 错误哨兵沿用 A1（`errors.Is`）：`ErrAuthentication`（口令/keyfile/包装/Header tag/数据 tag/Footer tag 失败，统一消息）、`ErrFormat`（结构/帧/codec 解码失败）、`ErrUnsupported`（未知 magic/版本/suite/codec/组合）、`ErrTruncated`、`ErrTrailingData`、`ErrResourceLimit`、`ErrInvalidArgument`、`ErrUnsafeArchive`、`ErrArchiveCollision`、`ErrDestinationExists`。

## 7. Go API（包 `argoseal`）

实现必须至少提供以下导出接口（可增加不改变协议的辅助）：

```go
type T1CodecPolicy uint8
const (
    T1CodecAuto T1CodecPolicy = iota
    T1CodecRaw
    T1CodecDeflate
    T1CodecZstd
)

type T1Header struct {
    Version     uint16
    Suite       uint16
    KDF         uint16
    Flags       uint16
    PayloadKind uint8
    TransformID uint8
    ChunkSize   uint32
    Params      Params
    Salt        [16]byte
    NoncePrefix [16]byte
}

type T1SealOptions struct {
    Params Params        // 全零 => balanced；与 A1 相同校验/限额语义
    Limits *Limits
    Codec  T1CodecPolicy // 零值 auto
}

type T1OpenOptions struct {
    Limits         *Limits
    MaxOutputBytes uint64 // 零 => 64 GiB
}

type T1UnpackOptions struct {
    Limits         *Limits
    MaxOutputBytes uint64
    ExtractLimits  ExtractLimits // 零字段 => 默认
}

func T1Seal(dst io.Writer, src io.Reader, passphrase, keyfile []byte, opts *T1SealOptions) (*T1Header, error)
func T1Open(dst io.Writer, src io.Reader, passphrase, keyfile []byte, opts *T1OpenOptions) (*T1Header, error)
func T1Pack(dst io.Writer, srcDir string, passphrase, keyfile []byte, opts *T1SealOptions) (*T1Header, error)
func T1Unpack(dstDir string, src io.Reader, passphrase, keyfile []byte, opts *T1UnpackOptions) (*T1Header, error)
func T1Inspect(src io.Reader, limits *Limits) (*T1Header, error)

// 实验性 T1X：相同参数类型，只写/读 suite=3，AEAD 前/后使用 T64-1。
func T1XSeal(...) (*T1Header, error)
func T1XOpen(...) (*T1Header, error)
func T1XPack(...) (*T1Header, error)
func T1XUnpack(...) (*T1Header, error)
func T1Inspect(...) // T1Inspect 同时解析 suite 2/3，调用方按 Header.Suite 区分

func T1SelfTest() error // KAT、基础往返、T1 压缩/严格解码、T1X T64 往返与篡改
```

- `T1X*` 函数必须有显式实验标记的文档注释；普通 T1 路径不得调用 T64。`T1Inspect` 不认证，返回的 Suite 可能为 2 或 3；若调用方用 T1Open 打开 suite=3 必须 `ErrUnsupported`，T1XOpen 打开 suite=2 同样 `ErrUnsupported`。
- `T1Seal`/`T1XSeal` 的 `Codec` 只影响编码候选；解码只看帧内已认证 codec。新加密口令最少 12 码点规则与 A1 相同；解密不执行最小长度。keyfile 的 nil/空规则同 A1。
- A1 的 `Seal/Open/Pack/Unpack/Inspect/SelfTest` 和既有导出名不得改变行为或签名。

## 8. CLI（软件 2.0.0）

保留 A1 命令原样，新增：

```text
argoseal cseal   [--profile ...] [--compress auto|none|deflate|zstd] [--keyfile FILE] [--passphrase-file FILE] INPUT -o OUTPUT
argoseal copen   [--keyfile FILE] [--passphrase-file FILE] INPUT -o OUTPUT
argoseal cpack   [--profile ...] [--compress ...] [--keyfile FILE] [--passphrase-file FILE] DIR -o OUTPUT
argoseal cunpack [--keyfile FILE] [--passphrase-file FILE] INPUT -o NEWDIR

argoseal xseal   --experimental [同 cseal 选项] ...
argoseal xopen   --experimental [同 copen 选项] ...
argoseal xpack   --experimental [同 cpack 选项] ...
argoseal xunpack --experimental [同 cunpack 选项] ...

argoseal inspect [--json] INPUT     # 自动识别 A1/T1/T1X
argoseal selftest                   # A1 selftest + T1/T1X KAT/往返/篡改
argoseal --help | --version         # version = argoseal 2.0.0
```

- `--compress` 映射：auto→`T1CodecAuto`（默认）；none→raw；deflate→deflate 候选；zstd→zstd 候选。解码不读此选项。
- `x*` 命令缺少 `--experimental` 时必须退出 2 并打印“T1X 为未验证的实验性张量层，必须显式 --experimental”；带该标志时 help/成功 stderr 至少有一条 `EXPERIMENTAL`/“实验”警告。`x*` 只写/读 suite 3；`c*` 只写/读 suite 2；两者都不跨 suite 读取。
- `inspect --json` 对 T1/T1X 必须含 `"authenticated": false`、`format`、`version`:2、`suite_id`、`kdf_id`、`payload_kind`、`transform_id`、`experimental`（suite=3 为 true，否则 false）、参数与 `warning`；数值为未认证声明。A1 JSON 字段保持原样。
- 覆盖规则、staging、私有创建（Windows 受限 DACL）、路径安全、输入/输出重叠、退出码（0/2/3/4/5/6/7/8）、无明文 stdout、非交互口令文件语义全部沿用 A1。`cseal`/`cpack`/`xseal`/`xpack` 与 A1 的 `seal`/`pack` 一样默认不覆盖，失败清理 staging。
- `cpack`/`xpack` 内部 tar 生成规则、`cunpack`/`xunpack` 的 tar 安全规则/ExtractLimits/路径碰撞/不替换重命名完全同 A1 §6；`T1Unpack` 先检查 payload_kind=2。T1 解包成功前不提交最终目录。
- `selftest` 不访问用户文件/网络；成功退出 0，失败退出 8。

## 9. 验收测试矩阵（最低）

**T1 协议/KDF**
- 新 KDF KAT（`docs/vectors-t1.json`，T1 与 T1X 各一组，m=64 KiB,t=1,p=1,rom=8，口令 `correct horse battery staple`，keyfile `ARGOSEAL1-test-keyfile`，salt 00..0f，nonce 10..1f，kind=1）逐字节核对 P0/T/P1/A/KEK；T1/T1X 的 KEK 不同域。
- A1 全量既有测试与 KAT 不变；A1 打开 T1/T1X 拒绝；T1 打开 A1/T1X 拒绝；T1X 打开 A1/T1 拒绝；混改 magic/version/suite/kdf/transform/flags/reserved/header_len/chunk_size/参数/salt/nonce/wrap/header_tag 全部失败。
- 参数超限在 KDF 分配前失败；口令/keyfile/NFC 边界沿用并测试。
- T64 KAT 与基础代数测试；T64/T1X 篡改由外层 AEAD 统一认证失败；T1X 与 T1 同一明文/口令密文不同（suite 域不同）。

**帧/压缩/记录**
- T1 空文件、1B、1MiB−1、1MiB、1MiB+1、2MiB+777 等往返，解码逐字节一致；检查 Footer 的 decoded 总长、编码后记录长度和空归档仅 Footer。
- 所有 codec 的原始/压缩候选测试：raw 回退，平局规则；`compress=none` 输出 raw 帧；data 不可压时 encoded_len=decoded_len；压缩后记录大小符合长度公式。auto 输出不超过同输入 raw 帧总大小。
- 对每个 codec 的严格解码：截断 1B、追加零、拼接第二流/frame、比特翻转、输出少 1/多 1、未知 codec、codec 与长度不符（例如 raw 的 encoded_len≠decoded_len；压缩的 encoded_len≥decoded_len）均失败；失败帧不能漏出部分明文；不得回退到另一 codec。
- 记录重排/交换/复制/删除/截断/尾随/Footer 替换/跨文件拼接失败；短帧后还有数据帧失败；空数据帧失败；非整倍数的最后块正确；1MiB 整数倍无空块。
- `MaxOutputBytes` 边界（等于允许、超过拒绝）、溢出检查、1MiB 帧硬上限、超长 body_len 不接受分配。
- T1X 完整 T64 帧往返、尾部不变、块边界、跨块独立；T64 不影响 Footer；篡改仍由 AEAD 拒绝；T64 逆变换在 AEAD 失败时绝不运行（可用测试探针/状态验证）。
- T1X 与 T1 同参数 T64 关闭时输出（除 Header/域差异）解密一致；实验命令必须带 --experimental。

**归档/CLI**
- cpack/cunpack 往返嵌套目录/空目录/长名/Unicode/空文件/沙箱路径；cunpack 拒绝 kind=1；cseal 加密的 `.zip` 可被 copen 原样恢复（测试可生成 zip 或任意伪 zip 字节）；C 压缩确实使可压文本变小。
- 新命令的错误退出码、staging 清理、不覆盖、无口令/无终端、keyfile、口令文件换行、参数顺序/--flag=value 行为，与 A1 一致；`--compress` 无效值退 2。
- x* 无 --experimental 退 2；带标志可用；xopen 打开 cseal 的文件拒绝，copen 打开 xseal 拒绝；inspect 三类格式、JSON 的 experimental/认证标志正确。
- A1 CLI 原黑盒测试仍通过（版本软断言更新为 2.0.0）；旧归档/示例可用新二进制打开。

## 10. 明确不做

- 不实现 xz/brotli 自动候选、keyless 张量低秩/差分 codec、跨帧固体压缩、自定义 AEAD/分组密码替代标准原语、T64 的多轮数/可调参数、公钥/签名/密钥轮换/随机访问/续传。 
- 不宣称 T1/T1X 通过外部密码分析、抗量子、军用级、不可破解或“比 A1 更安全”。T1 的安全依据仍是标准原语；T1X 的 T64 没有安全结论。
