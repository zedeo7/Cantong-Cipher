# Argoseal KDF / 密钥层方案（v1 提案）

> 状态：设计提案，不含实现代码。本文定义 `argoseal-kdf-v1` 的 KDF 和密钥层；外层归档的记录封装可以复用这些字节串，但不得改变这里规定的编码、域标签和 AAD。
>
> **定位：** Argon2id 是唯一的密码学内存困难 KDF。yescrypt 的启发仅限于“密码相关的公开只读内存（ROM）查表”这一预处理步骤；本方案不实现 yescrypt，也不声称与 yescrypt 或某个 PHC 字符串格式兼容。本文不声称形式化证明，也不声称自创了分组密码或哈希。

## 1. 摘要

一次口令派生只调用一次 Argon2id：

1. 对密码做有界、固定的 UTF-8/NFKC 处理；可选 keyfile 按原始字节哈希；二者用长度前缀和域标签编码。
2. 对结构化凭证做 SHA-512 预哈希，得到 `P0`。
3. 用 `P0` 选 64 个公开 ROM 块，把索引和内容通过 HMAC-SHA-512 混回预哈希，得到 `P1`。ROM 内容对所有人公开，不贡献秘密熵。
4. `S = Argon2id(P1, salt, t, m, p, keyLen=32)`，版本固定 `0x13`。
5. `KEK = HKDF-SHA-256(S, salt, D_KEK || KCTX, 32)`。`KEK` 只用于包装随机生成的 32 字节 `DEK`。
6. 用 ChaCha20-Poly1305 包装 `DEK`；用 `DEK` 按块加密压缩后的归档数据。头字段和 KDF 参数进入包装 AAD；每一块的索引、最终标志和长度进入块 AAD。

输出目标是 256 位 KEK/DEK。随机数为 salt 16 字节、包装 nonce 12 字节、载荷 nonce 基值 12 字节、DEK 32 字节，全部来自操作系统 CSPRNG。

## 2. 密码学构件

| 用途 | 固定选择 | 说明 |
|---|---|---|
| Unicode 规范化 | NFKC，`golang.org/x/text/unicode/norm`，版本随模块锁定 | 仅用于密码文本，不用于 keyfile |
| Keyfile 摘要 | SHA-512，带独立域标签和长度 | 摘要不写入归档头 |
| 凭证预哈希 | SHA-512 | 把任意合规凭证编码为 512 位中间值 |
| 公开 ROM | SHAKE256，取前 4 MiB | 只读、公开、确定性 |
| ROM 选择与混合 | HMAC-SHA-512 | 输入长度固定，每条消息有独立域标签 |
| 口令 KDF | Argon2id，版本 `0x13` | **唯一**内存困难原语；只调用一次 |
| 密钥派生 | HKDF-SHA-256（RFC 5869） | 先 Extract 再 Expand，输出 32 字节 |
| 认证加密 | ChaCha20-Poly1305（RFC 8439） | 32 字节密钥、12 字节 nonce、16 字节标签，标签附在密文后 |
| 随机源 | `crypto/rand`（操作系统 CSPRNG） | 失败必须中止，不得退回时间/计数器/数学随机 |

约束：不使用 AES 作为 v1 的替代套件，不使用自行组合的 MAC。压缩由外层在加密前完成；密钥层不压缩，也不对密文再压缩，只处理已经由外层压缩器产生的字节。

## 3. 编码、常量与上下文

### 3.1 字节序和拼接

- 除明确标明为 ASCII 的域标签和固定字符串外，所有多字节整数均为**小端序**，包括密码/keyfile 长度、KDF 参数、chunk 索引和 nonce 构造中的计数器。
- `LE16(x)`、`LE32(x)`、`LE64(x)` 分别表示 2、4、8 字节小端编码；`u8(x)` 表示单字节。
- `||` 表示字节串直接拼接。`0x00` 表示一个零字节；域标签中的结尾零字节是标签的一部分，不是 C 字符串终止符。
- ASCII 域标签表中的每一项都精确固定为“表中的可见 ASCII 字节，再附加一个 `0x00`”。不区分大小写、不补空格、不加版本后缀，也不允许运行时拼接出同义标签。

### 3.2 固定标识

| 名称 | 值 | 编码 |
|---|---|---|
| `version` | `1` | `LE16` |
| `suite_id` | `1`（v1 / ChaCha20-Poly1305） | `LE16` |
| `kdf_id` | `1`（argoseal-kdf-v1） | `LE16` |
| `flags` | `0` | `LE16`；v1 中任何非零值都拒绝 |

### 3.3 域标签

表中“长度”包含结尾的 `0x00`。

| 符号 | ASCII 字节（末尾另加 `0x00`） | 长度 |
|---|---|---:|
| `D_PRE` | `argoseal/prehash/v1` | 20 |
| `D_KF` | `argoseal/keyfile/v1` | 20 |
| `D_ROM` | `argoseal/public-rom/v1` | 23 |
| `D_RSEL` | `argoseal/rom-select/v1` | 23 |
| `D_RMIX` | `argoseal/rom-mix/v1` | 20 |
| `D_KEK` | `argoseal/v1/kek` | 16 |
| `D_WRAP` | `argoseal/wrap-aad/v1` | 21 |
| `D_CHUNK` | `argoseal/chunk-aad/v1` | 22 |

### 3.4 两个规范上下文

`KCTX` 固定 33 字节，保护 KDF 参数：

```text
KCTX = LE16(version=1) || LE16(suite_id=1) || LE16(kdf_id=1) || LE16(flags=0)
       || salt[16] || LE32(t) || LE32(m) || u8(p)
```

这里 `m` 的单位是 KiB；`t` 是 Argon2 的 pass 数；`p` 是 lane/线程数。

`PCTX` 固定 20 字节，保护与内容加密有关、但不随密码更改的字段：

```text
PCTX = LE16(version=1) || LE16(suite_id=1) || LE16(kdf_id=1) || LE16(flags=0)
       || nonce_base[12]
```

`PCTX` 有意不包含 salt、t、m、p，因此只重包装 DEK 的密码更改不需要重新加密整个归档。`KCTX` 和 `PCTX` 的所有字段必须在解析后按原值重新编码；编码不是唯一的头部一律拒绝。

## 4. 凭证预处理与 ROM 混合

### 4.1 密码

1. 输入必须是合法 UTF-8 文本；非法 UTF-8 直接拒绝，不做替换字符修复。
2. 在规范化前限制原始 UTF-8 字节数不超过 **16,384** 字节；NFKC 规范化后必须为 **1 到 4,096** 字节。超限拒绝。上限在 KDF 之前检查，避免超长输入造成不必要的规范化/派生开销。
3. 使用 `golang.org/x/text/unicode/norm.NFKC` 规范化一次，结果编码为 UTF-8，记为 `pw`。
4. **不裁剪**首尾空白，不做大小写折叠，不删除控制字符，不做视觉相似字符替换，也不做别的映射。NFKC 本身会合并的兼容字符是唯一允许的变化。
5. 实现必须固定 `x/text` 版本（本项目锁定 `v0.21.0`）并保存规范化的一致性向量。仅升级 Unicode 数据表也可能使极少数以前未分配码点的结果变化；升级必须按格式兼容性变更审查，不能静默替换。NFKC 是互操作和用户输入策略，不是安全证明的一部分。

### 4.2 可选 keyfile

`keyfile` 是可选秘密，不把它的路径、文件名或摘要写入归档头，也不把它用于显示或日志。

- 存在标志 `flag = 0x00` 表示未提供；`0x01` 表示提供。v1 只接受这两种值。
- 提供时按**原始字节**读取；不规范化、不裁剪、不解码文本、不忽略文件系统元数据。长度必须为 **1 到 16,777,216** 字节（16 MiB）。空文件、超过上限、打开失败或读取中被截短都必须报错，**绝不能退化成“未提供 keyfile”**。
- 读取时应以“上限 + 1”为界，读到 EOF 后再判断，不能只信 `stat` 给出的长度。
- keyfile 摘要为 64 字节：

```text
KF = SHA-512(D_KF || LE64(keyfile_len) || raw_keyfile_bytes)
```

`KF` 不存入头部。若头部保存它，攻击者就可先离线检验 keyfile 候选而不付 Argon2id 代价，这是禁止的。keyfile 具有高熵时，512 位摘要不会把进入 Argon2id 之前的熵截到 256 位以下；但 KDF 最终只输出 256 位密钥，这是目标强度。

### 4.3 预哈希

令 `pw_len = len(pw)`（规范化后的字节数，不是 Unicode 码点数）。`flag` 为单字节 0 或 1。可选尾部按条件出现：

```text
tail = 空串                              若 flag = 0
       LE64(keyfile_len) || KF            若 flag = 1

P0 = SHA-512(D_PRE || KCTX || u8(flag) || LE32(pw_len) || pw || tail)
```

`P0` 恒为 64 字节。`KCTX` 含 salt 和全部 KDF 参数，因此 `P0` 也按归档、按参数域分离。哈希前的编码是单射：存在标志、长度和固定顺序使不同的密码/keyfile 组合不能重编码成同一字节串（哈希输出本身当然可能碰撞）。`P0` 是快速预哈希，不是另一个密码 KDF。

### 4.4 公开 ROM 层

公共表是**公开常量**，不含任何秘密：

```text
ROM = SHAKE256(D_ROM) 的前 4,194,304 字节
B   = 64 字节/块
N   = 65,536 块
```

对 `j = 0..63`：

```text
selector_j = HMAC-SHA-512(key=P0,
                         msg=D_RSEL || KCTX || LE32(j))
idx_j      = LE16_DECODE(selector_j[0:2])
T          = T || LE16(idx_j) || ROM[idx_j*64 : (idx_j+1)*64]
```

初始 `T` 为空；64 个索引独立抽取，允许重复，不取模所以没有模偏差。`T` 固定为 `64 × (2 + 64) = 4,224` 字节。最后：

```text
P1 = HMAC-SHA-512(key=P0,
                  msg=D_RMIX || KCTX || LE32(64) || T)
```

`P1` 恒为 64 字节，作为 Argon2id 的密码输入。

这满足“确定性、可流式复用”的要求：

- **确定性：** `ROM` 只由固定 D_ROM 决定；`idx_j` 和 `P1` 只由本次 `P0`、`KCTX` 和 ROM 决定，不读时钟、不读进程随机状态。
- **无每次派生的可变状态：** 64 个索引可以在读取 ROM 前全部算出。实现可以缓存一份只读的 4 MiB ROM，让多个归档/goroutine 共享；也可以顺序流式生成 SHAKE256，只收集命中的块（重复索引按重复次数收集），不必常驻整张表。两种方式必须逐字节等价。
- **可重用：** 表内没有 salt、DEK、密码或计数器的可变副本。若缓存初始化，使用一次性同步发布不可变切片；不要并发写入同一个 SHAKE 对象。
- **代价有界：** 64 次 HMAC-SHA-512、约 4 KiB 查表和 4,224 字节 tape。相对于 64 MiB+ 的 Argon2id 这是小项，不把它计入内存困难成本。

**这不是 Argon2id 的替代品或并列的内存困难阶段。** ROM 完全公开，攻击者可为每个密码候选直接计算；ROM 不增加秘密熵，不能把 `m` 降低，也不能把“64 次查表”算成额外的内存困难安全边际。它的作用只是按密码相关方式对预哈希做有界、可复现的额外混合，并带来轻微的离线每候选开销。由于索引取决于秘密派生值，它也不承诺缓存侧信道安全（见威胁模型）。

### 4.5 组合方式与熵核算

这是单链、逐级有域分离的组合，而不是并行拼接多个 KDF：

- 不计算 `Argon2id(...) XOR yescrypt(...)`，不把两个 KDF 的输出拼接后再截半，不把一个 KDF 的输出当作另一个 KDF 的密码/盐。
- 预哈希前不截断密码、keyfile 或两个分量；进入 Argon2id 的中间值是 512 位的 `P1`。ROM 内容通过 HMAC 吸收，不与秘密做 XOR。
- 最终 KEK 为 32 字节，是设计目标，而不是把本可更长的秘密意外截短。ROM 不贡献 512 位秘密熵。
- HKDF 接收的是 Argon2id 的 32 字节输出 `S`，从中只派生一个 KEK；没有把 `S` 直接当 KEK 或截取更长 PRF 的前缀。
- DEK 是独立均匀随机的 32 字节值，不由口令或 ROM 派生。

“不损失熵”在这里只指上述工程性质：没有无道理的提前截断、异或合并或丢弃凭证分量；若输入本身是弱口令或泄露的 keyfile，任何哈希链都不能创造熵。哈希碰撞假设不是形式化证明。

## 5. Argon2id 与 HKDF

固定调用语义：

```text
S = Argon2id(
        password = P1,          # 64 字节
        salt     = salt,        # 16 字节
        time     = t,
        memory   = m,           # KiB
        threads  = p,
        keyLen   = 32,
        version  = 0x13)
```

只调用一次 `golang.org/x/crypto/argon2.IDKey`；在调用前完成全部参数上限、下限和取整检查，不能把不可信的头部值直接交给会 panic 或大额分配的库函数。`S` 固定 32 字节。

`x/crypto/argon2.IDKey` 不暴露 RFC 9106 的可选 secret `K` 或 associated data `X`。因此本 profile 明确用带独立域标签的预哈希把口令、keyfile 和 KDF 上下文绑定到它的 `password` 输入，再以 HKDF info 和两层 AAD 做后续绑定；不能宣称 v1 使用了 Argon2 的 `K`/`X`。若未来换用暴露这些输入的标准实现，必须登记新的 `kdf_id`，不得与 v1 在同一头部下混用。

随后用 `x/crypto/hkdf`（Go 1.20 没有标准库 `crypto/hkdf`）：

```text
PRK = HKDF-Extract-SHA-256(salt = salt, IKM = S)
KEK = HKDF-Expand-SHA-256(PRK, info = D_KEK || KCTX, L = 32)
```

`KEK` 是唯一从 `S` 派生的密钥。`S` 本身不得用于包装或加密；`KEK` 不得用于 payload；`DEK` 不得用于包装它自己。`info` 中绑定 `KCTX`，使修改算法标识、flags、salt 或 `(t,m,p)` 都会得到不同 KEK，并同时让包装认证失败。

单独使用 Argon2id 输出作 KEK 也能得到 256 位密钥，但 HKDF 提供规范化的 Extract/Expand 接口和清晰的域分离；在 v1 中不要绕过它，也不要为了“多用一次 KDF”再调用第二遍 Argon2id。

## 6. DEK 包装、头部和载荷

### 6.1 密钥头部（105 字节，固定布局）

以下所有字段均按表中顺序排列；值为多字节整数时小端。没有 TLV、对齐填充或未认证的扩展；v1 中出现额外字段必须拒绝，要新增字段必须使用新版本。

| 偏移（十进制） | 长度 | 字段 | 编码/约束 |
|---:|---:|---|---|
| 0 | 2 | `version` | `LE16(1)` |
| 2 | 2 | `suite_id` | `LE16(1)` |
| 4 | 2 | `kdf_id` | `LE16(1)` |
| 6 | 2 | `flags` | `LE16(0)` |
| 8 | 16 | `salt` | CSPRNG；非全零 |
| 24 | 4 | `t` | `LE32`，范围见 §8 |
| 28 | 4 | `m` | `LE32`，KiB，范围见 §8 |
| 32 | 1 | `p` | `u8`，范围见 §8 |
| 33 | 12 | `nonce_base` | CSPRNG；非全零；用于载荷 nonce |
| 45 | 12 | `wrap_nonce` | CSPRNG；非全零；只用于包装 DEK |
| 57 | 48 | `wrapped_dek` | 32 字节密文 + 16 字节 Poly1305 标签 |

头部恰好由 `KCTX || nonce_base || wrap_nonce || wrapped_dek` 组成。`PCTX` 可由头部字段按下式重建，不另占头部空间：

```text
PCTX = header[0:8] || header[33:45]     # 20 字节
```

头部不加密，头部字段本身不是秘密；但它们全部受包装 AEAD 的 AAD/标签保护（`wrapped_dek` 由标签自身保护），因此不能在未被发现的情况下改写。外层容器可以添加 magic、记录长度或归档级帧头，但这些字节不替换这里的 105 字节密钥头部，也不改变这里定义的 AAD 输入。

### 6.2 随机 DEK 与 KEK 包装

归档创建时：

```text
salt        <- CSPRNG(16)
DEK         <- CSPRNG(32)
nonce_base  <- CSPRNG(12)
wrap_nonce  <- CSPRNG(12)
```

四个值独立抽取；salt、nonce、DEK 不得从密码、文件名、计数器、时间或彼此派生。每归档新 DEK；每个包装记录新 salt 和新 `wrap_nonce`。CSPRNG 调用失败直接中止。

```text
AAD_WRAP   = D_WRAP || KCTX || wrap_nonce || PCTX       # 21+33+12+20 = 86 字节
wrapped_dek = AEAD_Seal(KEK, wrap_nonce, DEK, AAD_WRAP)  # 48 字节
```

`AEAD_Seal` 是 RFC 8439 ChaCha20-Poly1305，标签附在密文末尾。包装的明文固定为 32 字节 DEK；解密后长度不符也拒绝。

`nonce_base` 与载荷绑定，且经 `PCTX` 进入包装 AAD；因此虽然它不参与 KEK 派生，改写它也会使包装标签验证失败。`AAD_WRAP` 也覆盖 `wrap_nonce`，虽然 nonce 已直接用于 AEAD；这种冗余无害且使输入定义更完整。

### 6.3 载荷分块、nonce 与 AAD

载荷先由外层压缩器确定性地生成字节流，再按下述规则分块；密钥层不压缩。设单块明文上限：

```text
C = 4,194,304 字节（4 MiB）
```

对索引 `i`（`u32`，从 0 开始）：

```text
pad_i    = 8 个 0x00 字节 || LE32(i)                  # 12 字节
nonce_i  = nonce_base XOR pad_i                        # 只 XOR 最后 4 字节
```

由于固定 DEK 下 `i -> pad_i` 是单射，`0 <= i <= 2^32-1` 时同一 DEK 的 nonce 两两不同。**每个 DEK 最多执行 2^32 次载荷 AEAD 调用；索引不得回绕或重置。** 不得在崩溃恢复、分块重试或断点续传中把已经用于不同明文的索引再次使用；加密失败要重试时必须换新 DEK、新 `nonce_base` 和新归档，除非能证明丢弃的是完全相同的已认证输出。

每块 AAD：

```text
AAD_CHUNK = D_CHUNK || PCTX || LE32(i) || u8(final) || LE32(plaintext_len)
```

长度为 `22 + 20 + 4 + 1 + 4 = 51` 字节。`final` 为 0 或 1；`plaintext_len` 是当前块标签验证前的明文长度。

每个加密块的记录布局固定为：

```text
record = LE32(i) || u8(final) || LE32(ct_len) || ct[ct_len]
```

其中 `ct_len = plaintext_len + 16`（含完整标签），`ct_len` 的范围是 16 到 `C + 16`。`i`、`final`、`ct_len` 和记录的语义长度都进入 AAD 或受其约束，不能只校验而不认证。标签错误的块不得释放任何明文字节给调用者；流式 API 可以已经输出过此前**各自认证成功**的块，若要求全有或全无，调用者应写到临时文件并在完整校验成功后原子替换。

分块规则（规范性）：

- 非最终块：`final = 0`，`plaintext_len = C`，即必须是完整的 4 MiB 块。
- 最终块：`final = 1`，非空载荷的最后一块为 `1..C` 字节；空载荷只允许一条 `i=0, final=1, plaintext_len=0` 的记录（`ct_len=16`）。
- 若总长为 `C` 的正整数倍，最后一块完整 4 MiB 块标为 `final=1`；不得再附加空终止块。除空载荷外，最终块 `plaintext_len=0` 一律拒绝，特别是 `i>0` 的空最终块。
- 最多 `2^32` 条记录，因此 v1 的明文总上限为 `2^32 × C = 2^54` 字节；实际容器可以有更小的策略上限。若 `i=2^32-1` 且 `final=0`，解码端立即拒绝，因为下一条记录需要不可表示的索引。
- `final=1` 的记录后必须立即 EOF；任何尾随字节、额外空块或额外记录都拒绝。EOF 出现在 `final=1` 之前则拒绝。

这些规则同时阻止截断、重排、删除中间块、重放和错误分块。`final` 位即使写在明文记录头里，也因 AAD 而不允许被篡改。

### 6.4 只重包装 DEK（可选能力）

改变密码或 KDF 档位时，可只更换 `salt`、`t,m,p` 和 `wrap_nonce`，重新派生 KEK 并包装原 DEK；`DEK`、`nonce_base`、version、suite、kdf、flags 保持不变。这样仍然是合法的 `PCTX`，旧密文块的 AAD 不变。新包装的 AAD 必须使用新的 `KCTX`（以及原 `PCTX`）。

这不等同于撤销旧密码：任何保留的旧头部副本仍可用旧密码解开同一个 DEK。若怀疑旧密码或 DEK 泄露，必须生成新 DEK、新 `nonce_base` 并重新加密整个载荷；若更改 version、suite、kdf 或 flags，`PCTX` 改变，也必须重新加密载荷。

## 7. 伪代码

以下为规范级伪代码，不是 Go 实现。`fail` 表示停止并返回统一、无秘密的错误；不得继续或降级。

```text
constants:
    VERSION=1; SUITE=1; KDF=1; FLAGS=0
    C=4*1024*1024
    ROM_SIZE=4*1024*1024; ROM_BLOCKS=65536; ROM_SAMPLES=64
    PW_RAW_MAX=16384; PW_NORM_MAX=4096; KF_MAX=16*1024*1024

procedure ValidateEnvelope(t, m, p, t_cap, m_cap, work_cap):
    # 固定格式边界；本地 cap 只能更紧，不能放宽下列下限
    if t < 2 or t > min(16, t_cap): fail
    if p < 1 or p > 16: fail
    if m < 65536 or m > min(1048576, m_cap): fail
    if m % (4*p) != 0: fail
    if uint64(m) * uint64(t) > work_cap: fail

procedure NormalizePassword(raw):
    if len(raw) < 1 or len(raw) > PW_RAW_MAX: fail
    if !ValidUTF8(raw): fail
    pw = UTF8(NFKC(DecodeUTF8(raw)))       # 只做 NFKC，不裁剪、不折叠大小写
    if len(pw) < 1 or len(pw) > PW_NORM_MAX: fail
    return pw

procedure MakeKCTX(t, m, p, salt):
    return LE16(VERSION)||LE16(SUITE)||LE16(KDF)||LE16(FLAGS)
           ||salt||LE32(t)||LE32(m)||u8(p)

procedure MakePCTX(nonce_base):
    return LE16(VERSION)||LE16(SUITE)||LE16(KDF)||LE16(FLAGS)||nonce_base

procedure DeriveKEK(password_raw, keyfile_present, keyfile_bytes,
                    salt, t, m, p, local_policy):
    ValidateEnvelope(t, m, p, local_policy)
    if len(salt) != 16 or AllZero(salt): fail
    pw = NormalizePassword(password_raw)
    flag = keyfile_present ? 1 : 0
    if flag == 1:
        if len(keyfile_bytes) < 1 or len(keyfile_bytes) > KF_MAX: fail
        kf = SHA512(D_KF || LE64(len(keyfile_bytes)) || keyfile_bytes)
        tail = LE64(len(keyfile_bytes)) || kf
    else:
        tail = empty
    kctx = MakeKCTX(t, m, p, salt)
    p0 = SHA512(D_PRE || kctx || u8(flag) || LE32(len(pw)) || pw || tail)

    T = empty
    for j in 0 .. ROM_SAMPLES-1:
        sel = HMAC_SHA512(p0, D_RSEL || kctx || LE32(j))
        idx = LE16_DECODE(sel[0:2])
        T = T || LE16(idx) || ROM_block(idx)   # ROM_block 是公开表第 idx 个 64 字节块
    p1 = HMAC_SHA512(p0, D_RMIX || kctx || LE32(ROM_SAMPLES) || T)

    S = Argon2id(password=p1, salt=salt, time=t, memory=m,
                 threads=p, keyLen=32, version=0x13)
    PRK = HKDF_Extract_SHA256(salt=salt, ikm=S)
    KEK = HKDF_Expand_SHA256(PRK, D_KEK || kctx, 32)
    return KEK

procedure SealArchive(password_raw, keyfile_opt, compressed_stream,
                      t, m, p, local_policy):
    ValidateEnvelope(t, m, p, local_policy)
    salt = CSPRNG(16); nonce_base = CSPRNG(12)
    wrap_nonce = CSPRNG(12); DEK = CSPRNG(32)
    if AnyAllZero(salt, nonce_base, wrap_nonce): fail
    kctx = MakeKCTX(t, m, p, salt); pctx = MakePCTX(nonce_base)
    KEK = DeriveKEK(password_raw, keyfile_opt, salt, t, m, p, local_policy)
    aad_wrap = D_WRAP || kctx || wrap_nonce || pctx
    wrapped_dek = AEAD_Seal(KEK, wrap_nonce, DEK, aad_wrap)
    header = kctx || nonce_base || wrap_nonce || wrapped_dek

    i = 0
    read compressed_stream with one-chunk lookahead so final is known
    repeat:
        pt = next block, length in 1..C, or length 0 if the whole payload is empty
        final = (no further block) ? 1 : 0
        if final == 0 and len(pt) != C: fail
        if final == 1 and len(pt) == 0 and i != 0: fail
        if i > 0xFFFFFFFF: fail
        if final == 0 and i == 0xFFFFFFFF: fail
        nonce = nonce_base XOR (0x00^8 || LE32(i))
        aad = D_CHUNK || pctx || LE32(i) || u8(final) || LE32(len(pt))
        ct = AEAD_Seal(DEK, nonce, pt, aad)
        emit LE32(i) || u8(final) || LE32(len(ct)) || ct
        if final == 1: break
        i = i + 1
    # 空输入：只输出 i=0, final=1, ct_len=16 的一条记录

procedure OpenArchive(header, records, password_raw, keyfile_opt, local_policy):
    if len(header) != 105: fail
    parse fixed-width fields without heuristics; re-encode and compare
    if version != VERSION or suite != SUITE or kdf != KDF or flags != FLAGS: fail
    ValidateEnvelope(t, m, p, local_policy)
    if AnyAllZero(salt, nonce_base, wrap_nonce): fail
    if len(wrapped_dek) != 48: fail
    kctx = MakeKCTX(t, m, p, salt); pctx = MakePCTX(nonce_base)
    KEK = DeriveKEK(password_raw, keyfile_opt, salt, t, m, p, local_policy)
    aad_wrap = D_WRAP || kctx || wrap_nonce || pctx
    DEK = AEAD_Open(KEK, wrap_nonce, wrapped_dek, aad_wrap)
    if DEK == fail or len(DEK) != 32: fail

    expected = 0
    repeat:
        if expected > 0xFFFFFFFF: fail
        read exactly 9-byte record prefix; EOF before a final record -> fail
        (i, final, ct_len) = (LE32, u8, LE32)
        if i != expected or final not in {0,1}: fail
        if ct_len < 16 or ct_len > C + 16: fail
        plen = ct_len - 16
        if final == 0:
            if plen != C: fail
            if i == 0xFFFFFFFF: fail
        else:
            if plen == 0:
                if i != 0: fail
            elif plen > C: fail
        ct = read_exactly(ct_len)            # 截短或读取失败 -> fail
        nonce = nonce_base XOR (0x00^8 || LE32(i))
        aad = D_CHUNK || pctx || LE32(i) || u8(final) || LE32(plen)
        pt = AEAD_Open(DEK, nonce, ct, aad)
        if pt == fail or len(pt) != plen: fail
        emit pt only after successful AEAD_Open and length check
        if final == 1:
            if input has any remaining bytes: fail
            break
        expected = expected + 1
    best_effort_clear(DEK, KEK, S, PRK, P0, P1, keyfile bytes if loaded)
```

## 8. 参数档位、边界与解密端检查

### 8.1 档位

| 档位 | memory `m`（KiB / MiB） | passes `t` | lanes/threads `p` | 约 `m×t` 的块 pass 工作量 | 相对 fast | 典型设备的粗略墙钟目标（非实测） |
|---|---:|---:|---:|---:|---:|---|
| `fast` | 65,536 / 64 MiB | 2 | 1 | 128 MiB-pass | 1× | 约 0.1–0.4 秒 |
| `balanced` | 262,144 / 256 MiB | 3 | 2 | 768 MiB-pass | 6× | 约 0.6–2 秒 |
| `paranoid` | 1,048,576 / 1 GiB | 4 | 4 | 4,096 MiB-pass | 32× | 约 4–15 秒 |

说明：

- 这些是设计目标和相对工作量，不是基准测试结果；CPU、内存带宽、虚拟化、热降频和内存压力会显著改变墙钟时间，低端/共享设备可能慢数倍。上线前应在最慢的支持设备上实测并选档。
- Argon2id 的峰值工作内存约为 `m` KiB（`m` 个 1 KiB 块）；实际进程 RSS 还要加 Go 运行时、输入/输出缓冲、ROM（若缓存 4 MiB）和 keyfile（最多 16 MiB）。1 GiB 档应只在 64 位、至少有约 1.25 GiB 可用内存的设备上启用；32 位小地址空间设备不支持该档。
- `p` 是 lane/线程数，**不会增加总内存成本**；它主要影响多核吞吐。表中的 `p` 不参与“内存困难度”的乘法。不要通过增加 `p` 来伪装成更高内存档位。
- `fast` 是 v1 接受的绝对下限档，不是对强攻击者的安全保证；它仍要求 64 MiB 和 2 passes，高于仅满足库默认可调用的值。设备允许时应选更高档位，但不得在**解密**时因资源不足而悄悄降档。
- 三个档位的 `m` 均被 `4p` 整除；替换参数也必须满足该条件（见下）。

### 8.2 格式硬边界与本地策略

`t_cap`、`m_cap`、`work_cap` 是部署本地策略；它们只能收紧格式边界，不能低于档位下限。推荐本地策略示例：`m_cap <= 262144` 表示“本设备只解 balanced 及以下”，`work_cap <= 786432` 表示“最多 768 MiB-pass”。这只是策略例子，不是格式的一部分。

| 项目 | v1 接受范围 / 约束 |
|---|---|
| `version, suite_id, kdf_id, flags` | 必须分别为 `1,1,1,0`；未知值不支持，不回退 |
| `salt` | 恰好 16 字节，创建时为 CSPRNG，且非全零 |
| `t` | `2 <= t <= 16`；本地可再设更小上限 |
| `m` | `65536 <= m <= 1048576` KiB；本地可再设更小上限 |
| `p` | `1 <= p <= 16` |
| `m` 的取整 | 必须满足 `m % (4p) == 0`；因此也自动满足 Argon2 的 `m >= 8p` |
| 本地工作量 | `uint64(m)*uint64(t) <= work_cap`，先做无符号 64 位乘法/比较，再分配 |
| `nonce_base, wrap_nonce` | 各恰好 12 字节，创建时为 CSPRNG，且非全零；不要求二者互异（用途不同） |
| `wrapped_dek` | 恰好 48 字节 |
| 密钥头部 | 恰好 105 字节；截短、尾随额外字节、非规范编码全部拒绝 |
| 密码 | 原始合法 UTF-8 ≤ 16,384 字节；NFKC 后 1..4,096 字节 |
| keyfile | 存在时 1..16,777,216 字节；缺失、不可读、空、超限均失败，不回退为“无 keyfile” |
| 明文块 `plaintext_len` | 非最终块只能为 4,194,304；最终块为 1..4,194,304，或仅 `i=0` 的空载荷 0 |
| `ct_len` | 16..4,194,320；必须等于 `plaintext_len + 16` |
| 块索引 | 单调从 0 开始；最多 2^32 条记录；不得溢出/重复/回绕 |
| 尾随数据 | 最终块后必须 EOF；不得有额外记录或字节 |

所有边界用固定宽度字段计算，避免平台 `int` 溢出；在把 `m` 换为字节数、预分配切片或调用 Argon2 之前检查上限。`m` 存入格式时是 KiB，不得以 MiB 误解。只解码字节流，不按机器字长、对齐或本地字节序解析。长度为 `u32` 的字段按无符号解释；任何可能超过 `int` 的中间值先用 `uint64` 判断。

### 8.3 解密端必须执行的顺序检查

1. 密钥头部长度必须精确为 105；按固定偏移解析，重编码后必须逐字节相等。检查四个标识和 flags。
2. 在规范化密码、读取大 keyfile、派生 KDF 或分配 Argon2 内存**之前**，检查 `t,m,p` 范围、`m % (4p) == 0`、本地 `m_cap`/`work_cap`。超过策略直接返回“不支持/资源超限”，不得静默钳制参数。
3. salt、两个 nonce 长度正确且非全零；`wrapped_dek` 长度 48。
4. 检查密码/keyfile 输入上限；缺失的必需 keyfile 不能当空文件或未提供处理。
5. 派生 KEK；只调用一次 `AEAD_Open` 解包 DEK。标签失败、DEK 长度不等于 32，或任何头部字段与重编码不一致，都必须停止且不产出任何载荷明文。不要把失败原因细分到可用于区分“错误密码/坏头/坏 keyfile”的细节。
6. 每条记录先读完整 9 字节前缀，再读精确 `ct_len`；前缀不完整、块被截短都失败。索引必须是当前期望值；`final` 只为 0/1；`ct_len` 和 `plaintext_len` 必须符合上表。
7. 独立检查 `i=2^32-1` 且 `final=0`、以及尝试继续到第 `2^32+1` 条记录的情况；不要等 `uint32` 回绕后才检查。
8. 计算 nonce 和 AAD，验证标签并检查返回明文长度。**只有认证成功后才释放该块明文。** 记录之间不共享未经认证的状态。
9. `final=1` 后必须验证没有剩余字节/记录；EOF 早于 `final=1` 必须失败。失败时不要把已经验证的前缀当作完整归档，调用方应以原子方式提交输出。
10. 退出时尽力清除 DEK、KEK、`S`、`P0/P1`、临时明文和 keyfile 字节；错误日志、panic、core dump 不应包含这些值（但 Go/OS 可能复制内存，不能保证清除）。

## 9. 威胁模型

### 9.1 能防什么（在构件假设成立时）

- **离线口令猜测的降速：** 拿到归档的攻击者必须为每个密码候选执行 Argon2id；参数 `m,t` 让并行猜解付出相应内存和内存带宽代价。每个归档独立随机 salt 阻止跨归档直接复用预计算表，并让相同口令在不同归档下产生不同 KEK。
- **可选 keyfile 作为额外秘密：** 不知道 keyfile 内容时，正确密码本身不足以生成 KEK；keyfile 摘要不写入头部，不能先廉价验证 keyfile 候选。若 keyfile 与归档一起泄露或熵很低，此优势不成立。
- **头部与参数篡改：** DEK 包装标签和 `AAD_WRAP` 覆盖 salt、KDF 参数、标识、两个 nonce 与 `PCTX`；修改档位/算法号/包装记录会导致解包失败。
- **载荷完整性：** 块 AEAD 与 `AAD_CHUNK` 检测位翻转、块替换、重排、重复、删除、截断、在 `final` 后追加等篡改（在下面边界条件下）。没有额外明文校验和可被利用。
- **密钥层分离：** KEK 只包 DEK，每归档 DEK 独立；只看到载荷块密文和标签不能得到 KEK 或 DEK。只重包装 DEK 可在不重加密大载荷的情况下改密码。
- **不保存明文口令验证值：** 解锁成功与否由 DEK 包装标签判断；错误密码、坏 keyfile 和头篡改统一返回认证失败。KDF 仍会在每次尝试时完整执行。

这些是工程性论证，不是对 Argon2id、HMAC、HKDF、ChaCha20-Poly1305 或整个组合的形式化安全性证明。

### 9.2 不能防什么

- **弱口令、复用口令和可猜测的 keyfile。** KDF 只能让每次猜测更贵，不能阻止字典命中；攻击者知道密码和 keyfile 时直接解密。也不防钓鱼、社会工程或密钥被用户主动交出。
- **终端已被攻陷。** 运行时的恶意软件、键盘记录器、调试器、被替换的二进制/依赖、恶意操作系统、屏幕捕获、输入法或备份软件可以在加密前/解密后取得明文、口令和 DEK。KDF 不提供端到端认证。
- **内存取证与残留。** 解锁期间密码、`P0/P1`、Argon2id 工作内存、KEK、DEK、keyfile 和明文都可能出现在 RAM、swap、休眠镜像、core dump、崩溃报告或 Go GC 复制中；尽力清零不是可靠擦除。冷启动、DMA、物理访问不在防护范围内。
- **侧信道。** 不承诺常量时间或抗缓存/分支/功耗/电磁分析；ROM 索引取决于秘密派生值，可能通过缓存时序泄露访问模式，Argon2id 和压缩器也可能有时序或压缩比侧信道。已能在同一设备上做细粒度侧信道观察的攻击者通常已超出本方案防线。
- **随机源或调用方式错误。** CSPRNG 失效、salt/wrap nonce 重复、DEK 复用、载荷计数器重置/回绕、重试时重新使用同一 `(DEK, nonce_i)`、把同一 nonce 用于不同内容，均可破坏 ChaCha20-Poly1305 的保密性/完整性。实现无法证明调用者从不误用。
- **归档格式侧泄露。** 文件魔数、头部存在、KDF 档位和参数、salt/nonce、块数/块密文长度、总密文大小（约等于压缩后明文大小加每块 16 字节标签）、写入时序、压缩耗时和压缩后长度差异都可能泄露信息。可选明文文件名、目录、时间戳、注释、缩略图、原文件大小、外层容器元数据也不受本密钥层保护。没有填充、流量混淆或隐藏归档存在性的功能；未定义如何防止自适应选择明文压缩攻击（CRIME/BREACH 类问题）；不提供可否认性。
- **可用性与回滚。** 合法但高参数的归档可以消耗大量时间和内存；本方案只在进入 Argon2 前拒绝超过边界的头，不能防止允许范围内的资源消耗、删除归档或拒绝服务。不提供应用层速率限制；不阻止攻击者用旧版本归档回滚，应用必须拒绝不支持的版本。只重包装 DEK 不能撤销保留的旧头部、旧密码或旧密文副本。
- **认证之外的安全属性。** 不提供匿名性、抗流量分析、可搜索加密、密钥托管（escrow）、多用户权限、解密后恶意压缩包内容的安全性，也不保证能抵御未来对底层原语的密码分析。不保证与 yescrypt 或任何既有归档格式/工具互通，也不提供形式化验证或标准合规声明。

## 10. 负向测试清单

以下测试针对“必须拒绝”，不是实现说明。可由单元测试对规范化、KDF、头部解析和记录解码分别构造最小输入；大型参数只需测试“在分配前拒绝”，不必真正分配 GB 级内存。`创建` 表示编码端应拒绝该输入；`解密` 表示即使带有效标签的重编码攻击，也必须拒绝或认证失败。

| 编号 | 场景与操作 | 端 | 期望 |
|---:|---|---|---|
| T01 | 密码含非法 UTF-8（如截断的多字节序列）；或 NFKC 后为空/超 4,096 字节；或原始字节超 16,384 | 创建/解密 | 规范化或参数检查阶段失败，不调用 Argon2 |
| T02 | 密码只差首尾空格：用带尾随空格加密，再以去掉空格的文本解密 | 解密 | KEK 不同，解包认证失败；绝不自动 trim |
| T03 | 空密码，或空字符串加“已提供空 keyfile”，或缺少必需 keyfile | 创建/解密 | 空密码/空 keyfile 创建时拒绝；缺失 keyfile 明确失败，不回退为 absent |
| T04 | keyfile 恰好超 16 MiB、读取中截短、不可读；或加密时提供 keyfile，解密时 flag=1 却未提供；或把头部 flag 改为 0 以期望跳过 keyfile | 创建/解密 | 拒绝/失败；篡改 flag 时包装标签也失败；绝不忽略文件错误或把缺失当作“未提供” |
| T05 | keyfile 长度相同但改 1 字节；或截掉最后 1 字节；或换成另一个同大小文件 | 解密 | 摘要/`P0`/KEK 不同，包装认证失败 |
| T06 | 将 salt、`nonce_base` 或 `wrap_nonce` 置为 12/16 字节全零（并重算能重算的部分或直接改头） | 解密/创建 | 格式校验拒绝；创建端 CSPRNG 产生全零也要报错 |
| T07 | 头部为 104 或 106 字节、尾部多 1 字节、字段被别名编码；`wrapped_dek` 为 47 或 49 字节 | 解密 | 固定长度/规范重编码检查失败 |
| T08 | 将 version、suite_id、kdf_id 改为未知值，或 flags 置 1；用旧 v1 标签冒充 | 解密 | 直接“不支持/非法”，不回退到 v1 解码 |
| T09 | `t=0,1,17`；`p=0,17,255`；`m=65535` 或 `1048577` KiB；`m` 不能被 `4p` 整除 | 解密/创建 | 在任何 KDF/大内存分配前拒绝 |
| T10 | `m=0xFFFFFFFF`、`t=0xFFFFFFFF`、`m` 很大且 `t` 很大；或超过本地 `m_cap`/`work_cap` 的合法头（例如 256 MiB 策略遇到 paranoid） | 解密 | 在分配前拒绝；不发生 uint32 溢出、不静默降低参数或降档 |
| T11 | 仅把 `t` 从 2 改为 3（仍在合法范围），保留旧 `wrapped_dek`；或仅改 salt | 解密 | `P0`/KEK 与 AAD_WRAP 同时变化，包装认证失败 |
| T12 | `wrapped_dek` 任一密文/标签位翻转；包装解密返回错误或长度非 32 字节 | 解密 | 停止且不向调用者释放任何载荷明文，错误不细分密钥是否错误 |
| T13 | 仅改 `wrap_nonce` 或仅改 `nonce_base`；或移动/替换 `wrapped_dek` | 解密 | `AAD_WRAP`/`PCTX` 不匹配，包装认证失败 |
| T14 | 在两个同密码、同档位的归档间移植整个包装及 KDF 字段但保留目标 `nonce_base`，或直接交换 wrapped DEK | 解密 | salt/`KCTX`/`PCTX` 不匹配，包装认证失败 |
| T15 | 翻转载荷密文中的 1 位，或翻转 16 字节标签中的 1 位 | 解密 | 该块 `AEAD_Open` 失败，不释放该块明文 |
| T16 | 调换相邻两条完整块记录；删除中间块；重复一条块记录；重新编号后再提交 | 解密 | 索引期望检查或 AAD/标签失败；不得把重编号当作合法流 |
| T17 | 删除最终块，让前一条 `final=0` 块变成 EOF；把 `final=0` 改为 1；把 `final=1` 改为 0；在最终块后追加任意字节/记录 | 解密 | 分别因 EOF 无最终块、AAD 变化、标签失败或尾随数据检查而拒绝 |
| T18 | 只改块记录头中的 `i`、`final` 或 `ct_len`；或只改 `plaintext_len` 所对应的长度字段而不重算标签 | 解密 | 索引/长度校验失败，或 AAD/标签失败；不能接受“长度不同但标签仍对”的块 |
| T19 | 非最终块长度小于 4 MiB 或为 0；最终块为 0 且 `i>0`；最终块 >4 MiB；`ct_len<16`；`ct_len>C+16` | 解密 | 在 AEAD 解密前按分块规则拒绝 |
| T20 | 块索引从 1 开始、重复 `i=0`、跳号、乱序；`i=0xFFFFFFFF` 后仍声明 `final=0`；用伪造头尝试回绕到 0 | 解密 | 索引/范围检查失败；不得进行 uint32 回绕后的 nonce 复用 |
| T21 | 载荷在记录中途截短（少于 `ct_len` 字节）；9 字节记录前缀不完整；归档在最终记录前 EOF | 解密 | 读满检查失败；不释放当前未认证块，不把前缀当完整归档 |
| T22 | 头部声称 `wrapped_dek=48` 但实际只给 32 字节密文；或包装 AEAD 以截断密文调用 | 解密 | 固定长度/标签长度检查失败，不能把短密文交给库自动补齐 |
| T23 | 密码仅大小写不同，或仅首尾空白不同（二者都不是 NFKC 规范等价）；或解码端擅自 trim/case-fold 后接受 | 解密 | 必须认证失败；不得引入 trim、大小写折叠或相似字符替换 |
| T24 | 未丢弃 DEK/`nonce_base` 就重启、续写或重试归档，并试图从已用过的 `i`（例如 0）对**不同明文**再次 Seal；或测试记录层对同一 `(DEK, nonce_i)` 重复 Seal 后替换原记录 | 创建/实现 | 生产 API 必须拒绝这种重用并要求新 DEK、新 `nonce_base` 和新归档；用 nonce 登记探针断言任何 `(DEK, nonce_i)` 只 Seal 一次。若持有 DEK 的攻击者真能完成 nonce 重用，接收端无法仅靠 AEAD 识别，因此必须从 API/实现层防止 |

T01–T24 中涉及“认证失败”的测试还应断言：API 不把任何未经该块标签验证的字节写入最终输出；若实现写临时文件，失败后不得提交为成功归档。创建端测试还应断言 salt、nonce、DEK 每次调用都变化（通过可注入的测试随机源或抓取值，不得在生产提供可预测回退）。

配套的正向兼容性检查（不计入上表的负向用例）：输入 `e` + U+0301 与 U+00E9 必须得到同一 KEK；全角兼容字符必须按 NFKC 折叠；错误 keyfile、错密码或未规范化变体不得通过。这组检查证明 NFKC 确实在派生前执行，而不是被省略。

## 11. 实现与兼容性备注

- 只用 Go 1.20 可用的成熟实现：`crypto/rand`、`crypto/sha256`、`crypto/sha512`、`crypto/hmac`、`golang.org/x/crypto/argon2`、`golang.org/x/crypto/hkdf`、`golang.org/x/crypto/chacha20poly1305`、`golang.org/x/crypto/sha3`、`golang.org/x/text/unicode/norm`。不实现自定义哈希、分组密码、密码模式或 Argon2 变体。
- 所有域标签、字段顺序、`LE16/32/64`、`KCTX/PCTX`、AAD 和固定长度都以本文为唯一规范来源；不要从 JSON、结构体默认零值、格式化字符串或 map 迭代顺序构造 AAD。外层容器应测试“重建 AAD 与写入端逐字节相同”。
- 文件格式可以有自己的魔数、文件头长度和记录分帧，但 `argoseal-kdf-v1` 的头部字段、AAD 和边界不能被外层改义。如果外层增加未加密字段，它们必须得到独立的完整性保护；最省事的做法是把所有归档元数据放进加密载荷，只留下本文件定义的 105 字节密钥头和必要的分帧长度。
- 随机性只从操作系统 CSPRNG 取；测试替身不能进入生产路径。CSPRNG 失败、文件读取失败、AEAD 认证失败均必须 fail closed。解密到一半失败时，调用者应丢弃临时输出，不要把已解出的认证前缀当作文件成功返回。
- 高并行只应并行化块压缩/加密等无共享状态工作；同一归档的 `i` 只能按 0,1,2… 生成，不能用调度完成顺序分配 nonce。续写或重试前先读 §6.3；不能证明 nonce 未复用的恢复必须换 DEK 并从块 0 重来。
- Go 的切片复制、GC、panic 栈和运行时可能复制秘密，`clear`/置零只是尽力而为；不要让密钥出现在错误消息、日志、调试转储或遥测中。不要把本方案宣称为抗内存取证。
- v1 没有算法协商或自动降档；新增 KDF/套件必须使用新 `version`/`suite_id`/`kdf_id` 和完整的新 AAD 定义，并保持旧版本解码器对未知值 fail closed。只重包装 DEK 的兼容性依赖不改变 `PCTX`，改动 `PCTX` 的字段就必须重新加密载荷。
- 本节和全文均不构成安全性证明；它给出的是可实现的规范、域分离、资源边界和明确的失效条件。yescrypt 兼容性不在目标内。
