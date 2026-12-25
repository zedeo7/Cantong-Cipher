# ArgoSeal-A1 格式与协议规范（v1.0）

> 状态：**已冻结，供实现与评审使用**。本文是最终基线；`design/` 目录中的三份文件是过程草案，若与本文冲突，以本文为准。
>
> ArgoSeal 是一个面向压缩包（`.zip`、`.7z`、`.tar` 等不透明文件）以及目录打包的认证加密工具/库。它**使用标准 Argon2id 作为唯一的内存困难 KDF**，并借用 yescrypt 的“固定域预哈希 + 公开只读 ROM 按秘密状态选块并混入”的设计思想。**它不是 yescrypt，不兼容 yescrypt，也没有继承 yescrypt 的安全证明。**

## 1. 范围、术语与总体流程

- 明文：任意字节串，或由 `pack` 生成的规范 tar 字节流。
- 密文容器（`.aseal`）：`Header || DataRecord[0..n-1] || Footer`。
- 每个归档独立随机：16 字节 salt、16 字节 `nonce_prefix`、32 字节 DEK。全部来自操作系统 CSPRNG（Go `crypto/rand`）；失败立即中止，不写 Footer。
- 主要流程：

```text
password (UTF-8, NFC) + optional keyfile
  -> KCTX-bound prehash P0
  -> yescrypt-inspired public ROM selection/mix -> P1
  -> Argon2id (v0x13, id, m/t/p, salt) -> A
  -> HKDF-SHA256(A, salt, label||KCTX) -> KEK
  -> XChaCha20-Poly1305(KEK, wrap nonce) wraps random DEK -> header
  -> per-record XChaCha20-Poly1305(DEK) with chained tags, Footer, EOF check
```

**安全声明边界：**

- 底层只使用标准原语：Argon2id（RFC 9106 / `x/crypto/argon2`）、SHA-256/SHA-512、HMAC-SHA-512、SHAKE256、HKDF-SHA256、XChaCha20-Poly1305、`crypto/rand`。
- 预哈希、ROM 选块与 HKDF 是确定性的密钥派生/绑定步骤，**不是额外的内存困难 KDF**；ROM 只有 4 MiB，且完全公开。不得把 ROM 查表成本计入“内存困难强度”。
- v1 只调用 **一次** Argon2id。`x/crypto/argon2.IDKey` 不暴露 RFC 9106 的可选 secret `K` / associated data `X`，因此本格式用域分离预哈希和两层 AAD 绑定上下文，**不声称使用了 `K` 或 `X`**。
- 不声称形式化安全证明；新组合的安全性依赖 Argon2id 与所用标准原语。外部密码学评审是上线前的必要条件。

## 2. 编码约定与固定常量

- 除明确标为 ASCII 的标签外，所有多字节整数均为**大端序（BE）**。`u16(x)`、`u32(x)`、`u64(x)` 表示无符号大端编码。
- `||` 表示字节串直接拼接。所有以 `\x00` 结尾的标签，其 NUL 是标签的一部分，不是 C 字符串终止符。
- 固定标识：

| 名称 | 值 |
|---|---|
| magic | ASCII `ARGSEAL1`（8 字节：`41 52 47 53 45 41 4C 31`） |
| version | `1`（u16） |
| suite_id | `1`（u16；ArgoSeal-A1） |
| kdf_id | `1`（u16） |
| flags | `0`（u16；非零一律拒绝） |
| header_len | `134`（u32） |
| chunk_size | `1,048,576`（u32；1 MiB，v1 固定，不可调） |
| payload_kind | `1` 不透明字节；`2` 规范 tar；其他值拒绝 |
| 最大 Header | 134 字节；没有 TLV、填充或扩展 |

- 域标签（精确 ASCII 字节，末尾 `\x00` 属于标签）：

| 符号 | 字节串（不含显示出的 `\x00`） | 用途 |
|---|---|---|
| `L_PRE` | `ARGSEAL1/prehash/v1` | 预哈希 |
| `L_KF` | `ARGSEAL1/keyfile/v1` | keyfile 摘要 |
| `L_ROM` | `ARGSEAL1/public-rom/v1` | 公开 ROM 生成种子 |
| `L_RSEL` | `ARGSEAL1/rom-select/v1` | ROM 选块 |
| `L_RMIX` | `ARGSEAL1/rom-mix/v1` | ROM 混入 |
| `L_KEK` | `ARGSEAL1/kek/v1` | HKDF info 前缀 |
| `L_WRAP` | `ARGSEAL1/wrap/v1` | DEK 包装 AAD |
| `L_HEADER` | `ARGSEAL1/header/v1` | Header 标签 AAD |
| `L_CHUNK` | `ARGSEAL1/chunk/v1` | 数据记录 AAD |
| `L_FOOTER` | `ARGSEAL1/footer/v1` | Footer AAD |
| `L_EOF` | `ARGSEAL1/eof/v1` | Footer 明文中的结束标签，**恰好 16 字节** |

- 所有 XChaCha20-Poly1305 密钥为 32 字节，tag 为 16 字节，nonce 为 24 字节，格式为 `nonce_prefix[16] || BE64(counter)`。标签附在密文末尾。
- nonce 计数器按高两位分区：

| 高两位 | 用途 | 计数器值 |
|---|---|---|
| `00` | 数据记录 `i` | `i`，从 0 开始；必须 `< 2^62` |
| `01` | DEK 包装 | `0x4000000000000000` |
| `10` | Footer | `0x8000000000000000` |
| `11` | Header 标签 | `0xC000000000000000` |

同一 DEK 下不得跨域或重复使用 nonce。每个归档重新生成 DEK 和 `nonce_prefix`。

## 3. Header（134 字节，固定布局）

| 偏移 | 长度 | 字段 | v1 约束 |
|---:|---:|---|---|
| 0 | 8 | magic | `ARGSEAL1` |
| 8 | 2 | version | 1 |
| 10 | 2 | suite_id | 1 |
| 12 | 2 | kdf_id | 1 |
| 14 | 2 | flags | 0 |
| 16 | 1 | payload_kind | 1 或 2 |
| 17 | 1 | reserved0 | 0 |
| 18 | 4 | header_len | 134 |
| 22 | 4 | chunk_size | 1,048,576 |
| 26 | 4 | memory_kib (`m`) | Argon2id 内存，KiB；范围见 §4 |
| 30 | 4 | time (`t`) | Argon2id pass 数；范围见 §4 |
| 34 | 1 | threads (`p`) | Argon2id lanes/threads；范围见 §4 |
| 35 | 1 | reserved1 | 0 |
| 36 | 2 | rom_rounds | ROM 选块数；范围见 §4 |
| 38 | 16 | salt | 随机；允许任意值（含全零，不依赖非零假设） |
| 54 | 16 | nonce_prefix | 随机 |
| 70 | 48 | wrapped_dek | 32 字节密文 + 16 字节 tag |
| 118 | 16 | header_tag | 对 `header[0:118]` 的空明文 AEAD tag |

定义：

```text
KCTX  = header[0:54]                  # magic 到 salt，共 54 字节
H     = SHA-256(header[0:134])         # 包含 header_tag
```

Header 不保存文件名、路径、时间戳、成员列表、口令校验值或 keyfile 摘要。`inspect` 看到的一切都是**未认证声明**。

### 3.1 密钥包装与 Header 标签

创建归档时：

```text
salt, nonce_prefix, DEK <- CSPRNG(16), CSPRNG(16), CSPRNG(32)
KEK <- KDF(password, keyfile, KCTX)                # §4
AAD_WRAP = L_WRAP || KCTX || nonce_prefix          # 54+16 字节，另加标签
nonce_wrap = nonce_prefix || BE64(0x4000000000000000)
wrapped_dek = XChaCha20-Poly1305.Seal(KEK, nonce_wrap, DEK, AAD_WRAP)   # 48 字节
```

放入 `wrapped_dek` 后：

```text
nonce_header = nonce_prefix || BE64(0xC000000000000000)
AAD_HEADER = L_HEADER || header[0:118]
header_tag = XChaCha20-Poly1305.Seal(DEK, nonce_header, empty, AAD_HEADER)  # 空明文，16 字节
```

解密顺序：严格解析并校验完整 Header → 参数/资源上限检查 → 派生 KEK → 解包 `wrapped_dek` 得到 DEK（失败即认证失败）→ 验证 `header_tag`（失败即认证失败）→ 计算 `H` → 读取记录。`header_tag`、包装 tag、数据 tag、Footer tag 的失败在 CLI 层统一显示为同一条认证失败消息。

## 4. 口令、keyfile 与 KDF

### 4.1 口令与 keyfile

- 口令必须是合法 UTF-8。原始字节数上限 **16,384**；使用 `golang.org/x/text/unicode/norm.NFC` 规范化一次，规范化结果必须为 **1..4,096 字节**。不裁剪空白、不做大小写折叠、不做 NFKC 兼容映射。NFC 是互操作规则，不增加口令熵。实现锁定 `x/text v0.21.0`。
- 新加密（`seal`/`pack`）要求规范化后至少 **12 个 Unicode 码点**；解密允许既有归档使用任意非空口令。库的 `Seal`/`Pack` 与 CLI 新加密执行同一最小长度；`Open`/`Unpack` 不执行最小长度。
- `keyfile` 可选，提供时是**原始秘密字节，长度 1..16,777,216（16 MiB）**。不裁剪、不解码、不规范化为文本。空文件或不存在的 keyfile 是错误，绝不能等价于“未提供”。读取必须以“上限 + 1”为界，不能只信 `stat`。keyfile 路径、名字、摘要、内容不写入 Header、日志或错误消息。
- 凭据存在标志 `flagByte`：未提供 keyfile 为 `0x00`；提供为 `0x01`。不存在其他值。

```text
KF = SHA-512(L_KF || BE64(len(keyfile)) || keyfile)        # 仅当提供时
```

### 4.2 预哈希

```text
tail = empty                                               # flagByte = 0
     = BE64(len(keyfile)) || KF                             # flagByte = 1

P0 = SHA-512(L_PRE || KCTX || flagByte || BE32(len(pw)) || pw || tail)
```

`P0` 为 64 字节。`KCTX` 已包含全部 KDF 参数、payload_kind、chunk_size、salt；所以预哈希与归档及参数域绑定。`(pw, optional keyfile)` 的编码无歧义（存在标志 + 长度前缀）。`P0` 是快速预哈希，不是密码 KDF。

### 4.3 yescrypt 启发的 ROM 层

公开 ROM 完全由固定标签确定性生成，不含任何秘密：

```text
ROM      = SHAKE256(L_ROM) 的前 4,194,304 字节（4 MiB）
ROM_BLK  = 64 字节
ROM_N    = 65,536 块
```

对 `j = 0 .. rom_rounds-1`：

```text
sel_j = HMAC-SHA-512(key=P0, msg=L_RSEL || KCTX || BE32(j))
idx_j = BE16(sel_j[0:2])                 # 0..65535，精确均匀，无取模偏差
T     = T || BE16(idx_j) || ROM[idx_j*64 : (idx_j+1)*64]
```

`sel_j[0:2]` 直接作为 `idx_j` 的编码存入 `T`。允许重复索引。初始 `T` 为空，最终长度为 `66 * rom_rounds` 字节。

```text
P1 = HMAC-SHA-512(key=P0, msg=L_RMIX || KCTX || BE32(rom_rounds) || T)
```

实现可以惰性生成/缓存一份只读 ROM（`sync.Once` 发布后不再写）；不得让调用者修改缓存。ROM 是公开上下文，**不是秘密、不是第二个 KDF、不是内存困难成本**。它的作用是引入数据相关的公开表读取和一层有界混合；其安全收益有限，不得宣传为 yescrypt 等价。

### 4.4 Argon2id 与 HKDF

```text
A = Argon2id(password = P1, salt = salt[16], time = t, memory = m KiB,
              threads = p, keyLen = 32, version = 0x13, type = id)
```

- 必须调用 `golang.org/x/crypto/argon2.IDKey(P1, salt, t, m, p, 32)`，只调用一次。
- 调用前必须完成全部参数范围/可除性/限额检查，避免不可信 Header 造成巨额分配。`m` 以 KiB 为单位；库要求 `m >= 8*p`，本格式下限更高（§4.5）。
- `x/crypto/argon2.IDKey` 固定使用 Argon2 版本 `0x13` 和 Argon2id；v1 不再额外把版本/type 编码进头（suite/kdf id 固定它们），不宣称使用可选 secret/associated data。

```text
KEK = HKDF-SHA256(
        IKM  = A,
        salt = salt[16],
        info = L_KEK || KCTX,
        L    = 32)
```

`A` 不得直接用作 KEK 或载荷密钥；`KEK` 只用于包装 DEK；`DEK` 只用于 Header 标签和记录加密。实现应对 `prehash`、口令规范化副本、`KF`、`T`、`P1`、`A` 等中间秘密缓冲做尽力清零；Go 的不可变字符串、GC 副本、交换区/核心转储不在保证范围内。

### 4.5 参数范围与限额

| 参数 | 格式硬范围 | 默认本地限额 |
|---|---|---|
| `m`（KiB） | `max(64, 8*p) .. 4,194,304`（4 GiB） | `2,097,152`（2 GiB） |
| `t` | `1 .. 64` | `24` |
| `p` | `1 .. 16` | `8` |
| `rom_rounds` | `8 .. 256` | `256` |

`Limits{MaxMemoryKiB, MaxTime, MaxThreads, MaxROMRounds}` 允许调用者收紧默认值；结构体零字段按对应默认值处理。任何 Header 参数超过本地限额时，必须在 Argon2id 分配内存前返回 `ErrResourceLimit`；不得自动调低参数后继续。`m` 不是 2 的幂也合法（由 Argon2id 处理），但必须满足下限。Header 中任何固定字段/保留位/长度不符即 `ErrFormat`/`ErrUnsupported`。

参数档位：

| 名称 | m (MiB) | t | p | rom_rounds | 说明 |
|---|---:|---:|---:|---:|---|
| `fast` | 64 | 2 | 1 | 32 | 资源受限设备；仍明显高于常见登录口令最低值 |
| `balanced`（默认） | 256 | 3 | 2 | 64 | 归档默认 |
| `paranoid` | 1024 | 4 | 4 | 128 | 高价值长期归档；需要约 1 GiB 可用内存 |

档位只是参数预设，不写入 Header；Header 只保存实际解码后的参数。性能表由目标机器实测后写入 README，不能当作安全证明。

## 5. 记录、链式认证与 Footer

### 5.1 记录编码

每条记录 = 8 字节记录头 `R` + `body_len` 字节 body；body 是密文后附 16 字节 tag。

| 相对偏移 | 长度 | 字段 | 规则 |
|---:|---:|---|---|
| 0 | 1 | type | `0x01` 数据；`0x02` Footer；其他拒绝 |
| 1 | 1 | record_flags | 0 |
| 2 | 2 | reserved | 0 |
| 4 | 4 | body_len | body 字节数（含 tag） |

- 数据记录：明文长度 `L` 为 `1..1,048,576`，`body_len = L + 16` 为 `17..1,048,592`。**不允许零长度数据记录。**
- Footer：明文固定 32 字节，`body_len = 48`。
- 非最后的数据记录必须是 1 MiB 的满块；最后一条数据记录可以是 `1..1 MiB` 的短块，也可以恰好是满块。空明文没有任何数据记录，直接是 Footer。
- 加密器按正向字节流切分：每次取最多 1 MiB；只有真正到达明文 EOF 后才写 Footer。完整的 1 MiB 块可以先写出，之后继续读可能得到更多满块或直接 EOF；不得在满块后额外添加空数据记录。

### 5.2 数据记录与链

令 `prevTag = 0^16`（无前驱时），`i` 为从 0 递增的数据记录序号，`H` 见 §3。

```text
R[i] = 0x01 || 0x00 || 0x0000 || BE32(L + 16)
AAD[i] = L_CHUNK || R[i] || H || BE64(i) || prevTag
nonce[i] = nonce_prefix || BE64(i)
(C[i], T[i]) = XChaCha20-Poly1305.Seal(DEK, nonce[i], P[i], AAD[i])
record[i] = R[i] || C[i] || T[i]
prevTag <- T[i]            # 完整 16 字节 tag，不是密文或记录头
```

解密时 `prevTag` 取自上一条已成功认证的数据记录的 tag。上一条数据记录若为短块（`L < 1 MiB`），下一条必须直接是 Footer；再出现数据记录即 `ErrFormat`。`i` 必须 `< 2^62`；`i` 达到上限而未结束即 `ErrResourceLimit`。累计明文长度在 `uint64` 中不得溢出（实际不可达）。

### 5.3 Footer 与结束检查

```text
R[f]      = 0x02 || 0x00 || 0x0000 || BE32(48)
P[f]      = L_EOF(16) || BE64(n) || BE64(total_len)        # 32 字节
AAD[f]    = L_FOOTER || R[f] || H || BE64(n) || BE64(total_len) || prevTag
nonce[f]  = nonce_prefix || BE64(0x8000000000000000)
(C[f],T[f]) = XChaCha20-Poly1305.Seal(DEK, nonce[f], P[f], AAD[f])
record[f] = R[f] || C[f] || T[f]
```

`n` 是数据记录数，`total_len` 是数据明文总字节数；空归档两者均为 0，`prevTag=0^16`。解密时必须在 tag 验证通过后检查：

1. Footer 明文长度 32，前 16 字节精确等于 `L_EOF`；
2. Footer 明文中的 `n`、`total_len` 等于实际已认证明文计数；
3. Footer 记录后**没有任何剩余字节**（包括零字节、额外记录或第二份 Footer）；存在任何尾随字节即 `ErrTrailingData`，到 EOF 前无法获得 Footer 即 `ErrTruncated`；
4. 所有 tag 失败均归为 `ErrAuthentication`，不泄露具体是密码、包装、Header、数据还是 Footer 失败。

链、完整 Header 的 SHA-256、逐记录 nonce 与 Footer 计数相互配合，检测篡改、重排、删除、复制、跨文件拼接、截断和尾随数据。**v1 不支持随机访问、断点续传或原地更新**，也不支持只重包装 DEK 的改密命令；改密必须用新 salt/nonce/DEK 全量重加密。

### 5.4 流式解密的前缀完整性

单条数据记录的 tag 只证明该记录和此前链；在 Footer 通过前不能证明整份归档没有截断/尾随。库的 `DecryptReader.Read` 只返回已通过认证的完整数据块明文，但可能在后续才返回 `ErrTruncated`/`ErrAuthentication`/`ErrTrailingData`。**任何把明文写入最终路径或 stdout 的 CLI 路径都必须先写私有 staging，完整验证后再原子提交；`open` 的失败不得留下新的最终明文文件。** 流式库调用者若需要全有或全无，必须自行使用 staging 或临时文件。

## 6. 目录打包（pack/unpack）与 tar 安全

v1 的 `pack` 不压缩，只在内存中生成 tar 流并交给加密层；压缩包文件直接使用 `seal`/`open`。`pack` 生成 `payload_kind=2`；`seal` 生成 `payload_kind=1`。`open` 可解出任意 payload_kind 的原始明文字节；`unpack` 只接受 kind=2。

### 6.1 pack 规则

- 源路径先做 `filepath.Clean`，清理后的根必须是真实目录（不跟随根目录符号链接/重解析点，尾随 `/` 不得把链接解析成目标目录）。遍历回调对根也必须复核类型，防止检查后被替换成链接。相对根打包；不写入根自身或 `./` 前缀。
- 按相对路径的 UTF-8 字节序排序（`filepath.WalkDir` 的自然顺序可满足），目录先于其后代。
- 只允许普通文件和目录。对符号链接、junction/reparse point、FIFO、socket、设备等任何其他条目**报错并中止**，不跳过、不跟随、不降级成普通文件。Unix 普通硬链接按其内容分别作为普通文件。
- 归档名使用 `/` 分隔；必须是合法 UTF-8、NFC、符合 §6.2。源中不满足可移植路径规则的名字直接报错，不静默改名。
- tar 头最小化：普通文件 `mode=0600`，目录 `mode=0700`，`uid=gid=0`，`uname=gname=""`，所有时间字段为零值，不写入所有者/ACL/xattr；只写名称、类型、大小和上述固定字段。长名由 Go `archive/tar` 自动使用 PAX `path`。
- 文件必须恰好写入 `hdr.Size` 字节；文件缩短/读取错误即中止；不得写 Footer 后当作成功。
- 输出密文路径不得位于源目录树内（解析符号链接后判断）；否则报错。

### 6.2 归档名（不可信输入）的严格规则

解包前去掉目录条目**至多一个**末尾 `/`；其他条目不得有末尾 `/`。随后：

1. 合法 UTF-8 且为 NFC；长度 1..1024 UTF-8 字节；按 `/` 切分后 1..64 段，每段 1..255 字节。
2. 拒绝任何 `\`、`:`、NUL、C0/C1 控制字符以及 `< > " | ? *`。
3. 拒绝开头 `/`、空段（`a//b`）、`.`、`..`。任何位置出现这些即拒绝，不通过 `path.Clean` 修复。
4. 每段不得以空格或 `.` 结尾。
5. 每段按大小写不敏感检查 Windows 保留设备基名：`CON`、`PRN`、`AUX`、`NUL`、`COM1..COM9`、`LPT1..LPT9`、`CONIN$`、`CONOUT$`、`CLOCK$`，以及 `COM¹²³`、`LPT¹²³`；带扩展名（`NUL.txt`）、基名后带空格（`COM1 .log`）同样命中。
6. 碰撞键 = `NFC(cases.Fold(NFC(name)))`，`cases.Fold` 为 Unicode full casefold。任何两个条目键相同、或仅大小写/规范化不同，即 `ErrArchiveCollision`。同时维护祖先路径：文件不能充当父目录，目录与文件不能同名；显式目录及其隐式父目录不得被再次声明为条目。路径跟踪器必须有独立的键数与键字节预算（参考实现：最多 1,000,000 个键、64 MiB 键字节），超出返回 `ErrResourceLimit`，避免极深且互不共享的恶意路径造成未计量堆放大。
7. 只有通过规则后才拼接 staging 根与各段；不得依赖事后 `Clean` 补救。名字不得原样打印到终端；错误用 `%q` 转义并限制长度。

### 6.3 unpack 规则

- 目标目录必须**不存在**，父目录必须存在且是目录；不自动创建父目录，不提供 `--force`、合并或清空已有目录。
- 在目标父目录中用平台适配的私有 staging 创建函数（参考实现：`internal/privatefs.CreateTempDir`）创建与最终目标同父目录/同卷的 staging 目录。POSIX 权限为 0700；Windows 必须在**创建时**附带受限的 protected DACL（当前用户、SYSTEM、Administrators；若当前进程令牌是受限令牌，还必须包含该令牌自身持有的必要 restricted/capability SID，否则进程无法操作自己创建的对象。普通用户令牌没有这类 SID），不能只靠创建后的 `Chmod`。追加 restricted SID 前必须过滤 Everyone、BUILTIN\Users、Authenticated Users、Guests、Anonymous 等通用/宽泛主体，只加入 capability/logon-session 等受限 SID。任何明文只写入 staging。
- 使用 `archive/tar.Reader`，但将其视为不可信输入：
  - 只接受有效类型 `TypeReg`/`TypeRegA`（普通文件）和 `TypeDir`；拒绝其他类型、非空 `Linkname`、`hdr.Size < 0`、目录带非零大小、稀疏/PAX 链接/xattr/ACL 等扩展。`hdr.Typeflag` 判定不看 `hdr.Name`。
  - Header 的权限位、uid/gid、mtime、uname/gname 一律忽略；解包文件固定 `0600`、目录固定 `0700`。
  - `hdr.Format` 只接受 `FormatUSTAR` 或 `FormatPAX`；拒绝 `FormatGNU`/`FormatV7`。若 `hdr.PAXRecords` 含除 `path` 外的任何键，拒绝；`hdr.Xattrs` 非空拒绝。实现必须用测试确认真实 `archive/tar` 返回的 PAXRecords 形态与上述判定一致。
- 条目上限默认 **100,000**（目录也计数）；单个普通文件默认 **8 GiB − 1 字节**；所有文件内容总量默认 **64 GiB**。这些 `Max*` 上限是**允许的最大值**：等于上限合法，**超过**才返回 `ErrResourceLimit`。限额可通过 `ExtractLimits` 调低用于测试，CLI 不提供关闭开关。
- 目录：用 `os.MkdirAll(..., 0700)` 创建（其路径已经过校验和碰撞跟踪）；文件：用 `os.OpenFile(path, O_CREATE|O_EXCL|O_WRONLY, 0600)` 创建，使用 `io.Copy` 精确读取 `hdr.Size` 字节并限制在上限内；任何冲突、已有对象、重名或短读即失败。不解压任何压缩层，因此无解压倍率问题。
- tar 结束（`tr.Next()` 返回 `io.EOF`）后，必须调用并检查 `DecryptReader.Close()`：它继续排空已认证明文并验证 Footer、计数、EOF。之后关闭并 `Sync` 已写文件，再将 staging 目录以**不替换**重命名提交为最终目标。
- 任何失败删除 staging，最终目标保持不存在（或被其他进程创建的状态不被覆盖），返回非零。平台 API：Windows `MoveFileEx` 不带 REPLACE_EXISTING + WRITE_THROUGH；Linux `renameat2(RENAME_NOREPLACE)`；其他平台只能在 `Lstat` 确认目标不存在后 `os.Rename`，并在文档说明其竞态限制。绝不先删目标。
- tar 结束后若还有已认证的额外明文（例如两份 tar 拼接），本版不承诺拒绝；`DecryptReader.Close()` 会验证并丢弃它们，外层 Footer 仍保护所有字节。此点不得被误表述为对 tar 逻辑尾部的规范强制；后续若需可收紧。

## 7. CLI 规范（首选实现）

```text
argoseal seal   [--profile fast|balanced|paranoid] [--keyfile FILE] [--passphrase-file FILE] INPUT -o OUTPUT
argoseal open   [--keyfile FILE] [--passphrase-file FILE] INPUT -o OUTPUT
argoseal pack   [--profile ...] [--keyfile FILE] [--passphrase-file FILE] DIR -o OUTPUT
argoseal unpack [--keyfile FILE] [--passphrase-file FILE] INPUT -o NEWDIR
argoseal inspect [--json] INPUT
argoseal selftest
argoseal --help | --version
```

参数可以出现在位置参数前后；支持 `--flag value` 与 `--flag=value`，短选项 `-o`；未知选项/多余位置参数是用法错误。`inspect` 不读口令，不写明文，不认证数据；JSON 必须含 `"authenticated": false` 和警告字段/文案。

- 口令入口：`--passphrase-file FILE` 用于非交互场景（读取至多 1 MiB + 2 字节，去掉**恰好一个**末尾 LF、CRLF 或 CR，不裁剪其他空白；空文件报错）。未给出该选项时从终端读取无回显口令：`seal`/`pack` 输入两次并比较，`open`/`unpack` 输入一次。无可用终端且无口令文件时报用法错误（退出码 2），不得静默改从 stdin 读取数据。命令行位置参数、`--password`、环境变量不能传递口令。
- `--keyfile FILE` 在四种加解密命令中都可用，并与口令组合；读取时 `Lstat` 必须为普通文件（拒绝符号链接、FIFO、设备、目录），长度 1..16 MiB，不去换行/空白。`inspect` 不需要 keyfile。空 keyfile 是用法/参数错误。
- 所有 `-o` 默认不覆盖。`seal`/`pack`/`open` 用平台适配的私有创建函数写同父目录 staging 文件（POSIX 0600；Windows 创建时受限 DACL：当前用户、SYSTEM、Administrators，以及受限令牌自身必需的、经宽泛主体过滤后的 restricted/capability SID），成功关闭/同步后用不替换重命名提交；失败删除 staging，已有目标不被替换。`unpack` 用 §6.3 的 staging 目录。v1 不提供 `--force`。
- `seal`/`pack` 的输入-输出重叠检查；`pack` 输出（含 staging）不得位于源树。路径比较必须保守地按大小写不敏感处理，并对已存在目录做**文件身份**（`os.SameFile`）祖先检查，防止大小写不敏感卷/别名/符号链接父路径绕过；宁可误拒绝。`inspect` 只读文件头，不因完整密文损坏而一定失败（只报告结构字段且标为未认证）。
- v1 CLI 不支持 `-` 作为 stdin/stdout 数据通道、管道明文流、`--stream`、`--follow-symlinks`、外部 tar/zip 程序。
- CLI 退出码：

| 码 | 含义 |
|---:|---|
| 0 | 成功（`inspect` 成功只表示结构可解析，不是认证成功） |
| 2 | 用法/参数错误：未知选项、缺参数、无效 profile、口令文件为空、无终端可用、错误参数范围 |
| 3 | 认证失败：错误口令/keyfile 或任一 AEAD tag 失败（统一消息） |
| 4 | 格式/版本/结构错误：坏 magic、不支持的版本/套件、截断、尾随、非规范记录、坏 tar 结构、`unpack` 收到 kind=1 |
| 5 | I/O 或系统错误：文件不存在、权限、磁盘、同步、提交失败（非目标已存在） |
| 6 | 策略拒绝：目标已存在、输出位于源树内、不安全的 tar 名称/类型、归档条目碰撞 |
| 7 | 资源上限：KDF 参数超过限额、tar 条目/大小/路径超限、记录数超限 |
| 8 | 内部不变量失败或 `selftest` 失败 |

- 所有诊断写 stderr，固定一行前缀 `argoseal: <错误/代码>: <消息>`，不打印堆栈、口令、keyfile、DEK 或明文；归档成员名在错误里用 `%q` 转义。成功数据只写 `-o` 指定位置；`inspect --json`、`selftest` 摘要可写 stdout。
- `selftest` 不访问用户文件/网络，校验 KAT、空/短/跨块往返、header/数据/Footer 篡改和错误口令，成功打印简短摘要并返回 0，失败返回 8。

## 8. 公共 Go API（包 `argoseal`，module path `argoseal`）

实现应至少提供以下名称/语义；允许增加未导出的辅助函数或额外导出，但不得改变本规范字段/字节布局：

```go
const Version = "1.0.0"
const HeaderSize = 134
const ChunkSize = 1 << 20

type Params struct {
    MemoryKiB uint32
    Time     uint32
    Threads  uint8
    ROMRounds uint16
}

type Header struct {
    Version     uint16
    Suite       uint16
    KDF         uint16
    Flags       uint16
    PayloadKind uint8      // 1 opaque, 2 tar
    ChunkSize   uint32
    Params      Params
    Salt        [16]byte
    NoncePrefix [16]byte
}

type Limits struct {
    MaxMemoryKiB uint64
    MaxTime      uint32
    MaxThreads   uint32
    MaxROMRounds uint16
}

type SealOptions struct {
    Params Params   // 全零 => balanced
    Limits *Limits  // nil => defaults
}

type OpenOptions struct {
    Limits *Limits
}

type ExtractLimits struct {
    MaxEntries    uint64
    MaxFileBytes  uint64
    MaxTotalBytes uint64
}

type UnpackOptions struct {
    Limits        *Limits
    ExtractLimits ExtractLimits // 零字段 => 默认值
}

func ProfileParams(name string) (Params, error)
func DefaultParams() Params
func DefaultLimits() Limits

func NewEncryptWriter(dst io.Writer, passphrase, keyfile []byte, opts *SealOptions) (*EncryptWriter, error)
func (w *EncryptWriter) Write(p []byte) (int, error)
func (w *EncryptWriter) Close() error          // 写 Footer 并完成认证链；不关闭 dst
func (w *EncryptWriter) Abort()                // 丢弃状态、清零可清零缓冲；不写 Footer、不关闭 dst
func (w *EncryptWriter) Header() Header

func Seal(dst io.Writer, src io.Reader, passphrase, keyfile []byte, opts *SealOptions) (*Header, error)
func NewDecryptReader(src io.Reader, passphrase, keyfile []byte, opts *OpenOptions) (*DecryptReader, error)
func (r *DecryptReader) Read(p []byte) (int, error)
func (r *DecryptReader) Close() error          // 排空验证 Footer/EOF；必须检查返回值
func (r *DecryptReader) Header() Header
func Open(dst io.Writer, src io.Reader, passphrase, keyfile []byte, opts *OpenOptions) (*Header, error)

func Inspect(src io.Reader, limits *Limits) (*Header, error)  // 只读并解析 Header；不认证
func Pack(dst io.Writer, srcDir string, passphrase, keyfile []byte, opts *SealOptions) (*Header, error)
func Unpack(dstDir string, src io.Reader, passphrase, keyfile []byte, opts *UnpackOptions) (*Header, error)

func SelfTest() error
```

满足 `errors.Is` 的哨兵错误（表述可调整，但语义必须稳定）：

```go
var (
    ErrAuthentication    = errors.New("argoseal: authentication failed")
    ErrFormat            = errors.New("argoseal: invalid format")
    ErrUnsupported       = errors.New("argoseal: unsupported format or algorithm")
    ErrTruncated         = errors.New("argoseal: truncated archive")
    ErrTrailingData      = errors.New("argoseal: trailing data after footer")
    ErrResourceLimit     = errors.New("argoseal: resource limit exceeded")
    ErrInvalidArgument   = errors.New("argoseal: invalid argument")
    ErrUnsafeArchive     = errors.New("argoseal: unsafe archive entry")
    ErrArchiveCollision  = errors.New("argoseal: archive entry collision")
    ErrDestinationExists = errors.New("argoseal: destination exists")
)
```

实现约定：

- `Seal`/`Open` 使用流式 1 MiB 缓冲，不把整个输入/归档读入内存（KDF 的 Argon2 分配除外）。`Open` 不自动关闭调用方 `dst`/`src`。`Seal` 在创建 writer 成功后若复制失败，应 `Abort()` 并返回错误（不得写 Footer 冒充成功）。
- `DecryptReader.Close()` 在没有读过任何内容时也要排空并验证整个流；幂等，后续调用返回同一结果。`Read` 遇到 EOF 后的再次调用返回 `io.EOF`（若已有尾随/认证错误则返回该错误）。空 `p` 可返回 `(0,nil)`。
- `Unpack` 的 Header/PayloadKind 检查在创建 staging 前进行；`kind != 2` 返回包裹 `ErrUnsupported` 的错误。`Open` 接受 kind 1 和 2。
- `EncryptWriter.Close` 可重复调用并返回同一结果；在有先前写错误后不得写 Footer。未调用 `Close` 的输出不是有效归档。`Abort` 后可安全不调用 `Close`。
- 不得在验证 tag 前把当前块明文字节交给调用者。当前块的 AEAD 校验失败时，之前已经返回的明文块不受影响（调用者用 staging 保证全有或全无）。
- 头部解析先读固定 134 字节，检查 magic/version/suite/kdf/flags/长度/保留字段，再校验参数和限额；绝不以 Header 声明的值做无界分配。

## 9. 必须验证的测试矩阵（最低要求）

**KDF/Header**

- 固定 KDF 向量（KAT）逐字节匹配；`docs/vectors.json` 记录输入和输出，测试硬编码同一期望；同一输入重复派生稳定。
- 错误口令、错误 keyfile、缺失 keyfile、keyfile 多/少字节均认证失败。
- 口令 NFC：组合/分解等价；不裁剪空白；非法 UTF-8、空、超长、新加密少于 12 码点被拒绝。
- 每个 Header 字段逐字节翻转/替换后：Parsing 失败（格式/不支持/限额）或认证失败，不能成功；尤其 flags/reserved/header_len/chunk_size/m/t/p/rom_rounds/salt/nonce_prefix/wrap/header_tag。
- 超过本地限额的 Header 在 KDF 前返回 `ErrResourceLimit`（用合法参数但低限额测试）；大内存字段不得导致实际分配。
- 两次加密同一明文：除 Header 随机字段外，密文/标签不同；DEK 不写入 Header。

**流与记录**

- 明文长度：0、1、1 MiB−1、1 MiB、1 MiB+1、2 MiB、2 MiB+777、3 MiB+13；全部逐字节还原并验证 Footer 计数。
- 记录篡改（头、密文、tag）、记录顺序交换、重复、删除、在任意块边界截断、截去 Footer、Footer 后追加 1 字节/整条记录/零字节均失败且不返回错误之后的明文。
- 空归档的 Footer 被改、用另一个归档的 Footer 替换、跨文件拼接 Header/记录失败。
- `Read` 返回的每块都已认证；`Close` 对未读完的 tar 剩余流也验证 Footer；重复 `Close` 稳定。
- 超过 `2^62` 记录/累计溢出等的检查存在（可用内部钩子/不实际执行超大输入的单元测试）。
- 参数校验防 panic：`m < 8p`、`m` 超上限、`t=0/65`、`p=0/17`、`rom_rounds=0/257`、非法 chunk_size 等。

**归档**

- 往返：嵌套目录、空目录、空文件、Unicode/NFC、长路径（PAX）、恰好 1 MiB 文件；不保留时间/权限位/所有者；两次 pack 对同一目录产生相同明文 tar（可解密比较）。
- 源中有符号链接/特殊文件（平台可创建时）导致 pack 失败。
- 恶意 tar（可在测试内直接构造并手工经加密 writer 发送）：`../x`、`/abs`、`a//b`、`.`、`..`、反斜杠、盘符/ADS、`NUL`/`COM1.txt`、结尾点/空格、控制字符、超长/过深、符号链接/硬链接/设备/FIFO、PAX 非 path 键、PAX/GNU links、只有大小写/NFC 差异的重名、文件与目录同名、重复条目。全部失败且目标目录不出现或被清理。
- 输出已存在/父目录不存在/目标为文件/目标为符号链接时拒绝，原对象不动。
- 解包中途认证失败、tar 失败、限额（可用小 `ExtractLimits`）后 staging 被清理、最终目标不存在。
- `unpack` kind=1 拒绝；`open` kind=1/2 均可。
- `Pack` 对符号链接根（不带尾随分隔符、带一个 `/`、带 `/.`）都拒绝；pack 输出通过大小写别名或真实嵌套目录落入源树时拒绝。
- `ExtractLimits` 边界：条目数/单文件大小/总字节数**等于**上限成功，超过 1 才失败。

**CLI**

- `selftest` 退出 0；错误参数退出 2；错误口令/篡改退出 3；截断/坏头退出 4；不存在输入退出 5；输出已存在/`pack` 源内输出/tar 不安全项退出 6；KDF 限额（可构造头后再试）与 tar 限额测试；输出和错误消息不包含明文或口令。
- 非交互 `--passphrase-file`（含末尾 CRLF/LF 才被去掉）、`--keyfile`、错误口令失败时不创建/不覆盖目标、已有目标永不覆盖、staging 失败清理（可检查无残留 `*.argoseal-partial-*`）。
- `inspect --json` 有 `authenticated:false`，不读正文也能成功；坏 magic 报格式错误。
- 真实终端无回显交互凭据若无法自动测试，必须在 README 说明“手工验收未自动化”，不得写已测试。

## 10. 明确不做 / 已知限制（实现与文案必须保留）

- 不防弱口令；12 码点只是下限。高价值场景使用 `paranoid` + 高熵口令 + 单独的 keyfile 备份。
- 不防已被攻陷的终端、键盘记录、内存取证、交换分区/休眠/核心转储、同机高精度缓存/时序侧信道、流量分析，也不能隐藏归档长度和分块数量。
- 不隐藏“这是 ArgoSeal 文件”和 Header 中的 KDF 参数；不提供匿名/可否认加密。
- 无随机访问、无续写、无原地改密、无密钥轮换/多接收者、无签名/公钥模式、无抗量子声明。
- staging 在完整认证前含未验证明文；失败时尽量删除，但不做安全擦除，崩溃/断电/强制终止可能遗留私有 staging；使用全盘加密可降低其风险。
- 没有外部密码学审计，不应宣称“不可破解”或“军用级”。
- `.zip`/`.7z`/`.tar.gz` 的压缩层没有被解析，因此不存在压缩包内部文件名/加密头的处理；本工具加密的是整个压缩文件。
