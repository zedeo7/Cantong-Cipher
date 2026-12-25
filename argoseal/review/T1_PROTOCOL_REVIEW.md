# ArgoSeal-T1 / T1X 协议 / KAT 独立复核报告

复核角色：独立协议与测试向量复核子智能体（未参与 T1/T1X 实现）。
复核对象：`docs/SPEC-T1.md`、`docs/vectors-t1.json`、`design-t1/01-tensor-design.md` §3、`t1_format.go`、`t1_kdf.go`、`t1_codec.go`、`t1_tensor.go`、`t1_stream.go`、`t1_selftest.go` 及相关测试。
只读边界：未修改生产代码、SPEC、向量或他人的文件；新增文件仅在 `argoseal/review/T1_PROTOCOL_REVIEW.md` 与 `argoseal/review/t1verify/` 下（临时归档、缓存、输出已清理）。

## 0. 结论

**未发现 T1/T1X 的 KDF KAT、Header/KCTX2/标签、T64-1 基础代数/KAT/正逆、Frame 长度公式或 `selftest` 方面的不一致。**

- 从 SPEC 公式独立实现的 T1 与 T1X KDF 均逐字节复现 `docs/vectors-t1.json` 的 P0 / T / P1 / A / KEK，并复现 `t1_selftest.go` 的硬编码常量。
- T64-1 用纯 Python 从 GF(2^8) 定义重新实现，独立复现设计 §3.9 / `t1_tensor_test.go` 的 H、TK、C[0:16] 与 64 字节 KAT 输出，并通过正逆、S/S⁻¹、M/M⁻¹、π 互逆、尾部不变等检查。
- 可选地，用独立 KDF + 独立 XChaCha20-Poly1305 + 独立 T64 逆变换，成功认证了生产 `T1Seal`/`T1XSeal` 生成的 6 个归档（raw / DEFLATE / zstd / T1X / 空归档）；长度与 Footer 计数全部符合公式。
- `argoseal.exe --version` = `argoseal 2.0.0`；`selftest` 退出 0。

## 1. 独立性与方法

| 组件 | 本次做法 |
|---|---|
| T1/T1X KDF（P0/T/P1/A/KEK） | 仅按 SPEC-T1 §3 公式，用 Python 标准库 + 上轮复核的**纯 Python Argon2id**（RFC 9106 实现，脚本运行时会再次自检 RFC 9106 §5.1–5.3）重新实现。未调用 Go 实现。 |
| T64-1 | 从 GF(2^8)（0x11B）、S-box 的域定义、M/M⁻¹、Λ、π、HKDF/SHAKE 定义完整重写；**不**从 Go 的 S-box 表或函数取值来复算，只把 Go 表/KAT 字面量当被检对象。 |
| Header/标签/KCTX2 | 按 SPEC-T1 §2 的偏移表独立拼接 134 字节模板并与向量模板逐字节比较；标签按 SPEC 明文构造后与 `t1_format.go` 字面量比较。 |
| XChaCha20-Poly1305（仅可选归档验证） | 复用上轮复核交付的纯 Python 实现（`review/verify_archive.py`，已通过 draft-irtf-cfrg-xchacha-03 A.3.1 向量自检）。本次没有再写第二份。 |
| Go 源码 | 只读，用于：标签/常量/长度代码的静态核对，以及硬编码 KAT 字面量对照。未运行 Go 大测试套件。 |
| Python 版本 | 实际使用任务给出的 **Python 3.12.14**（未找到 3.9）；脚本只用 3.9 已有的标准库 API/语法，但未在 3.9 上实跑。 |

交付脚本（均在 `argoseal/review/t1verify/`）：

- `verify_t1_kat.py`：T1/T1X KDF KAT、Header/KCTX2、标签、参数/域分离、Frame 长度常量；最终退出 0，**83 个 PASS**。
- `verify_t64.py`：T64-1 基础代数、S-box、M、Λ、π、HKDF、KAT、正逆与尾部行为；最终退出 0，**39 个 PASS**。
- `verify_t1_archive.py` + `gen_t1_archive.go`：可选端到端认证（gen 用生产库的 `T1Seal`/`T1XSeal` 和 KAT 成本参数生成归档；verify 用独立 KDF/T64/XChaCha 认证）。

---

## 2. 实际运行的命令

```powershell
# 工作目录：...\请假侠
$py = 'C:\Users\Administrator\.dsh\dsh-runtimes\dsh-primary-runtime\dependencies\python\python.exe'

& $py argoseal\review\t1verify\verify_t1_kat.py
#   -> 退出码 0；"all T1 KDF/header/frame checks passed"；83 个 PASS

& $py argoseal\review\t1verify\verify_t64.py
#   -> 退出码 0；"all T64-1 algebra/KAT/inverse checks passed"；39 个 PASS

& .\argoseal\dist\argoseal.exe --version       # argoseal 2.0.0
& .\argoseal\dist\argoseal.exe selftest         # 退出码 0（输出见 §7）
& .\argoseal\dist\argoseal.exe --help           # 仅查看，确认 c*/x* 与 --experimental 文案存在

# 可选端到端：在 argoseal 目录下用生产库生成 6 个复核归档（KAT 成本参数）
$go = 'C:\Users\Administrator\AppData\Local\Temp\dsh-pH6O6H\argoseal-toolchain\go\bin\go.exe'
$env:GOMODCACHE = '...\请假侠\argoseal\review\t1verify\_gomodcache'   # 工作区自选
$env:GOCACHE    = '...\请假侠\argoseal\review\t1verify\_gocache'      # 工作区自选
$env:GOPROXY    = 'https://proxy.golang.org,direct'   # 仅用于补齐 klauspost/compress 模块
$env:GOFLAGS    = '-mod=mod'
& $go run ./review/t1verify/gen_t1_archive.go .\review\t1verify\_a_t1_empty.aseal   2 1 0
& $go run ./review/t1verify/gen_t1_archive.go .\review\t1verify\_a_t1_raw.aseal     2 1 2097275
& $go run ./review/t1verify/gen_t1_archive.go .\review\t1verify\_a_t1_deflate.aseal 2 2 2097275
& $go run ./review/t1verify/gen_t1_archive.go .\review\t1verify\_a_t1_zstd.aseal    2 3 2097275
& $go run ./review/t1verify/gen_t1_archive.go .\review\t1verify\_a_t1x_raw.aseal    3 1 1000
& $go run ./review/t1verify/gen_t1_archive.go .\review\t1verify\_a_t1x_deflate.aseal 3 2 2097275

# 回到 ...\请假侠，逐个认证（参数：归档 suite 期望明文长度）
& $py argoseal\review\t1verify\verify_t1_archive.py argoseal\review\t1verify\_a_t1_empty.aseal 2 0
& $py argoseal\review\t1verify\verify_t1_archive.py argoseal\review\t1verify\_a_t1_raw.aseal 2 2097275
& $py argoseal\review\t1verify\verify_t1_archive.py argoseal\review\t1verify\_a_t1_deflate.aseal 2 2097275
& $py argoseal\review\t1verify\verify_t1_archive.py argoseal\review\t1verify\_a_t1_zstd.aseal 2 2097275
& $py argoseal\review\t1verify\verify_t1_archive.py argoseal\review\t1verify\_a_t1x_raw.aseal 3 1000
& $py argoseal\review\t1verify\verify_t1_archive.py argoseal\review\t1verify\_a_t1x_deflate.aseal 3 2097275
#   -> 六个均 "RESULT: PASS"（退出码 0）
```

说明：

- 任务提供的 Go 模块缓存只有 `golang.org`，缺少 T1 新依赖 `github.com/klauspost/compress v1.17.9`；首次 `go run` 因只读缓存失败。改为工作区 `GOMODCACHE` 并允许 Go 从 `proxy.golang.org` 下载后成功。**KAT 脚本（verify_t1_kat.py / verify_t64.py）不使用网络，也不依赖 Go。**
- 归档和 `_gocache` / `_gomodcache` / 输出日志在复核后已删除；用上面的命令可重新生成并复验（随机 salt 导致每次归档的 KCTX/KEK/DEK 不同，但检查应再次 PASS）。

---

## 3. KDF KAT：独立结果与对照

输入：password = `correct horse battery staple`（28 码点，UTF-8 即 NFC），keyfile = `ARGOSEAL1-test-keyfile`，flagByte=1，salt=`00..0f`，nonce_prefix=`10..1f`，m=64 KiB，t=1，p=1，rom_rounds=8，payload_kind=1；T1：suite=2/transform=0，T1X：suite=3/transform=1。

T1 与 T1X **共用同一张公开 ROM**（SPEC-T1 只定义一个 `L2_ROM = "ARGSEAL2/public-rom/v1\0"`；`t1_kdf.go` 的 `t1ROMOnce` 也只生成一份）。它的前 32 字节为：

```
SHAKE256(L2_ROM)[:32] = 38a6889f27c4c8d34a7631e638e406698ca3187d69658bafc6d45adfa760dfc3
```

它不同于 A1 的 ROM（A1 前 32 字节 `70dbf419...`）。T1/T1X 的域分离来自 `KCTX2` 内不同的 suite/transform 字节（以及不同 Header 模板），不是来自不同的 ROM。

### 3.1 T1（suite 2, transform 0）

```
KCTX2 = 4152475345414c32000200020002000001000000008600100000000000400000000101000008000102030405060708090a0b0c0d0e0f
idx_j = 0x3a73, 0xe297, 0x6e18, 0x87a2, 0xbf13, 0x7426, 0xc537, 0xc423

P0 = 698116e4155d94e9e9e674daedc17db3b345174c232e7c7e03193028e508c485570768479519e08ec7cb6a1d6a1a812e651b8d9c34f11dc81e3f5abf26375103
P1 = 8ec8de8daff0c33b305c90e1c8b6a183b47376eefb8593a291309d1a91c9fc3667b76827765f7d70e5f2b8f08bf8c8bc6ad9ce7b3b60c2fe876b692b9100829f
A  = ee31a2a65051b70bc5a6defebd33f4edebf0bb0738622024bee1e63cbda1147b
KEK= af3bf80a68ad609ed68021d97e3424c226dd3dd958a9be4f591aedd86379d6f9

T (528 B) =
3a7322ed7764b529f79f272c53b6f2a4eef9504bf2e03b437dc2357b495ed169f4b73efd4d1b7d1e7edf0c758610ed6444c63f96e7e4e0f1f38646ad7be1f4ee6e62e2976073ac036b25cb1173e50711e9a475c2715e017635fd1788d2bd44f4cd4c2f48e38af7c4040c8415e4c3d39e76da5d00189c3e00dced57bba52ad6753e630d916e1840aae9c16c8fa00b1d5e3b4614bb54ecc99eef937f7715b2e843f8f954ec47fee120bf86646c20aebf0c7dea8f251d09f69ac4c8ccd6391e2dd6d002013c51e787a2229a79bd3db555593f712eee49e0099b7374e3fba1e4cc408b71f91c0b6207ad799e3f67bfc4cc911cc040492af1e68374c975f367b97e6d9588763fb80e70dcbf1311b2d55d90761b567233f2f49ff4a12b286a369b35f405f4f6bfcf79d21c0a3f21eb8d11cda58259b3acb80690adb9b2aad60b99aa3aab7641e9beecf301e357742693c8674afbf9d4a47f61e9b7809f25ca814c0c583ae5ad36272c82a7f18e37a5a7146934e710904c3af60a20b0e29c65b5dfb44afd713166f90615be9f25158ec53713d43d2adca630d58ea2247e18429311691282b1ebf553a80d24a95047e41d1d087afbcb80b7392bbbdb0cb7a12f39addd0ac969b04d144acec2baa85ee98476c423f9026d828685b6c5ab9d94646459541e89d8547c34421ff496dafad19ad5409b2d365fac7783dd6bb9601cac2040399fa22cab7ef864b626b37e24a72567a57d
```

### 3.2 T1X（suite 3, transform 1）

```
KCTX2 = 4152475345414c32000200030002000001010000008600100000000000400000000101000008000102030405060708090a0b0c0d0e0f
idx_j = 0x7fa8, 0xe9a0, 0xb732, 0x78a7, 0xa65a, 0xd108, 0x642c, 0x3997

P0 = 7760d70b1873930c95647a611d1fd809029e1a5a09fb230c3239d506a89576b1445982b871618f760e3f74b7efbe8e49f1ada91ee5fc799635c8508950253c74
P1 = ff1ab04c812f8c601dc67f158c18ead48d5758cfcad371297d8d69d83ddfc8745f726ce78fe0435ef23d82e73b805002aa615b9aaa282f6dd7ee465656f1d1eb
A  = 272a97b215e33f1422faac2424ed5ea5415dbb9b956ba35468bf8c95833127d8
KEK= 61b740fb8306178bec01416ff8ab266c2a55df4ec9fa2acb29160bf52e41ae54

T (528 B) =
7fa82dae5a4186e783884ed4fcbdfa24901ac6c4ea966e481851c4d3ceb8f350d165194b56e4e665e2385a0eab237fae0ee5f288e411f96a8301de69ec1b38853aa8e9a04b3e25692458e0843bb19953d8a12d5ba1d4f41ca533017425e0c926e70dff84a61d60765c56d41c29c437630fe0f5ae3fee531dc3c45189cc685a1bc335043bb73260c1f4d6cb75bc136c0fdcb147c137751873170c837b488ffe768c0a1c63e939bb8aa8650c408da5a58ada28a459cf91598aaef8bc818dd7c9e5a067308674b678a7efdee8c6802e8ba92158905cda68bdad8d127cce4382ae70dcbb74d7d087034e840b484c5f0be0b12eb4c82e9918fa2516f174e3d92f6c229dc2ab0446034fc4a65a9ef5cacc766688b4900df03927033477fc05fbabef3cc39e2caa8b314710e94c39da0221f86a7863d6925d2d56768d8fa5664ab1d772f8c15366e4f8ac496d0cd1086125186755c893717a79606192857b4adf9ce754a854af2dce12201182e30dcbded3121498d702e4f8479aa13ef3309cf951cd4e36c7889d457ef0b0c47b9903642c2b6e9564b2ccdc39132e809444407949186ab6d0dcb445274bda05f7accd434cfb415ff0e27742af6c3a2ba46b743d75727103e062a72e87c9b8738d364b30d03997b2d4deb64d1f9ec46a5c3b49e61581e9752b8315b8b2df1f4c4e1509b6f06c33ef80a523515128abde2d7d7d0ea0b54c6c6fb7517e65520371208de0b44095c4
```

### 3.3 对照结果

| 值 | 独立复算 ↔ vectors-t1.json | ↔ t1_selftest.go 硬编码 | 结果 |
|---|---|---|---|
| T1 KCTX2 / header_template | 逐字节相等（134 B） | `t1KatHeader` 构造一致 | 一致 |
| T1 P0 / T / P1 / A / KEK | 全部相等（T 528 B） | P0/P1/A/KEK 四个字面量相等 | 一致 |
| T1X KCTX2 / header_template | 逐字节相等（134 B） | `t1KatHeader(3)` | 一致 |
| T1X P0 / T / P1 / A / KEK | 全部相等（T 528 B） | P0/P1/A/KEK 四个字面量相等 | 一致 |
| T1 vs T1X | P0、T、P1、A、KEK 全部不同 | 同左 | 域分离成立 |
| T1/T1X ROM vs A1 ROM | 不同 | — | 一致 |

- 两个向量均以**新的独立状态**（重算 ROM、重新分配 Argon2 内存）再次推导，结果相同（确定性）。
- `t1_format_test.go` 还读取 `vectors-t1.json` 的 `t_hex` 并与 `deriveT1KDF` 的 T 比较；`t1_selftest.go` 本身只硬编码 P0/P1/A/KEK（未含 T 字面量）。本次独立脚本把 T 也逐字节核对了。
- KDF 参数范围/默认值（m/t/p/rom、Limits、fast/balanced/paranoid）在 T1 实现中复用 A1 的 `Params`/`validateParams`/`checkLimits`；SPEC-T1 明确它们与 A1 相同，因此沿用上轮 A1 复核的静态结论，本次未重复逐常量核对（`t1_format.go` 中固定字段值已核对）。

---

## 4. Header / KCTX2 / 标签 / 固定字段

- 按 SPEC-T1 §2 偏移表独立拼接的 134 字节模板与 `vectors-t1.json` 的 `header_template_hex` **逐字节相等**（两向量都是）。
- 固定字段：magic `ARGSEAL2`；version=2；suite=2/3；kdf_id=2；flags=0；payload_kind=1；transform_id=0/1（与 suite 对应）；header_len=134；chunk_size=1,048,576；m=64、t=1、p=1、reserved1=0、rom_rounds=8；salt=00..0f；nonce_prefix=10..1f；模板中 wrapped_dek[70:118] 与 header_tag[118:134] 全零。
- `KCTX2 = header[0:54]`（54 B）与两向量的 `kctx_hex` 一致。
- `t1_format.go` 的 11 个 `t1Label*` 与 SPEC-T1 §3 的标签逐字节一致（含结尾 NUL）：`L2_PRE/KF/ROM/RSEL/RMIX/KEK/WRAP/HEADER/CHUNK/FOOTER/EOF`。
- **`L2_EOF = "ARGSEAL2/eof/v1\0"`：可见 15 字节 + NUL = 恰好 16 字节**。`t1_stream.go` 中 `copy(plain[0:16], t1LabelEOF)`、Footer 明文 `L2_EOF(16) || BE64(n) || BE64(total)`（32 B），以及 `t1MaxRecordBodyLen = ChunkSize + 24` 等与 SPEC 一致。
- 常量核对：`T1Version=2, T1Suite=2, T1XSuite=3, T1KDF=2, T1HeaderSize=134, T1TransformNone=0, T1TransformT64=1, T1FrameVersion=1`。
- 复核中曾按“T1/T1X 各有独立 ROM”的假设写检查，实测二者 ROM 相同；重读 SPEC-T1 后确认只有一个 `L2_ROM` 标签，**共享 ROM 是规范行为**，不是实现偏差。域分离由 KCTX2 中的 suite（偏移 10）与 transform（偏移 17）完成——两向量的 KCTX2 正是因此不同，P0/T/P1/A/KEK 也全部不同。

---

## 5. T64-1 独立复核（纯 Python）

### 5.1 基础代数

| 检查 | 独立结果 | 期望 | 结果 |
|---|---|---|---|
| `0x57 · 0x83` | `0xC1`（两操作数交换也相同） | `0xC1` | 一致 |
| `0x53^-1` | `0xCA` | `0xCA` | 一致 |
| `xtime(0x57)` | `0xAE` | `0xAE` | 一致 |
| 任意非零 a 的 a·a⁻¹ | 全部为 1 | 1 | 一致 |
| `S(0x00), S(0x53), S(0xFF)` | `0x63, 0xED, 0x16` | 同左 | 一致 |
| `S⁻¹(S(x))` / `S(S⁻¹(x))` | 对全部 256 字节为 x | x | 一致 |
| Go `t64TensorSBox` / `t64TensorInvSBox` | 与独立按域定义算出的表逐字节相同（各 256 B） | 相同 | 一致 |
| `M·M⁻¹` 与 `M⁻¹·M` | `I_4` | `I_4` | 一致 |
| `M·(DB,13,53,45)` | `(8E,4D,A1,BC)` | 同左 | 一致 |
| `M⁻¹·(8E,4D,A1,BC)` | `(DB,13,53,45)` | 同左 | 一致 |
| `Λ⁻¹(Λ(X))` 及反向，32 个随机 64 B 状态 | 恒等 | 恒等 | 一致 |
| `π_r` 为双射、`π_r⁻¹(π_r(n))` 与反向（r=0..15，n=0..63） | 全部成立 | 成立 | 一致 |

S-box 是先求 GF(2^8) 逆元再按 `u ⊕ rotl8(u,1..4) ⊕ 0x63` 从定义生成，不是抄 Go 数组；Go 表只作被检对象。

### 5.2 KAT（设计 §3.9 / `t1_tensor_test.go`）

输入：`DEK = 000102...1f`；`H = SHA-256(ASCII("ArgoSeal-T1 design KAT header"))`；`P = 0003 0001 0010 0001`。

```
H        = 9cf6168c2a17c44b7a3342596ea9cda2d16e3c36bed7e87e8bdcc83d458c5834
TK       = e6739bae8cf55c5af48836858f612fd20ad13aecff83875d72b583b891bf964a
C[0:16]  = 03732ab9ebef8cda6c60af6b972fb0bb
K_pre    = 9d5f8b1f5973020dda4a1230f6e1623023fed133c6ac565d37a37fe957654861d9cba392d08a69b0b187cd72c7334710b4efa7e5597f1d5ccf170e55e847f81b
K_post   = 551b474ea5761e2794db0c16e44b7a790d53fb3d7aa2cb4cf641c64d51075dfa69db8731c9d3ebf1c77fc8abab4bece2ee0cf7dc89ef8fdc5c869ac61a74471c

输入  00..3f = 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f
T64 输出     = deb205865d746823c6f3c41d206d04975e3c95680e9ebc7186f2b21b7432620919ee18bab624d350934018dc8601102691dfe9e1e184c7e0651bf6a65e933842
```

- 独立计算与设计 §3.9、`t1_tensor_test.go` 的 `t64tKATHeaderHash` / `t64tKATTK` / `t64tKATConstants` / `t64tKATOutput` 全部一致（测试中的输出由相邻两个字面量拼接）。
- `T64⁻¹(KAT 输出)` 还原出 `00..3f`。
- `t1_tensor.go` 的 `t64TensorParams` 字节为 `0003000100100001`（suite=3, transform=1, R=16, profile=1）；三个 T64 标签含结尾 NUL，与 SPEC 一致；`t64TensorRounds=16`、`t64TensorBlockSize=64`。
- OKM 为 18×64=1152 B：`K_pre=OKM[0:64]`、`K_r=OKM[(r+1)64:(r+2)64]`、`K_post=OKM[17·64:18·64]`；`t1_tensor.go` 把 `K_r ⊕ C_r` 折叠进 roundKey，独立脚本逐轮核对了这一折叠。
- C 由 `SHAKE256(L2_T64_CONST || BE16(16) || BE16(1))` 一次取 1024 B；`C_1` 即同一条 SHAKE 流的下一 64 字节（已核对）。

### 5.3 正逆与尾部

- 对长度 0..200 的随机帧：`frame_inverse(frame_forward(x)) == x`，长度不变，最后 `len mod 64` 字节保持原样，每个完整 64 字节块独立变换（等价于对每块单独调用 T64）。
- 边界长度 0、1、63、64、65、127、128、129、200 均往返成功；空帧保持空；全零/全一 64 字节块按完整块变换。
- 独立实现只使用“正向 = X^K_pre → 16 轮 [S^64 → Λ → π_r → X^K_r^C_r] → X^K_post；逆向严格相反”；与 SPEC §5.2 顺序一致。

---

## 6. Frame 格式 / 记录长度

SPEC-T1 §4 与代码静态核对：

| 项 | SPEC | 代码/实测 | 结果 |
|---|---|---|---|
| Frame 头 | `version(1)||codec(1)||flags(1)||reserved(1)||decoded_len(u32 BE)` = 8 B | `t1FrameHeader` 写 `f[0]=1, f[1]=codec, f[2]=f[3]=0, BE32(decoded_len)`；`t1FrameHeaderSize=8` | 一致 |
| encoded_len | `body_len - 24`，1..1,048,576 | `encodedLen := int(bodyLen) - 24`；范围检查 | 一致 |
| Frame 长度 | `len(Frame) = 8 + encoded_len` | 解码器检查 `len(frame) != t1FrameHeaderSize+encodedLen` | 一致 |
| body_len | `encoded_len + 24 = len(Frame)+16`，25..1,048,600 | `bodyLen := uint32(encodedLen + 24)`；读端 `bodyLen < 25 || bodyLen > t1MaxRecordBodyLen`，`t1MaxRecordBodyLen = ChunkSize + 24 = 1048600` | 一致 |
| 最大 Frame | 8+1,048,576 = 1,048,584 | `t1MaxEncodedFrameLen = t1FrameHeaderSize + ChunkSize` | 一致 |
| Footer | 记录 8+48 = 56 B；body_len=48 | `recordHeader(recordTypeFooter, 32+tagSize)`；读端 `bodyLen != 32+tagSize` | 一致 |
| 空归档 | 134+56 = 190 B | 实测 190 B | 一致 |
| raw | encoded_len == decoded_len | 解码器检查并拒绝不等 | 一致 |
| DEFLATE/zstd | 仅当 `encoded_len < decoded_len` | 两处 `encodedLen >= decodedLen` 拒绝 | 一致 |
| decoded_len | 1..1,048,576 | `decodedLen < 1 || decodedLen > ChunkSize` 拒绝 | 一致 |

长度通式（实测均成立）：

```
archive_len = 134 + 56 + Σ_data_records (8 + body_len)
            = 190 + Σ (32 + encoded_len)          # body_len = encoded_len + 24
```

### 6.1 可选端到端归档认证（全部 RESULT: PASS）

用 `gen_t1_archive.go` 让生产 `T1Seal`/`T1XSeal` 以 m=64 KiB,t=1,p=1,rom=8 生成；明文为可压的 `A..G` 周期串。`verify_t1_archive.py` 独立完成：Header 固定字段 → KDF → wrapped_dek → header_tag → 逐条数据 AEAD → （T1X）T64 逆 → Frame 解析 → raw/DEFLATE/zstd 解码 → Footer/EOF/计数 → 无尾随字节 → 长度公式。**六个归档全部通过：**

| 案例 | suite / transform | 选择的 codec | 明文长度 | 归档长度（B） | 记录（codec: decoded/encoded/body_len） |
|---|---|---:|---:|---:|---|
| T1 空 | 2 / 0 | — | 0 | 190 | 无（Footer n=0,total=0） |
| T1 raw | 2 / 0 | 0 | 2,097,275 | 2,097,561 | 2 条满块 (0:1048576/1048576/1048600) + 短块 (0:123/123/147) |
| T1 deflate | 2 / 0 | 1 | 2,097,275 | 3,405 | 2 条 (1:1048576/1552/1576) + 短块 (1:123/15/39) |
| T1 zstd | 2 / 0 | 2 | 2,097,275 | 546 | 2 条 (2:1048576/116/140) + 短块 (2:123/28/52) |
| T1X raw | 3 / 1 | 0 | 1,000 | 1,222 | 1 条 (0:1000/1000/1024) |
| T1X deflate | 3 / 1 | 1 | 2,097,275 | 3,405 | 2 条 (1:1048576/1552/1576) + 短块 (1:123/15/39) |

- T1X 的 deflate 归档与 T1 deflate 归档长度相同（T64 不改变长度）；T1X raw 归档的 Frame 长 1008 B = 15 个完整 64 字节块 + 48 字节尾部，独立 T64 逆变换后 Frame 头（codec=0, decoded_len=1000）合法。
- Footer 明文：空归档为 `4152475345414c322f656f662f76310000000000000000000000000000000000`（`L2_EOF(16)||n=0||total=0`）；三个 2,097,275 B 明文案例为 `4152475345414c322f656f662f7631000000000000000003000000000020007b`（n=3, total=0x20007b）；T1X raw 为 `...0100000000000003e8`（n=1, total=1000）。全部 tag 通过。
- 各归档的随机域/密钥（每归档随机 salt，故仅对应本次运行；生成文件已删除）：

| 案例 | 独立 KEK | 独立解包 DEK | H=SHA-256(Header) | T1X T64 TK |
|---|---|---|---|---|
| T1 空 | `9f1976cb4023153ea065bb568bbe72f370a2bb66bb3533378a67f1d6606a6211` | `2b28b27fc0fe8ef32ab4e505b3b537ff97d71a2bc7e0c005483bca48f17956ac` | `5ca6133b65e84761ee0ec61a08ac58700cc3de548514dd46f92ac5e6186f25a4` | — |
| T1 raw | `4cd79a324753f43347050a6bfbdab2b28d56c324d804b736b2bb2306e417d828` | `d17ba1ff9534db267c777b897b8ce9c5d0a179a7444bc645dd227988e7588615` | `d865c283f932828941a9b724af656dede524c63ccb68e670d77d402e2d1fe5a6` | — |
| T1 deflate | `6a7b56c2eabce795b5e1eb1482534de1e0f6fc6fbdea259815a345ea54e02117` | `7aeddaa65e6c012ea9e3547be73ac04379c07d0d5c43e62b87ecef1b5321ac0e` | `39ed92f3505fc002afd15b1c41a98eae5b34cbe0fa1f3c35e20765a83f2a812e` | — |
| T1 zstd | `bad3167cda7923aad78a182dcfd2e53114ac39905450f205cbac02ae157fcdba` | `5c90fb02f7bcc1754c1b1189143fd7142984dd4c4b366054f5da7da02a5c2cb8` | `00525d843a164b7784a87e43008f7e01ffdac760a55cee0bc654283200a4b4a2` | — |
| T1X raw | `f67310352097ad636ea4a2d44d44d7365c4ef7e654c2dd96c3aeb0b6931cfaa2` | `d4f663da3a34b3858bbcea676065994d0beaae6a8a0b455f09ded0a0a800725a` | `deed72451ce2b024bac3ea13727354f31c6aef038f6f2d5fdf248cbae0dea52d` | `8134cbbf7a385fefd368318d5791ea19b4ace9f97942b2252ae32df82ee8b389` |
| T1X deflate | `24ca4d2a30759db9a89998619aa439c21dae31da5b5f35e248c903ed45438a17` | `a0efb1444b27ad1358cce441a6905ec0eaf0546d148d1c35d08c658999a80c24` | `7911e1c2b62bfda7e5b2d251a2b36b85c9a1c63c9f87b8cf488a26530a373f01` | `f2c4a0b567edc8977bbbe53beb30355e5255b67bd9c262c0520e2d4e149541d4` |

  例如 T1 raw 的 KCTX 为 `4152475345414c32000200020002000001000000008600100000000000400000000101000008ac3ceba8cbfa4d54429d85d9644f5554`；T1X raw 的 KCTX 为 `4152475345414c320002000300020000010000000086001000000000004000000001010000089b2787e4eba2155182948b64aec0cba7`（其余归档的 KCTX 在随机 salt 段不同）。

- zstd 解码使用了系统 `zstd.exe`（`zstd -d -c -q`）；原始载荷先检查 zstd magic、`encoded_len<decoded_len`，解出长度必须等于 `decoded_len`。**本次未独立验证 zstd 对尾随垃圾/第二 frame 的严格拒绝**（只验证了正常归档）。DEFLATE 用 Python `zlib.decompressobj(-15)` 并检查 eof、无未消费/尾随字节。
- 未把 T1X 的 T64 输出与 Go 的 `forwardFrame` 直接逐字节比较；比较的是**逆变换**：独立 TK + 独立 T64⁻¹ 能把生产 T1X 归档的 AEAD 明文还原为合法 Frame 并解出原明文，这同时验证了 Go 正向 T64/TK 派生与独立实现一致。

---

## 7. 版本与 selftest

实际输出：

```
$ argoseal.exe --version
argoseal 2.0.0

$ argoseal.exe selftest
argoseal selftest: 通过（A1 KAT/往返/篡改；T1/T1X KDF KAT、压缩严格解码、T64 往返与篡改）
# 退出码 0
```

`--help` 文本含 `cseal/copen/cpack/cunpack`、`xseal/xopen/xpack/xunpack --experimental` 及 T1X “未验证的实验性张量层”警告（仅查看，未做 CLI 行为测试矩阵）。

---

## 8. 发现的问题 / 非阻断观察

**未发现数值、结构或公式不一致。**

1. **T1 与 T1X 共用同一张公开 ROM**（同一个 `L2_ROM` 标签、`t1_kdf.go` 中同一 `t1ROMOnce`）。这是 SPEC-T1 的字面设计；域分离由 KCTX2 中 suite/transform 差异实现。若有人从“各自 4 MiB”误读为 T1、T1X 各有不同 ROM，应以 SPEC 标签表为准：只有 A1 与 T1/T1X 的表不同。
2. `docs/vectors-t1.json` 的描述称各值硬编码在 `t1_selftest.go`；实际 `t1_selftest.go` 只硬编码 P0/P1/A/KEK，**T（`t_hex`）不在其中**（`t1_format_test.go` 另行逐字节检查 T）。非协议问题，仅描述略宽。
3. T64 KAT 字面量在 `t1_tensor_test.go`，不在 `t1_selftest.go`；`t1_selftest.go` 做的是 T64 正逆/尾部往返检查。设计 §3.9 本身已声明其向量来自临时 Python 参考、需第二套实现独立复算；本次独立实现已完成该复算。
4. 为生成可选归档，`go run` 需要 `github.com/klauspost/compress v1.17.9`，任务给的只读模块缓存中缺失；本次下载到工作区自选 `GOMODCACHE` 后成功（仅用于生成归档，不影响 KAT 结论）。相关缓存已清理。
5. 任务要求 Python 3.9，实际环境为 3.12.14；脚本按 3.9 兼容子集编写但未在 3.9 实跑。

---

## 9. 未覆盖的假设与限制

- 未对 T64-1 做任何密码分析、差分/线性/积分/侧信道评估；仅验证**算术一致、可逆性、双射性与尾部不变**。T1X 仍按 SPEC 标为实验性，本次通过不改变其安全声明。
- T64 的随机往返只覆盖长度 0..200 的模式与少量边界样例；KAT 只覆盖一组 (DEK,H)。未测试跨归档密钥、特殊 DEK/H、性能等。
- 纯 Python Argon2id 只跑过 RFC 9106 的 d/i/id 向量和 KAT 的 m=64 KiB/t=1/p=1；大 m、多 lane、t>3 等生产参数未在纯 Python 中实测（生产路径仍是 `x/crypto/argon2`）。
- 未重跑 Go 大测试套件；Frame 长度/字段主要来自 SPEC 与源码静态核对，运行时合法性由 6 个**正常**归档的独立认证补充。未对恶意 Frame、截断、尾随、未知 codec、`MaxOutputBytes`、错误分类、CLI `cseal/copen/xseal/xopen` 参数门控、tar/pack/unpack、staging 等做系统测试（属其他评审范围）。
- zstd 严格解码的负例未独立验证；只验证了正常 zstd 归档可由系统 `zstd.exe` 解出且长度正确。DEFLATE 的严格消费对正常归档成立（eof、无尾随/未消费），未测负例。
- 可选的 6 个归档用 `T1Seal`/`T1XSeal` 显式 KAT 成本参数生成，不是 CLI `cseal`/`xseal` 的默认 `balanced` 档；上述归档也没有经过 `cpack/xpack`。
- 未重新独立实现 SHA-256/SHA-512/SHAKE256/HMAC/HKDF/BLAKE2b 底层；依赖 CPython 标准库与上轮已验证的纯 Python Argon2/XChaCha。本次未再对 XChaCha 做第二份独立实现（复用上轮已对 draft A.3.1 自检的 `review/verify_archive.py`）。
- 本次结论不构成 T1/T1X 的安全性证明、外部审计或“无漏洞”声明。

---

## 10. 复现清单与最终状态

| 文件 | 用途 |
|---|---|
| `review/t1verify/verify_t1_kat.py` | 运行 `python ...` 只读向量/源码；退出 0，83 PASS；无网络。 |
| `review/t1verify/verify_t64.py` | 运行 `python ...`；退出 0，39 PASS；无网络。 |
| `review/t1verify/verify_t1_archive.py` | 认证 `gen_t1_archive.go` 生成的归档；依赖 `verify_t1_kat.py`、`verify_t64.py`、`../verify_archive.py`（XChaCha）；zstd 需要 PATH 中有 `zstd`。 |
| `review/t1verify/gen_t1_archive.go` | 生产 `T1Seal`/`T1XSeal` + KAT 成本参数生成复核归档；`go run ./review/t1verify/gen_t1_archive.go OUT SUITE CODEC SIZE`。 |

最终状态：**T1/T1X KDF KAT、Header/KCTX2/标签（L2_EOF=16 B）、T64 代数/KAT/正逆、Frame 长度公式、`selftest` 与可选端到端归档认证全部通过；未发现需要改动代码或向量才能解释的不一致。**
