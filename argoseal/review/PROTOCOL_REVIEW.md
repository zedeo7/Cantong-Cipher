# ArgoSeal-A1 协议 / KAT 独立复核报告

复核角色：独立协议与测试向量复核子智能体（未参与 ArgoSeal 实现）。
复核对象：`argoseal/docs/SPEC.md`（v1.0，冻结版）、`argoseal/docs/vectors.json`、`argoseal/kat.go`、`kdf.go`、`format.go`、`stream.go`、`selftest.go` 及相关测试。
只读边界：本复核未修改生产代码、SPEC、`docs/vectors.json` 或他人的文件；只新增了 `argoseal/review/` 下的本报告与我自己的验证脚本（以及已清理的临时文件）。

## 0. 结论

**未发现 KAT 数值、Header 布局、KDF 参数表、标签/EOF 长度或文档长度公式方面的不一致。**
按 SPEC 从零用 Python 标准库实现的 `P0 → ROM → T → P1 → Argon2id → HKDF` 推导，逐字节复现了 `docs/vectors.json` 与 `kat.go` 中的全部硬编码输出；纯 Python Argon2 另外通过 RFC 9106 的 Argon2d/i/id 测试向量自证。`dist/argoseal.exe selftest` 返回 0。可选的端到端检查中，我用独立纯 Python 的 KDF 与 XChaCha20-Poly1305 成功认证了生产代码实际生成的两个归档（Header 标签、封装 DEK、全部数据记录、Footer、EOF 计数、无尾随字节）。

唯一与任务描述相关的缺口：**复核时 `argoseal/` 下不存在 `records.json`**（全工作区搜索也没有，排除了 `gocache-tmp`），因此无法与它直接对照；长度公式改为对照 SPEC 5.1、`format.go` 常量和 `stream_test.go` 断言。另有少量非协议性的观察见 §9。

---

## 1. 复核范围与方法（独立性说明）

| 项 | 说明 |
|---|---|
| KDF 预哈希、ROM、选块 T、混入 P1、HKDF | 仅依据 SPEC §4.2–4.4 的文字与公式，用 Python 3 标准库（`hashlib`/`hmac`/`struct`）重新实现，不调用 Go 实现，也不复用其代码逻辑。 |
| Argon2id | **纯 Python** 从 RFC 9106 实现（含 H′、G/BlaMka 压缩、数据无关地址生成、Argon2id 的 pass 0 前两 slice 数据无关寻址、v=0x13），不是简单调用 `x/crypto`。同时实现了 d/i 变体，仅用于对照 RFC 9106 §5.1–5.3 的三组标准向量来自证实现正确性。 |
| XChaCha20-Poly1305（可选） | 纯 Python 实现 HChaCha20、ChaCha20、Poly1305、AEAD，先用 `draft-irtf-cfrg-xchacha-03` 附录 A.3.1 向量自证，再用于认证生产归档。 |
| 未独立重写的原语 | SHA-256/512、SHAKE256、HMAC、HKDF 的底层、BLAKE2b 依赖 Python 标准库；这些标准库原语由 CPython/OpenSSL 提供，并由 RFC 9106、XChaCha 草稿及 ArgoSeal KAT 间接交叉验证。 |
| 运行环境 | 实际解释器是任务提供的 **Python 3.12.14**（未找到 Python 3.9 解释器）。脚本刻意只使用 Python 3.9 已有的标准库 API 与语法（无 `match`、无 `X | Y` 类型标注等），但**未在真正的 3.9 上执行过**。 |
| 辅助核对 | 调试阶段曾临时用 PyPI 的 `argon2pure 1.3` 作为 Argon2 中间块对照工具；它已被删除，最终交付脚本不导入它。它同样复现了 RFC 9106 向量与 KAT 的 A 值。最终结论来自本脚本自带的纯 Python 实现及其 RFC 自检。 |
| 未运行 | 按要求未重跑 Go 大测试套件；只运行了 `argoseal.exe selftest` 与自写脚本。 |

交付脚本：

- `argoseal/review/verify_kat.py` —— KAT、Header/KCTX、标签、参数/默认值、长度公式的独立复算与静态核对（最终输出 `all Go-independent checks passed`，共 109 行 `PASS`，退出码 0）。
- `argoseal/review/verify_archive.py` —— 可选的端到端认证脚本（不参与 KAT 判定）。
- `argoseal/review/gen_archive.go` —— 可选的复核辅助程序：用生产库的导出的 `Seal` 和 KAT 成本参数（m=64 KiB, t=1, p=1, rom_rounds=8）生成供 `verify_archive.py` 认证的归档；属复核脚本，不是生产代码。

---

## 2. 实际运行的命令

```powershell
# 工作目录：...\请假侠
$py = 'C:\Users\Administrator\.dsh\dsh-runtimes\dsh-primary-runtime\dependencies\python\python.exe'

# 1) KAT / Header / 参数 / 长度公式的独立复算
& $py argoseal\review\verify_kat.py
#    -> 退出码 0；最后一行 "all Go-independent checks passed"；109 个 PASS

# 2) 产物 selftest
& .\argoseal\dist\argoseal.exe selftest
#    -> "argoseal selftest: 通过（KAT、空/短/跨块往返、Header/数据/Footer 篡改、错误口令、缺失 keyfile）"
#    -> 退出码 0
& .\argoseal\dist\argoseal.exe --version
#    -> "argoseal 1.0.0"

# 3) 可选的端到端认证：先用生产库 Seal 生成归档（只在 review 下写临时归档）
$go = 'C:\Users\Administrator\AppData\Local\Temp\dsh-pH6O6H\argoseal-toolchain\go\bin\go.exe'
$env:GOMODCACHE = 'C:\Users\Administrator\AppData\Local\Temp\dsh-pH6O6H\argoseal-toolchain\gomodcache'
$env:GOCACHE   = '...\请假侠\argoseal\review\_gocache'   # 自选工作区缓存
$env:GOPROXY   = 'off'
$env:GOFLAGS   = '-mod=mod'
# 在 argoseal 目录下：
& $go run ./review/gen_archive.go .\review\_archive_empty.aseal 0
& $go run ./review/gen_archive.go .\review\_archive_big.aseal 2097275
# 在 ...\请假侠 下：
& $py argoseal\review\verify_archive.py argoseal\review\_archive_empty.aseal 0
& $py argoseal\review\verify_archive.py argoseal\review\_archive_big.aseal 2097275
#    两个归档均 RESULT: PASS
```

说明：

- 首次给 Go 设置 `GOCACHE` 到工具链自带缓存时遇到 `Access is denied`，改为工作区内自选缓存后 `go run` 成功；`GOROOT` 本身正常。
- `verify_archive.py` 生成的两个归档（随机 salt，因此不可跨次逐字节复现）在验证后已删除；用上面的 `gen_archive.go` 命令可重新生成并复验。
- 尝试 `pip install argon2-cffi`（仅为了调试对照）时因沙盒拒绝删除 pip 临时目录而失败，留下一个空的 `argoseal/review/_pip_tmp/` 目录树（无文件，无法删除）。它不是验证交付物，也不影响任何检查；见 §9。

---

## 3. KAT 独立复算结果

### 3.1 纯 Python Argon2 自证（先证明实现正确，再用于 KAT）

用 RFC 9106 §5.1–5.3 的公共参数（p=4, T=32, m=32 KiB, t=3, v=0x13；password=32×0x01，salt=16×0x02，secret=8×0x03，AD=12×0x04）计算：

| 变体 | 纯 Python 输出 tag（hex） | 与 RFC 9106 期望 |
|---|---|---|
| Argon2d | `512b391b6f1162975371d30919734294f868e3be3984f3c1a13a4db9fabe4acb` | 一致 |
| Argon2i | `c814d9d1dc7f37aa13f0d77f2494bda1c8de6b016dd388d29952a4c4672b6ce8` | 一致 |
| Argon2id | `0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659` | 一致 |

自检通过后才运行 KAT；KAT 的 Argon2id 直接复用同一纯 Python 函数。

### 3.2 独立算出的中间值（docs/vectors.json 的固定输入）

KAT 输入：password = `correct horse battery staple`（28 码点，UTF-8 即 NFC），keyfile = `ARGOSEAL1-test-keyfile`（22 字节），flagByte=1，salt=`00..0f`，nonce_prefix=`10..1f`，m=64 KiB, t=1, p=1, rom_rounds=8。

```
KCTX = 4152475345414c31000100010001000001000000008600100000000000400000000101000008000102030405060708090a0b0c0d0e0f

P0   = 02a5ffe03a3265a673a923c2a4940aceab03b1f62f3c1d760182398d0fea004e
       70005a74acea9ccf2b8b3480319d124805de2646d69da86fab55eadbdd9e8732  (64 B)

ROM  = SHAKE256("ARGSEAL1/public-rom/v1\0")[:4,194,304]
       SHAKE256(L_ROM)[:32] = 70dbf41905facfe4f1f5ad3c5ee25559f8cca9e59be4bf3f42308d21c8150fbd

sel_j 的 idx_j（8 个，按 j 顺序，均为 sel_j[0:2] 的大端值）：
       0x2249, 0x85e3, 0xd7ec, 0x28d9, 0xb02e, 0xb51e, 0x2ebc, 0xcb5e

T    = 22494cb042db428e76962fd30909cb463b811bae1ca6d44314040686d532955f
       347058afc57c29ae8333d1d0c63930ab9c2aa42b839aa466345ff514886fafaf
       776c85e32862893f40db9c23349a253ca42c7e09024602c3993939bce17a179d
       ff3baaf5960bc7299053bef7db6dedb9ea7d320dd5da0dc78ff59ebcad90e73c
       7329ec80d7ec403a5580ad40d610d1662f6e6daaee9a196347c3a2254157b09c
       152f8274120e5e612f8f668b78a6cc2d6ed39280eb88c5482529aee35808a608
       434d5f5669dd28d93b020a24c81145bacb5d4b45a5043169b2e1be6bb934131a
       25708b1abd0490f300522366d71a4c50f47ed49b54c627d7a29c5439dc7e647b
       9e69eecafb00a5a9b02eb8d68b942dbae0aa55fa30accc954a50b93ebe041fe6
       292ba8ffccebf44437a32eb978e9a5b270a1fe41438fee0458b6cd0422ad9c7c
       ccb4ac5e3997a2a363cbb51ede7720b9b803c9d4c0b099d7ecca949ea64110a5
       5b2d552ae0dae43441b05c63df24f207f286c8c4deb5e6ec8032498d401efdf
       26946ad026fdc7f5c9a842f572ebc4de50b265c565f4763fa74d48f1feef1904
       e9b720acbaa145bd9089dfa91799ad3dc2b92d3f57f14c3fc1a7b3e96d7d1cc5
       32b51ea82d5e7c967d08cc598bc76cb5eb7333fb51164aa7060bea94dd144ece
       8d22ed2ba081b1bd12e96d1394b6b5d49dbc71d1090ea77d0a8b75cf3fedcc8c
       b5ae4407d55dc58b5f2feea2e21e5bed9                                      (528 B = 66*8)

P1   = 83a13c227a4693f125b13027366777584e100b8927ef5d4c2ae516e99af71651
       74957b88b0ff0237acd8ebb404abb90d0603ebeef8e855701720e9b1e18efd55  (64 B)

A    = d5187a6e036c2170fe0679311c57bb62f67fe7bf862b2ab98e8e30c954e8df3e  (32 B)
KEK  = 355ffa1c562bfa16832bb627052779fd8bd198cea73087d338655ee70ea09b1c  (32 B)
```

（上面的 P0/P1/T 按报告排版折了行；脚本输出是连续的一行十六进制，逐字节比较的是未折断的值。）

### 3.3 与 vectors.json / kat.go 的对照

| 输出 | 独立复算 | `vectors.json` | `kat.go` 常量 | 结论 |
|---|---|---|---|---|
| KCTX（54 B） | 与 header[0:54] 一致 | `kctx_hex` | `katKCTXHex` | 一致 |
| P0（64 B） | 见上 | `outputs.p0_hex` | `katP0Hex` | 一致 |
| P1（64 B） | 见上 | `outputs.p1_hex` | `katP1Hex` | 一致 |
| A（32 B） | 见上 | `outputs.argon2_output_hex` | `katAHex` | 一致 |
| KEK（32 B） | 见上 | `outputs.kek_hex` | `katKEKHex` | 一致 |

- 同一输入在**新的独立状态**下再次推导（重新生成一份 SHAKE256 ROM、重新分配 Argon2 内存），P0/T/P1/A/KEK 完全相同 —— 确定性通过。
- `kat.go` 的密码、keyfile 字面量、`katHeader()` 的 salt/nonce 序列与向量输入一致；`selftest.go` 的 `selftestParams()` 为 `{MemoryKiB:64, Time:1, Threads:1, ROMRounds:8}` 且调用 `runKAT()`。
- `kat.go` 的 `runKAT()` 对 KCTX→P0→P1→A→KEK 逐项与硬编码常量比对；`SelfTest()` 先调用 `runKAT()`。

---

## 4. Header、KCTX、标签与 EOF 长度

用 SPEC §3 的偏移表从 `format` 字段独立拼出 134 字节 Header，与 `vectors.json` 的 `header_template_hex` **逐字节相等**（模板把 wrapped_dek[70:118] 与 header_tag[118:134] 置零，因为它们不是 KDF 输入）：

| 偏移 | 字段 | 值 / 检查 |
|---:|---|---|
| 0..8 | magic | `41 52 47 53 45 41 4C 31`（`ARGSEAL1`） |
| 8..14 | version/suite_id/kdf_id | 均为 1（BE u16） |
| 14..16 | flags | 0 |
| 16 | payload_kind | 1 |
| 17 | reserved0 | 0 |
| 18..22 | header_len | 134 |
| 22..26 | chunk_size | 1,048,576 |
| 26..30 | memory_kib | 64 |
| 30..34 | time | 1 |
| 34 | threads | 1 |
| 35 | reserved1 | 0 |
| 36..38 | rom_rounds | 8（BE u16） |
| 38..54 | salt | `00 01 ... 0f` |
| 54..70 | nonce_prefix | `10 11 ... 1f` |
| 70..118 | wrapped_dek | 模板中全 0（32 B 密文 + 16 B tag） |
| 118..134 | header_tag | 模板中全 0（16 B） |
| `header[0:54]` | KCTX | 54 字节，等于 `vectors.json` 的 `kctx_hex`，也等于独立拼接前缀 |

- `format.go` 中全部 11 个 `label*` 字面量（含结尾 `\x00`）与 SPEC §2 表逐字节相同；`labelEOF = "ARGSEAL1/eof/v1\x00"` 长度 **16 字节**，与 SPEC §5.3 和 `stream.go` 的 `copy(plain[0:16], labelEOF)` 一致。
- `recordHeaderSize=8`、`tagSize=16`、`keySize=32`、`noncePrefixSize=16`、`nonceSize=24`；nonce 为 `nonce_prefix[16] || BE64(counter)`（`nonceFor`/`putBE64`）。
- 计数器：数据 `0`、DEK 包装 `2^62`、Footer `2^63`、Header 标签 `3*2^62`；`maxDataRecordCount=2^62`，与 SPEC §2/§3.1/§5.2 一致。
- `stream.go`：数据记录 `recordHeader(recordTypeData, L+16)`；Footer `recordHeader(recordTypeFooter, 32+16)` 且解析时检查 `bodyLen != 32+tagSize`（即必须 48）；Footer 明文是 `L_EOF(16) || BE64(n) || BE64(total)`（32 B）。Header 标签使用空明文 + `AAD_HEADER`，DEK 包装使用 `AAD_WRAP`，见 `NewDecryptReader` 的 `aead.Open` 调用与 `Seal` 侧实现；KAT 不涉及这些值，但端到端检查实际验证了它们（§8）。

---

## 5. KDF 参数范围、默认值与档位（SPEC §4.5 ↔ format.go）

从 `format.go` 源码常量静态解析并与 SPEC 表对照：

| 项 | SPEC | `format.go` | 结果 |
|---|---|---|---|
| m 硬范围 | `max(64, 8*p) .. 4,194,304` KiB | `lower := uint64(64); if v := 8*uint64(p.Threads); v > lower`；`hardMaxMemoryKiB = 4 << 20` | 一致 |
| t 硬范围 | 1..64 | `hardMaxTime = 64`，`p.Time < 1 || > hardMaxTime` | 一致 |
| p 硬范围 | 1..16 | `hardMaxThreads = 16`，`p.Threads < 1 || > 16` | 一致 |
| rom_rounds 硬范围 | 8..256 | `hardMinROMRounds = 8`，`hardMaxROMRounds = 256` | 一致 |
| 默认限额 | 2,097,152 KiB / 24 / 8 / 256 | `defaultMemoryKiB=2<<20`、`defaultTime=24`、`defaultThreads=8`、`defaultROMRounds=256`；`DefaultLimits()` 返回这四个 | 一致 |
| `fast` 档 | 64 MiB / 2 / 1 / 32 | 65536 / 2 / 1 / 32 | 一致，且在硬范围内 |
| `balanced`（默认） | 256 MiB / 3 / 2 / 64 | 262144 / 3 / 2 / 64；`DefaultParams()` 返回 balanced | 一致 |
| `paranoid` 档 | 1024 MiB / 4 / 4 / 128 | 1048576 / 4 / 4 / 128 | 一致 |

- `Limits.normalized()` 在调用者把限额放宽超过默认值时将其夹回默认值（`l.MaxX > d.MaxX → d.MaxX`），符合“只能收紧、不能放宽”。
- `checkLimits` 对 m/t/p/rom_rounds 超本地限额返回包裹 `ErrResourceLimit` 的错误；静态顺序检查 `NewDecryptReader` 为 `readHeader` → `checkLimits(h.Params, lim)` → … → `deriveKDF`，即先做 Header 硬校验/本地限额，再做 Argon2id 分配。
- 向量中的 KAT 参数 m=64, t=1, p=1, rom_rounds=8 均为格式硬范围的边界合法值（m 取下限 64，rom_rounds 取下限 8）。

---

## 6. 长度公式与测试一致性

SPEC §5.1 的编码公式按字节核对：

- Header 固定 **134** 字节；Footer 记录 = 8 字节记录头 + 48 字节 body（32 B 明文密文 + 16 B tag）= **56** 字节；Footer body_len = **48**。
- 每条数据记录 = 8 字节记录头 + L 字节密文 + 16 字节 tag → 相对明文的**记录开销为 24 字节**；`body_len = L+16 ∈ [17, 1,048,592]`（L∈[1, 1,048,576]），无零长度数据记录。
- 空归档 = 134 + (8+48) = **190** 字节；含 n 条数据记录、明文总长 N 的归档 = `134 + N + 24*n + 56`。
- 复核中实际测到：空归档 190 字节；3 条数据记录（1,048,576 + 1,048,576 + 123 字节）的归档 2,097,537 字节 = `134 + 2,097,275 + 3*24 + 56`。与公式完全一致。

`stream_test.go` / `format_test.go` 中的断言与公式一致，例如：

- `wantLen := HeaderSize + n + 56 + dataRecords*(recordHeaderSize+tagSize)`（Header 134 + 明文 n + Footer 56 + 每条记录 8+16）；
- 空/满块边界断言 `HeaderSize+recordHeaderSize+ChunkSize+tagSize`、Footer `sp.body != 48`；
- `format_test.go` 断言 `marshalHeader` 输出长度等于 `HeaderSize`（134）。

**`records.json` 缺失**：复核时 `argoseal/` 及整个工作区（排除 `gocache-tmp`）没有名为 `records.json` 的文件，只有 `docs/vectors.json`。因此任务中“与 records.json 一致”的对照无法执行；上述结论来自 SPEC 公式、`format.go` 常量与现有 Go 测试源码三者的相互一致性（以及 §8 的实测归档长度）。若后续补上 `records.json`，应以 §6 的公式为准再对照一次。

---

## 7. `argoseal.exe selftest`

实际输出（退出码 0）：

```
argoseal selftest: 通过（KAT、空/短/跨块往返、Header/数据/Footer 篡改、错误口令、缺失 keyfile）
```

`--version` 输出 `argoseal 1.0.0`。由源码可见 `SelfTest()` 先 `runKAT()`，再做空/1/17/2 MiB+777 字节往返、Header salt/tag、数据密文、Footer tag 篡改、错误口令、缺失 keyfile 等检查；本次只执行了该命令，未重跑 Go 大套件。

---

## 8. 附加：用独立 KDF + 独立 XChaCha20-Poly1305 认证真实归档（可选）

为把“同一实现算两次”的风险降到更低，除 KAT 外，我还让**生产库的 `Seal`** 用 KAT 成本参数实际生成两个归档，再用本复核自己的纯 Python KDF 与纯 Python XChaCha20-Poly1305 完成全部认证：

- `gen_archive.go` 调用 `argoseal.Seal(out, bytes.NewReader(plain), []byte("correct horse battery staple"), []byte("ARGOSEAL1-test-keyfile"), &SealOptions{Params: {64,1,1,8}})`；明文为 `byte((i*37+11)&0xff)` 模式。
- `verify_archive.py` 先以 `draft-irtf-cfrg-xchacha-03` A.3.1 向量自检：
  `XChaCha20-Poly1305 draft A.3.1 self-check: PASS`（包括 Poly1305 one-time key `7b191f80...f907d5`、密文与 tag `c0875924c1c7987947deafd8780acf49`）。
- 然后依次：解析 Header → 从 Header 的随机 salt/KCTX 独立推导 `P0,T,P1,A,KEK` → `wrapped_dek` 解包得 DEK（AAD_WRAP、counter 2^62）→ 校验 header_tag（空明文、AAD_HEADER、counter 3*2^62）→ 逐条数据记录校验（AAD_CHUNK 链、counter i、prevTag）→ Footer 校验（counter 2^63、L_EOF(16)、n、total_len、无尾随字节）。

两次运行均 `RESULT: PASS`。当次归档的随机值（归档已删除，重新生成会得到不同随机值）：

| | 空归档 | 2 MiB+123 字节归档 |
|---|---|---|
| 归档长度 | 190 B | 2,097,537 B |
| KCTX（含随机 salt） | `4152475345414c31000100010001000001000000008600100000000000400000000101000008e0ccd307187f4f0198089f55818b0554` | `4152475345414c31000100010001000001000000008600100000000000400000000101000008810757c9601d1bafb2d8ab5cbb8f0fdd` |
| 独立 KEK | `ad9fc902fd7c681b690234f5e16b74f61c532372db060a8274af64931d2583d4` | `4ecff9976f4842502d3a14d45cc6da1c34848348a8bfbfbe5140f8046bb6aee7` |
| 独立 Argon2id A | `8021688a729cea7e2c182815106f95b923bdeb18d4c2ce5fc450ed6318e8daec` | `ea01b3859ed3f1560de5cb3ae976cbaf99f811a6686689d0ca8d4c874113f0ba` |
| 独立解包所得 DEK | `986116c558e11b5ec9443ce7e481a84f019fe8f408b946ceafa5aec77ac79626` | `90ad9f661b40e396a56abfc8edc77c8a65cc85fd213e6a25cb0b501ce667ebb8` |
| H=SHA-256(header[0:134]) | `61e39a30dd392d4aa3e63d944ff5caa2828fa6cbc3d3599f8d24c47a061de256` | `b58fb19be038958cdfc0f4ab55b23d10e5e3199485670d5c430440cd5e2d1fa5` |
| 数据记录 | 无 | 3 条：L=1,048,576（body_len 1,048,592）；L=1,048,576；L=123（body_len 139），逐条 tag OK |
| Footer 明文（32 B） | `4152475345414c312f656f662f76310000000000000000000000000000000000`（n=0, total=0） | `4152475345414c312f656f662f7631000000000000000003000000000020007b`（n=3, total=2,097,275） |

结论：生产 `Seal` 的 Header/KCTX 用法、KEK 推导、DEK 包装、Header 标签、数据记录链、Footer 标签与 EOF 检查，都能被**独立实现**的 KDF 与 AEAD 正确验证；记录开销 24 B、Footer 48 B body、空归档 190 B 的公式也在实测归档上成立。

---

## 9. 发现的问题 / 观察

未发现会阻碍冻结协议的数值或结构不一致（KAT、Header、标签、参数、长度公式全部通过）。以下是非阻断性观察：

1. **`records.json` 不存在**（见 §6）。无法完成针对它的直接对照；建议确认该文件是否是预期交付物、是否在其他分支/目录尚未生成。
2. `docs/vectors.json` 的 `description` 称输出“hard-coded identically in kat.go, selftest.go and the Go tests”。实际 `selftest.go` 本身不含这些十六进制字面量，它调用 `kat.go` 的 `runKAT()`；这不影响 KAT 判定，只是描述文字略不精确。
3. 任务指定 Python 3.9，但提供并实际使用的是 Python 3.12.14；脚本使用 3.9 兼容的标准库子集，但未在 3.9 上实测（见 §1）。
4. `argoseal/review/_pip_tmp/` 是调试 `argon2-cffi` 时 pip 留下的空临时目录树（沙盒不允许删除，其中无文件）；不属于交付脚本，可忽略或由有权限的环境清理。
5. `verify_kat.py` 对 Go 源码的检查是**源码静态断言**（正则解析常量/顺序/字面量），不是 Go 单元测试；运行时行为部分由 `selftest` 与 §8 的端到端归档补足。`argoseal.exe selftest` 只表明该二进制自检通过，不代表外部密码学审计。

---

## 10. 未覆盖的假设与限制（明确不做过度声明）

- 未重写 SHA-256/SHA-512/SHAKE256/HMAC/HKDF/BLAKE2b 的底层；依赖 CPython `hashlib`/`hmac`（OpenSSL）作为标准原语实现。对这些原语的正确性只做了常规向量/交叉验证，未做形式化验证。
- 纯 Python Argon2 的输入覆盖为：RFC 9106 的 d/i/id（p=4, m=32 KiB, t=3）与 KAT 的 id（p=1, m=64 KiB, t=1）；没有系统测试 p>4、t>3、m 非 4p 倍数取整、极大 m、超大 tag 长度等生产边界。生产路径的 Argon2 仍是 `x/crypto/argon2`，本次结论是“KAT 的输出与独立 RFC 实现一致”，而不是对 `x/crypto` 代码的审计。
- 未对完整安全属性（口令强度、侧信道、内存清零、GC 拷贝、DoS、Header 解析的所有恶意输入路径、CLI 错误分类、tar/pack/unpack 安全规则、staging/原子性、限额运行时执行）做系统测试；这些是其他评审的范围。本报告只对协议公式、KAT、固定布局、参数表、长度公式和上述 selftest/端到端归档负责。
- 端到端归档验证用的是 `Seal` 与显式 KAT 成本参数，不是 CLI `seal` 的默认 `balanced` 档；未验证 CLI 交互、口令文件、profile 解析等 CLI 行为。
- 本复核不构成对 ArgoSeal-A1 的安全性证明或“无漏洞”声明；按 SPEC 自身的表述，它只是一个把标准原语组合起来的设计，仍需外部密码学评审。
- 随机 salt 的归档是不可重复生成的，所以 §8 的十六进制只对应那一次运行；检查本身可复现（重新生成应再次 `RESULT: PASS`，但随机字段会不同）。

---

## 11. 复现清单

| 文件 | 作用 |
|---|---|
| `review/verify_kat.py` | 运行 `python review/verify_kat.py`（在 `argoseal` 目录或任意目录用绝对路径），只读 `docs/SPEC.md` 相关文件、`docs/vectors.json`、`kat.go`、`format.go`、`kdf.go`、`stream.go`、`selftest.go`、`stream_test.go`、`format_test.go`；退出 0。不需要网络。 |
| `review/verify_archive.py` | 先运行 `gen_archive.go` 生成归档，再 `python review/verify_archive.py <archive> [expected_len]`；依赖同目录 `verify_kat.py`。 |
| `review/gen_archive.go` | 在 `argoseal` 目录：`go run ./review/gen_archive.go OUT SIZE`；使用生产 `argoseal.Seal` 与 `Params{MemoryKiB:64, Time:1, Threads:1, ROMRounds:8}`，只写 `OUT`。 |

最终状态：独立 KAT 复算、Header/KCTX/标签/EOF、参数默认值与档位、长度公式、`selftest` 均通过；**未发现需要改动 KAT 或生产代码才能解释的不一致**。
