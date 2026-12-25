# ArgoSeal A2（阶段 1）协议 / KAT 独立复核报告

复核角色：独立协议与测试向量复核子智能体（未参与 A2 实现）。
复核对象：`docs/SPEC-A2.md`（v3.0 rev.1，含 C20c 常量硬化）、`docs/vectors-a2.json`、`docs/vectors-a2-t64.json`、`a2_format.go`、`a2_vault.go`、`a2_stream.go`、`t64_2.go`、`t64_2_test.go`、`a2_vectors_test.go`、`review/t64lab/t64v2_ref.py`。
只读边界：未修改生产代码、SPEC、向量或他人的文件；只新增 `argoseal/review/A2_PROTOCOL_REVIEW.md` 与 `argoseal/review/a2verify/` 下自己的脚本（临时输出、缓存、归档已清理）。

## 0. 结论

**未发现 A2 Header/槽/KDF 向量或 T64-2 rev.1 KAT、常量、正逆方面的不一致。**

- 用独立纯 Python（标准库 + 我自己上轮的 XChaCha20-Poly1305）按 SPEC-A2 字节布局重算 `docs/vectors-a2.json` 的 HBIND、header_tag、H_full、每槽 K_slot / wrapped_ak、K_aead 及 A2-X 的 K_in/K_out，**两个向量（suite 4/5）全部逐字节一致**。
- 固定 X-Wing seed 的公钥与 hint：用 Go 1.27.5 + vendor 中 `filippo.io/mlkem768/xwing` 的 `xwing.NewKeyFromSeed` 生成公钥，两个 seed 的 1216 B 公钥 base64 与 hint 均与向量一致；hint 另用 Python 独立按 `SHA-256(label||pk)[0:16]` 复算一致。
- T64-2 rev.1：纯 Python 从零实现 C20、RC、C20c、Λ_tensor（MDS+σ）、P_T、EM、HKDF-SHA512，复现 `docs/vectors-a2-t64.json` 的 RC0/RC1、K_in/K_out、KAT 中间值/输出、4 个公开置换向量与固定点探针；`P_T(0)` **非零**，为 `696e15b8…afd45c`。
- 作为任务要求的交叉检查，运行了他人独立参考 `review/t64lab/t64v2_ref.py`：退出 0，其生成 JSON 与 `docs/vectors-a2-t64.json` **结构完全相等**。
- `dist/argoseal.exe --version` = `argoseal 3.0.0`；`selftest` 退出 0。

## 1. 独立性、方法与交付脚本

| 组件 | 本次做法 |
|---|---|
| A2 Header/槽/KDF | 仅按 SPEC-A2 §1–§3，用 Python 标准库（hashlib/hmac）重写 HBIND、header_tag、H_full、HKDF-SHA256/HKDF-SHA512、槽 KDF。XChaCha20-Poly1305 复用**我自己的**纯 Python 实现 `review/verify_archive.py`（上轮已通过 draft-irtf-cfrg-xchacha-03 A.3.1 自检）。不调用 Go 计算这些值。 |
| 固定 X-Wing seed→公钥/hint | 用 vendor 中 `filippo.io/mlkem768/xwing` 经 Go helper 做参考；hint 另由 Python 独立计算。**未**实现独立 X-Wing 封装/解封装；未验证向量里的 kem_ct（其本身是合成字节，非有效 X-Wing 密文）。 |
| T64-2 rev.1 | 仅按 SPEC-A2 §5 与向量字段，用 Python 从零实现 C20（20 轮公共置换、无常量/无 feed-forward）、C20 逆、SHAKE256 RC0/RC1、C20c/C20c⁻¹、Λ_tensor（MDS 三模态 + σ）、P_T/P_T⁻¹、EM、HKDF-SHA512 K_in/K_out、帧规则。GF(2^8)/M 矩阵的 `gf_mul`/`mix_mode` 复用**我自己**上轮独立写的 `review/t1verify/verify_t64.py`（不是 Go 代码）。 |
| 源码 | 只读，用于：核对 `a2_format.go` 常量/标签、`t64_2.go` 参数/标签、`t64_2_test.go` 硬编码 KAT 字面量；未运行 Go 大测试套件。 |
| Python | 实际为任务提供的 Python 3.12.14。 |

交付脚本（`argoseal/review/a2verify/`）：

- `verify_a2_vectors.py`：A2 向量检查；退出 0。带 Go helper 输出文件时为 **84 个 PASS**；清理 helper 输出后的最终运行是 82 个 PASS（那 2 个仅在 `_xwing0.txt/_xwing1.txt` 存在时执行的 Go X-Wing 交叉检查自动跳过；两值已单独记录在 §2/§3）。
- `verify_t64_2.py`：T64-2 rev.1 独立检查；退出 0，**47 个 PASS**。
- `xwing_pub.go`：参考 helper：`xwing.NewKeyFromSeed(seed)` → 公钥 base64 / hint；不做封装/解封装。

## 2. 实际运行的命令

```powershell
$py = 'C:\Users\Administrator\.dsh\dsh-runtimes\dsh-primary-runtime\dependencies\python\python.exe'
$root = 'C:\Users\Administrator\Documents\deepseek-harness\default-workspace\请假侠'

# 1) A2 Header/槽/KDF 向量
& $py argoseal\review\a2verify\verify_a2_vectors.py
#   -> 退出 0；"all A2 header/slot/KDF vector checks passed"；带 helper 输出时 84 PASS（单独重跑为 82 PASS）

# 2) T64-2 rev.1
& $py argoseal\review\a2verify\verify_t64_2.py
#   -> 退出 0；"all T64-2 rev.1 checks passed"；47 PASS

# 3) X-Wing seed -> 公钥/hint（Go 1.27.5，vendor，-mod=vendor）
$go = "$root\_go-toolchain\go\bin\go.exe"
$env:GOPATH="$root\_gopath-a2"; $env:GOMODCACHE="$root\_gomodcache-a2"; $env:GOCACHE="$root\_gocache-a2"
$env:GOSUMDB='off'; $env:GOPROXY='off'; $env:GOFLAGS='-mod=vendor'
# 在 argoseal 目录下：
& $go run ./review/a2verify/xwing_pub.go 000102...1f   # -> public_key_len=1216, hint_hex=869d63b44838d0f4a8b654ce1288059f
& $go run ./review/a2verify/xwing_pub.go 202122...3f   # -> public_key_len=1216, hint_hex=1782f0ffdde3c54ebba18bdd080f304b
# 输出存为 review/a2verify/_xwing0.txt/_xwing1.txt 后，verify_a2_vectors.py 再次运行并核对完整公钥 base64
#   -> 两条 "Go xwing.NewKeyFromSeed(seed[i]) reproduces the vector public_key_base64 and hint" PASS

# 4) 他人的独立参考实现
& $py argoseal\review\t64lab\t64v2_ref.py --out argoseal\review\a2verify\_ref_out.json
#   -> 退出 0；与 docs/vectors-a2-t64.json 做 json.load 后结构相等：True

# 5) 版本 / selftest
& .\argoseal\dist\argoseal.exe --version    # argoseal 3.0.0
& .\argoseal\dist\argoseal.exe selftest      # 退出 0（见 §6）
```

说明：上述 `_xwing*.txt`、`_ref_out.json`、输出日志与 `__pycache__` 等在复核后已删除；脚本可重跑。本次**没有**运行 Go 测试套件或生成生产 A2 归档。

---

## 3. A2 Header / 槽 / KDF 向量结果

`docs/vectors-a2.json`：AK=`00..1f`（32 B），nonce_prefix=`10..1f`（16 B），slot_count=2，两个向量 A2-4（suite 4/transform 0）与 A2-5（suite 5/transform 2）。**两个向量的 `header_template_hex` 是含实际 `header_tag` 的完整 2480 B Header**（48+1208×2+16），与 A1/T1 的“模板把 tag 置零”不同；因此 `H_full = SHA-256(template)`，HBIND 取 `header[0:prefix_len]` 与各槽公开部分。

固定字段核对（两向量）：magic=`ARGSEAL3`、version=3、suite=4/5、flags=0、payload_kind=1、transform=0/2、header_len=2480、chunk_size=1,048,576、nonce_prefix=`10..1f`、slot_count=2、reserved0=0、reserved1=0；各槽 `hint` 分别等于 `recipient_seeds[0/1].hint_hex`（869d63b4… / 1782f0ff…），slot_nonce/kem_ct/wrapped_ak 位于正确槽偏移。`a2_format.go` 的常量 `A2HeaderPrefixSize=48, A2SlotPublicSize=1160, A2SlotSize=1208, A2MaxSlots=256, A2HeaderTagSize=16` 与 SPEC 一致，`A2HeaderSize(N)=48+1208*N+16`；11 个 `a2Label*`（含尾 NUL）与 SPEC 一致，`L2_EOF` 为 16 B。

独立计算值与向量对照（全部匹配）：

### 3.1 A2-4（suite 4）

```
HBIND      = f5b2754f8c7e4b25e183517a131cc721122ca1e30197fa2de0cd10f048cade26
header_tag = 14ec333e71df1290e605de84952239c1
H_full     = 189734d1ab98dec89c29abf0db3d5179db6be7f06bcc633a11ab1670b555bd02
K_slot[0]  = c2bc6faf3e014b10edcb0ec84179c41fe9613d41eede448b904f07a0388e628e
K_slot[1]  = df9e3562180bc59966127730fe60294cd252db7bd2e7c4dbd561c9d9315a95a8
K_aead     = 5885904f7a6e08140952af30a168600e69950e4b238b5f9b27e410bbb7d9f90c
```

suite 4 无 K_in/K_out（向量 key_derivation 仅含 k_aead_hex）。

### 3.2 A2-5（suite 5）

```
HBIND      = edc6882582a7f8de6268ee275d841f24ee9aeafb8e75003126630f2cdbf09787
header_tag = b6e099a3a461d20a8ddda4f8845f0a5a
H_full     = c81d4215e85f5a704ac646b9409596aa4f8b3c165021b931c5453e32b91be17e
K_slot[0]  = e54e42f6ca774f3cf85a5af88ef609d630d81fa6d5e9fccf7c9d1c9128e27866
K_slot[1]  = 96e0583a09703ddd215744f0173248a8f9d26533f8bda4ecb82cda8b70477d11
K_aead     = 4a179c1e44cc3eb1e609f2f0753da370316bbe824c629932f52b25fb55e573e6
K_in       = 907b84b5d1bef2c21b3492e00a0bec293f779b1864dcfc9045405ddf888c005f0c79c6b865e52f1e8ddb8336e0a247088457067f6de3971412029936067d8067
K_out      = 211c087010fd80461bb4fd8d863ddd4e67d56e94e4c3d978e6231dc2ab420430784eca8488c8cf38a6e0a54213b3dae32b1dba76da83620fa04d9d19607fd45f
```

### 3.3 覆盖范围与公式核对

- **HBIND**：`SHA-256(L2_HBIND || header[0:48] || for i: header[48+1208i : 48+1208i+1160])`。独立重算与两向量一致；即按公式**不覆盖** `wrapped_ak`（槽偏移 1160..1208）与 `header_tag`；而 header_tag 的 AAD 覆盖全部槽（含 `wrapped_ak`）。(本次未做逐位篡改测试，只核对了公式与正常向量。)
- **header_tag**：`XChaCha20-Poly1305.Seal(AK, nonce_prefix||BE64(0xC000000000000000), empty, L2_HTAG||header[0:prefix_len])`；两向量均独立复现（16 B）。AAD 覆盖前缀+全部槽（含 wrapped_ak），不含 header_tag 本身；nonce 构造与 SPEC §2.2 一致。
- **H_full**：`SHA-256(完整 Header 含 header_tag)`；两向量独立复算一致。
- **槽 KDF**：对每个槽，用向量给定的 `shared_secret_hex`（64 B）、`slot_nonce`、HBIND、index 独立计算
  `K_slot = HKDF-SHA256(ss, slot_nonce, L2_SLOTKEY||HBIND||BE16(i), 32)`，
  `AAD = L2_SLOTAAD||HBIND||BE16(i)`，
  `wrapped_ak = XChaCha20-Poly1305.Seal(K_slot, slot_nonce(24 B), AK, AAD)`；
  与向量的 `info_hex`、`aad_hex`、`k_slot_hex`、`wrapped_ak_hex` 及模板槽内容全部一致。注意向量里的 `kem_ct` 是合成字节（JSON 明确说明），因此 K_slot 计算使用向量给出的 `shared_secret_hex`，**不是**从合成密文做 X-Wing 解封装得到的。
- **K_aead**：`HKDF-SHA256(AK, nonce_prefix, L2_AEADKEY||H_full, 32)` 一致。
- **K_in/K_out（suite 5）**：`HKDF-SHA512(AK, H_full, L2_T64IN/OUT||P_T64, 64)`，`P_T64=0005000200010001`，一致；`K_in != K_out` 且均为 64 B。
- **X-Wing 公钥/提示**：对两个 `seed_hex`，Go `xwing.NewKeyFromSeed`（vendor 固定版本）生成的 1216 B 公钥 base64 与向量 `public_key_base64` 完全一致；`hint = SHA-256("ARGSEAL3/recipient-hint/v1\0"||pk)[0:16]` 在 Python 与 Go helper 两处均与向量 `hint_hex` 一致。
- `a2_vectors_test.go` 读取 `vectors-a2.json` 并用 `a2HBind` 等实现校验；与复核的向量字段一致（只读静态核对，未运行该 Go 测试）。

---

## 4. T64-2 / TEM-512 rev.1 独立结果

`docs/vectors-a2-t64.json`：revision=rev.1，schema=`argoseal-a2-t64-vectors-v1`，P_T64=`0005000200010001`。旧 rev.0（无 RC）的 KAT 已按修订历史视为过时，不用于本复核。

### 4.1 C20 / C20c / Λ / P_T

- C20：把 64 B 按 little-endian 分成 16 个 u32，做 10 个 double-round（列 `(0,4,8,12)...`，斜线 `(0,5,10,15)...`），**无**常量/计数器/feed-forward；与向量 `c20_raw_output_hex` 的 4 个样例全部一致。C20 逆按反序逆 QR 实现，与 C20 在 100 个随机输入上互逆；`C20(0)=0`（无常量置换的预期）。
- RC：`RC = SHAKE256("ARGSEAL3/tensor64-v2/perm-const/v1\0", 128)`，`RC0=RC[:64]`、`RC1=RC[64:]`：

```
RC0 = 9c48ee7bf84c0fdc102adeb835045152a0d26ebb6910ced948f77f320d04ca9ad4e4489ccde067ccef28789cec901d66268600a07438dcdbbd142723a67e9f4d
RC1 = 8d61a4dd7cb2355d1beb3a29b7f95a6464a9104e18663ba60265fb928fbac194869145fc2629b2a3daf6555cc1746c7adf4a47613cee4b8eaf9ba1255b93d32a
```

  与向量 `algorithm.c20c.rc0_hex/rc1_hex`、`t64_2_test.go` 的 `t64v2KATRC0Hex/RC1Hex` 一致。
- `C20c(X)=C20(X⊕RC0)⊕RC1`、逆 `C20c⁻¹(Y)=C20⁻¹(Y⊕RC1)⊕RC0`；对 100 个随机输入互逆，且零固定点被消除：**`P_T(0)=696e15b8b41d8ca93948d13fac9c0b3a927ca99c70c600fa71d8e48524200297140b59535dcb1996c65f5637b8ed7b94cac516894cc0735de0ca06df95afd45c`（非零）**，与向量 `p_t_output_hex` 一致。
- `Λ_tensor = σ ∘ MDS`：先对三个 mode 以 M 做 MDS（mode 0,1,2），再 `Y[σ(n)]=X[n]`，`σ(n)=(5n+17) mod 64`；独立实现与 `lambda_of_c20c_output_hex` 等向量一致，`Λ_tensor⁻¹(Λ_tensor(X))=X`（随机输入），`M·M⁻¹=I`、`0x57·0x83=0xC1`、`xtime(0x80)=0x1B` 一致。
- `P_T(X)=C20c(Λ_tensor(C20c(X)))`、逆 `C20c⁻¹(Λ_tensor⁻¹(C20c⁻¹(Y)))`；与 4 个公开向量的 `p_t_output_hex` / `p_t_inverse_of_p_t_output_hex` 一致；固定点探针 4 行（zero/all_ff/ascending/a5）输出与 `p_t_fixes_input=false` 标志一致。

### 4.2 KAT 与 K_in/K_out

固定：AK=`00..1f`，`H_full = SHA-256(ASCII("ArgoSeal A2 T64-2 KAT header"))`，`P_T64=0005000200010001`。独立计算：

```
H_full = ad8f47f077b2fe3dd61a3205018bb4981aec57810c55affec2f5ca18a2495d7b
K_in   = 96d3084729de90d539573aa13cb86c5abe1f1ff20b7f1cafdd9faa4d8df98ff493130f2483d804b8a630cddc6139d1c4ea4b1c6eb473fd998b510c6b90aae456
K_out  = be4062d3508e7fb5a81527c076c5c8334ceca4a98d1f84ab59ce009441d1e44e584c90dcd52ab90c4913c0c16ba5ccadb6e315804ba432cb2e572445e43d5c45

after C20c         = 717d5cab7bda438d667ef5cf314864393573d897f5ca796282ca210bf29173ffb70600bbd21b462e170543a7d27852312be7c76426414d45f95112ac5cd41724
after Λ_tensor     = 493ec38d59db9a56e5c5fe366c20bedac3e01b03ed89e639876e1c72f2c1010bdf79a73bc4dd160606ad26b7a6ae7977d3be9e8bf1a05f68b0e58ae1bcc55682
after C20c twice   = 51d05962a5c3d638f3a9a8ace6daa8acba2b195c4c6575452ee0845b57a793715bddae133c410062be0ff630506a748da64d224fc3d142e53b8edf9624b68b17
T64-2 output       = 6d057983023a2bd04a086942fedfff04ea4ae244da1a2758dc9ab4a7073cf0639f5767dbc52f3a6cdfcef3b2a62d6439d0477e0f65e0c351068b58acfd295a8d
```

输入 `00..3f`。`K_in/K_out` 由 `HKDF-SHA512(AK, H_full, label||P_T64, L=64)` 得出，`info_in_hex/info_out_hex`（含标签尾 NUL）也一致；上述所有中间值/输出、`decrypt_output_hex` 与向量一致，并与 `t64_2_test.go` 的硬编码（`t64v2KATKInHex`、`t64v2KATKOutHex`、`t64v2KATAfterC20cHex`、`t64v2KATAfterLambdaHex`、`t64v2KATAfterC20cTwice`、`t64v2KATOutputHex` 等）逐项一致。
- EM：`Enc = P_T(X⊕K_in)⊕K_out`、`Dec = P_T⁻¹(Y⊕K_out)⊕K_in`；正逆恢复到输入。帧规则：仅完整 64 B 块变换，尾部 `<64` B 原样；长度 0..200 的随机数据均满足正逆、长度不变、尾部不变、块独立；空帧保持空。
- 旧 T64-1 KAT 抽查：`TK=e6739bae…1bf964a`、`T64-1(00..3f)=deb20586…e933842` 仍不变（未被 T64-2 修改）。

### 4.3 他人的独立参考脚本

`review/t64lab/t64v2_ref.py`（已存在、非我编写）以 `--out` 运行退出 0，输出 JSON 与 `docs/vectors-a2-t64.json` 做 `json.load` 后完全相等（`True`），其中 `kat.output_hex` 与 `P_T(0)` 与上表一致。该脚本是向量的生成来源，故这不是独立证据，但确认了“文档向量可由参考实现复现”；上文 §4.1–4.2 的值来自我另外编写的实现。

### 4.4 未独立复算的向量部分

- `vectors-a2-t64.json` 的 `symmetry_probes`（word-grid 平移族、已知列旋转）本次没有独立重算；它们属于研究性分析探针，不是 KAT/正确性必需。参考脚本运行时生成的值与文档相等仅说明来源一致。未据此作任何安全性结论。
- 未做任何 T64-2 的密码分析（差分/线性/积分/不变量/查询级区分等）；本次仅验证算术一致性、可逆性和所给 KAT。T64-2 仍为实验核，不应据本报告声称安全。

---

## 5. 覆盖缺口

1. **未做生产 A2 归档的端到端认证**（任务中的可选项）。需要一个能生成 A2-S 归档的 Go helper，并由独立 Python 实现 X-Wing **解封装**才能验证 `wrapped_ak`/`header_tag` 与真实 `kem_ct`；本次没有独立实现 X-Wing 解封装，时间有限，故明确未做。因此本次未用真实归档验证 A2 的 AK、K_aead、记录/Frame/Footer 端到端链路，只验证了向量（合成 KEM 密文，给定 ss 的槽 KDF 与 HBIND/header_tag 公式）。
2. **Vault**：未复核 `a2_vault.go` 的 Vault KDF/文件格式/口令处理/AS1 行为，也没有 Vault 向量；本次只读了文件名与 A2 向量；`CreateVault/ParseVault` 等不在已执行检查内。
3. **A2 CLI / AS1 负向测试矩阵**：未运行 `a2seal/a2open/a2xseal/...`，未测试 `--experimental` 门控、`--to` 重复、错误退出码、staging 清理、篡改/重排/尾随、Vault 错误口令等；只跑了 `--version` 与 `selftest`。
4. 未重跑 Go 大套件；未运行 `a2_*_test.go`。对 Go 的检查是源码静态核对 + 两个 X-Wing helper 调用 + `t64v2_ref.py`（非我独立代码）+ `selftest`。
5. 未独立实现 X-Wing/ML-KEM-768 的公钥派生（用 Go vendor 库算公钥）；hint 是独立 Python 重算。未验证 `kem_ct` 的字节能被 `xwing.Decapsulate` 解出给定 ss（因为向量 `kem_ct` 是合成字节，不能）。
6. A2 的记录/Frame/Footer 被 SPEC 描述为“沿用 T1”；我上轮复核过 T1 对应公式，但**本次没有**用 A2 记录重算/实测 T1 复用点（例如 `H_full` 用在 AAD 中的实际 enc/dec 链路）。
7. 未对公开置换做独立安全性/对称性分析；未验证 `symmetry_probes` 的数值。
8. 未在 Python 3.9 实跑（环境为 3.12.14）；脚本按 3.9 兼容子集编写。

---

## 6. 版本 / selftest 输出

```
$ .\argoseal\dist\argoseal.exe --version
argoseal 3.0.0

$ .\argoseal\dist\argoseal.exe selftest
argoseal selftest: 通过（A1；T1/T1X；A2 Vault/KEM 槽、A2-S/A2-X 往返与篡改）
# 退出码 0
```

仅执行了这两条命令；没有重跑大套件，也没有运行 CLI 的 A2 命令。

---

## 7. 观察与说明（非不一致）

- `docs/vectors-a2.json` 的 `header_template_hex` 长度 2480 B（2 槽），**已包含实际 header_tag**（等于 `header_tag_hex`），与 A1/T1 模板把 tag 置零的做法不同；这符合 A2 的 `H_full=SHA-256(完整 Header)` 定义。我的初始检查曾预期 tag 槽为零而报错，随后按 SPEC 纠正；不是实现/向量问题。
- A2 的 `L2_EOF = "ARGSEAL3/eof/v1\0"` 是 8+4+3+1=16 字节（脚本已断言）。`L2_HBIND`、`L2_HTAG` 等标签均含尾 NUL，与 `a2_format.go` 字面量一致。
- `a2_format.go` 的 `A2HeaderSize(N)` 公式与 `a2HBind` 覆盖范围静态检查一致：HBIND 只覆盖 prefix 48 + 每槽 1160 公开字节；header_tag 覆盖 prefix 与全部槽（含 `wrapped_ak`）。
- 向量中的 `recipient_seeds` 公钥/hint 与 Go xwing 固定库一致（1216 B 公钥 base64 完全相同），说明固定 seed 的 X-Wing 密钥派生与 hint 公式一致。
- `t64_2_test.go` 硬编码的 `t64v2KAT*` 值与向量和独立复算一致；`t64_2.go` 的 `t64v2PermConstDomain`/标签/P 参数与 SPEC 一致。
- 旧的 `docs/vectors-t1.json` / T64-1 KAT 抽查未变（TK 与输出仍与上一轮一致）；A1/T1 兼容性未做全量回归。
- 复核期间仅新增/删除 `review/a2verify/` 下我自己的临时输出；Go helper 使用 vendor，未联网，未修改 vendor 或 go.mod。

---

## 8. 复现文件清单

| 文件 | 用途 |
|---|---|
| `review/a2verify/verify_a2_vectors.py` | 运行后退出 0；无 helper 输出 82 PASS，存在 `_xwing0.txt/_xwing1.txt` 时增加 2 个 Go X-Wing 公钥交叉检查（84 PASS）。 |
| `review/a2verify/verify_t64_2.py` | 运行后退出 0；47 PASS；依赖 `../t1verify/verify_t64.py`（我自己的 GF/MDS 代码）。 |
| `review/a2verify/xwing_pub.go` | `go run ./review/a2verify/xwing_pub.go <seed-hex>`；用 vendor `filippo.io/mlkem768/xwing` 生成公钥/hint。 |
| `review/t64lab/t64v2_ref.py` | 他人的参考实现，`python ... --out file.json`；已运行并确认输出与向量 JSON 相等。 |

最终状态：**A2 Header/槽/KDF 向量（含 X-Wing seed→公钥/hint）、T64-2 rev.1 的 RC/C20c/Λ/P_T/EM/HKDF/KAT/正逆、`selftest` 与参考脚本均通过；未发现需要修改实现或 KAT 的不一致。** 未做的端到端 A2 归档认证、Vault、CLI 负向与 X-Wing 解封装在 §5 明确列为覆盖缺口。
