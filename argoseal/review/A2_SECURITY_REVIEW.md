# ArgoSeal A2 / Axiom 阶段 1 独立安全评审

评审日期：2026-12-25  
评审对象：当前工作区 `argoseal`（软件 3.0.0，非 Git 提交）  
基线：`docs/SPEC-A2.md`（v3.0 冻结版）、`docs/SPEC-T1.md`、`docs/SPEC.md`；并对照了 `design-t2/` 的架构、红队与门禁边界

## 1. 结论

**未发现 Blocker、High 或 Medium 级问题。**

A2-S 的随机 AK、Vault、X-Wing 多槽、HBIND/header_tag/H_full、域分离与 T1 压缩记录层，以及 A2-X 的 T64-2/TEM-512 放置顺序、实验门和 suite 隔离，在本次逐行审查、现有 A2 测试及 Go 1.27.5 定向运行中未发现可实际利用的认证绕过、槽替换/重排、降级、nonce 重用、路径穿越、覆盖或默认路径污染。

只记录 **1 项 Low** 和若干 Info/边界说明：

| 编号 | 级别 | 摘要 | 复现 |
|---|---|---|---|
| A2-L1 | Low | `Vault.Close` 只丢弃 `dk` 指针，并未清零 X-Wing 私钥结构；`CreateVault` 生成的 `dk` 同样没有显式擦除。注释“wipes private key state”强于实际保证 | 由代码和 vendored xwing 结构确认；未做内存取证复现 |
| A2-I1 | Info | `A2Inspect` 忽略 `limits` 参数是合理的：A2 Header 没有 Argon2id/ROM 成本参数，只有固定结构上限 | 静态确认 |
| A2-I2 | Info | `review/A2_T64_2_VALIDATION.md` 对 rev.0 `P_T(0)=0`、rev.1 RC、G3 未完成和“不得声称安全/晋升”的表述诚实；未发现把算术一致或统计阴性写成安全性结论 | 已逐节核对 |

这不构成对 X-Wing、ML-KEM-768、Argon2id、XChaCha20-Poly1305、压缩库或 T64-2/TEM-512 的正式密码学证明。A2 与 T64-2 仍未经外部正式审计；本报告没有将“未发现问题”写成“已证明安全”。

## 2. 范围和方法

阅读并核对了：

- `docs/SPEC-A2.md`、A2 的固定标签/偏移/槽格式/密钥派生/记录语义；
- `a2_format.go`、`a2_vault.go`、`a2_stream.go`、`a2_archive.go`、`a2_selftest.go`、`t64_2.go`；
- `cmd/argoseal/a2_commands.go`，以及 `cmd/argoseal/main.go`/`commands.go` 的 A2 分发、新增 `--to`/`--vault`/`-i` 解析、inspect/selftest/版本改动；
- A2 的 `a2_*_test.go`、`cmd/argoseal/a2_main_test.go`，并复核了复用的 A1/T1 tar、staging、私有文件系统与 Windows reparse 检测路径；
- `go.mod`、`go.sum`、`vendor/modules.txt`、vendored `filippo.io/mlkem768/xwing` 实现与许可证；
- `review/A2_T64_2_VALIDATION.md`、`docs/vectors-a2-t64.json` 的声称边界。

没有修改生产代码、T64-2 文件、SPEC、vendor、测试或既有评审；只临时创建自己的 `review/a2checks/` 探针，结束后已删除该目录。

## 3. 实际运行结果

环境：Go **1.27.5**（`_go-toolchain`），Windows amd64；`GOPROXY=off`、`GOSUMDB=off`、`GOFLAGS=-mod=vendor`，使用约定的 `_gopath-a2`/`_gomodcache-a2`/`_gocache-a2`。命令在 `argoseal` 模块根执行。

| 命令 | 结果 |
|---|---|
| `go test -mod=vendor -count=1 ./cmd/argoseal` | 通过（约 2.756s） |
| `go test -mod=vendor -count=1 -run 'A2|T64V2|Vault|Recipient' .` | 通过（约 0.724s），覆盖 A2 往返/篡改、Vault/Recipient、T64-2 测试 |
| `go test -mod=vendor -count=1 -run 'TestPackRejectsJunction|TestPrecheckPackSourceRejectsJunctionRootVariants|TestPackOutputIdentityAliasesOnWindows' . ./cmd/argoseal` | 通过；Go 1.27.5 下 junction 根与别名探针未回归 |
| `dist/argoseal.exe --version` | `argoseal 3.0.0`，退出 0 |
| `dist/argoseal.exe selftest` | A1、T1/T1X、A2 Vault/KEM 槽、A2-S/A2-X 往返与篡改摘要通过，退出 0 |
| 自己的临时 Vault 格式化探针 | Go `fmt.Sprintf("%+v", v)` 对已解锁 Vault 没有直接展开 `dk` 的私有 `sk` 字段；未发现该格式化路径的泄漏（探针只用于检查，不作为缺陷报告） |

未重复运行完整的 943 项 Go 全量测试或 627 项独立 CLI 套件；其通过结果由其他执行者提供，本次只做上述定向验证。

## 4. 发现

### A2-L1 — `Vault.Close`/`CreateVault` 未真正清零 X-Wing 私有密钥，注释强于实际

**位置：** `a2_vault.go:215-243`（`Vault.Close`），`a2_vault.go:268-274`（`CreateVault`）；vendored 结构见 `vendor/filippo.io/mlkem768/xwing/xwing.go:26-31`

**代码事实：**

- `Vault.Close` 做的是 `v.closed = true; v.dk = nil`，并清零 `v.recipient.PublicKey`（公开公钥），但没有清零 `v.dk` 所指向的 `xwing.DecapsulationKey`。
- vendored `xwing.DecapsulationKey` 内含未导出的 `sk [32]byte` 种子、`skM *mlkem.DecapsulationKey768`、`skX *ecdh.PrivateKey` 及预计算值；这些是实际私钥材料。Go 的 GC 不清零对象，设置指针为 nil 只让对象不可达，不等于擦除。
- `CreateVault` 生成 `dk` 后只清零了临时 `seed := dk.Bytes()` 副本，`dk` 自身（含展开后的 ML-KEM 和 X25519 私钥）随函数返回而被丢弃，没有调用/提供擦除路径。xwing v0.0.0-20260214141301 没有导出 Zeroize/Clear 方法，因此当前代码无法仅靠公开 API 实现其注释所称的 wiped 状态。

**影响：** 进程内存、交换区、休眠镜像、核心转储或同机高权限取证者可能在 `Close` 后继续恢复身份种子；对已获得该类内存访问能力的攻击者并非新边界，CLI 也不会输出 seed/AK。由于设计本身明确不保证内存取证安全，评为 **Low**；但代码注释不应声称已“wipe private key state”。

**最小修复建议：**

- 诚实修正 `Vault.Close` 和 `CreateVault` 的注释/文档为“释放引用；依赖 GC，不能保证清零”；不要写成已擦除私钥。
- 若需要尽力清零：在上游 xwing 增加 Clear/Zeroize（或在 vendored 版本上经评审的等价实现），对 `sk`、ML-KEM 私钥展开和 X25519 scalar 执行清零；`Vault.Close` 调用它。仅清理由本包持有的 32 字节 seed 副本不能在当前结构中覆盖展开后的私钥副本。
- 不把清零测试做成仅检查 `v.dk == nil`；该断言只证明引用被丢弃，不证明内存被擦除。

**复现状态：** 未做内存转储/取证复现；由 `a2_vault.go` 与 vendored xwing 的字段/方法静态确认。Vault 正常工作流和认证行为不受影响。

## 5. 重点核对后未发现问题的部分

### 5.1 A2 Header、槽、HBIND 与密钥域

- `a2_format.go:100-147` 在分配或解封装前检查 magic/version/suite/flags/payload_kind/transform/chunk_size/slot_count/reserved/header_len；`SlotCount` 先限制在 1..256，再按 `48+1208*N+16` 核对长度，最大 Header 约 309,312 字节，`readA2Header` 不会按不可信值作无界分配。
- `a2_format.go:190-202` 的 `HBIND` 覆盖前缀和每个槽的 1160 字节公开部分；`wrapped_ak` 与 header_tag 不在 HBIND 中但被 `L2_HTAG || header[0:prefix_len]` 的 header_tag 覆盖。完整 Header 的 SHA-256 作为 `H_full`，随后进入 K_aead 和 T64-2 密钥派生。逐字段翻转/槽交换/复制/删除测试通过。
- `a2_stream.go:47-145`：AK 为每归档独立 CSPRNG 32 字节；每个接收者经 X-Wing 封装得到独立 `ss` 和 `kem_ct`，每槽独立随机 24 字节 `slot_nonce`；`K_slot=HKDF-SHA256(ss, slot_nonce, L2_SLOTKEY||HBIND||BE16(i))`，槽 AAD 为 `L2_SLOTAAD||HBIND||BE16(i)`，槽 AEAD nonce 为 `slot_nonce`。槽 AAD/HKDF 绑定槽序号，槽交换或同槽复制会使解包/header_tag 失败。
- `K_aead=HKDF-SHA256(AK, nonce_prefix, L2_AEADKEY||H_full)`；header_tag 用 AK 和 `nonce_prefix||0xC000000000000000`，数据序号从 0 开始且上限 2^62，Footer 为 `0x8000000000000000`，套件 5 的 T64-2 仅使用独立标签派生的 `K_in/K_out`。未发现 nonce 跨域重用；A2 不复用 T1/A1 的标签或 KDF 上下文。
- `a2_stream.go:147-201`：只遍历 hint 匹配槽，逐个做 X-Wing 解封装/槽 AEAD/header_tag 校验；任何候选失败都继续，全失败统一 `ErrAuthentication`；错误不区分具体槽、口令、错误 Vault 与标签失败。没有在 header_tag 成功前进入记录层、解压或 T64-2。
- `A2Inspect` 只解析 Header，不读取正文、不派生 AK、不执行 X-Wing 解封装；其 `limits` 参数未使用是因为 Header 没有 KDF 成本参数，结构上限已在解析器中执行，属 **Info** 而非缺陷。

### 5.2 A2-S/A2-X 记录、压缩与实验隔离

- `a2_stream.go:569-695` 与 T1 共用 `encodeT1Frame`/`decodeT1Frame`；记录体硬界 `25..1,048,600`，`encoded_len=body_len-24`，非末尾必须满 1 MiB，短帧后只允许 Footer，空输入只有 Footer，prevTag 链、Header 摘要、记录头、索引和 Footer 计数/总解码长度都进入 AAD。Footer 后检查真实 EOF，任何尾随字节为 `ErrTrailingData`。
- AEAD 认证先于 T64-2 逆变换和 Frame 解析：A2-X reader 只在 `aead.Open` 返回成功后调用 `r.t64Inverse`；失败路径保留堆栈探针测试可证明 inverse 不被调用。整帧解码成功后才赋给 `pending`，`Close` 排空并验证 Footer，保存状态的失败/清理路径会清零 K_aead、T64 decoder 和 pending。
- `MaxOutputBytes` 用 `add > limit || total > limit-add` 避免 `uint64` 加法溢出，零值 64 GiB；等于上限允许、超过拒绝的边界测试通过。每帧输出硬界 1 MiB。
- `A2Seal` 只生成 suite 4；`A2XSeal` 只生成 suite 5；`A2Open`/`A2XOpen` 在解槽前拒绝错误 suite，A2 与 A2-X 互相拒绝，A1/T1/T1X 与 A2 互相拒绝。默认 A1/T1/T1X 路径不含 T64-2；A2-S 不安装 T64-2 状态（测试直接检查 `t64v2==nil`/`t64Inverse==nil`）。
- A2-X 的 CLI `a2xseal/a2xopen/a2xpack/a2xunpack` 在读取输入、创建 staging 或执行密码操作前要求 `--experimental`，缺门返回用法错误 2；成功路径输出 EXPERIMENTAL/“未验证”警告；help、文本 inspect 和 JSON 都有实验标识。库 `A2X*` 只能由显式调用访问且注释标明实验，不存在 CLI 自动回落到 A2-X 的路径。
- 压缩候选、raw 回退、strict DEFLATE/zstd 消费、未知 codec 单解码器不回退、zstd 单 frame/1 MiB 窗口/CRC 语义沿用经前轮复核的 T1 实现；A2 仅复用已认证 Frame 的长度/记录检查，未改变 T1 代码路径。

### 5.3 Vault 与接收者公开包

- `a2_vault.go:253-398`：Vault 生成 32 字节 X-Wing seed、随机 salt/nonce，Argon2id 的 m/t/p 在分配前经过 `vaultParamsProblem` 与 `checkVaultLimits`；`A_v` 经 HKDF-SHA-256（`VAULT_KEY`）得到 VK，XChaCha20-Poly1305 的 nonce 为 Vault 头内 24 字节，AAD 为完整 68 字节头。Vault JSON 解密后只接受 version 1、固定字段、严格 base64 和 32 字节 seed；未知字段/尾随 JSON/错误 seed 被拒绝。
- 错误口令、密文/tag/salt/nonce/AAD 修改与截断归为认证失败或格式失败；错误口令在 CLI 输出统一认证消息。新建 Vault 要求至少 12 个码点，解锁允许既有短口令但拒绝空口令；Vault 不支持 keyfile，A2 CLI 未暴露 keyfile 参数。
- Vault 是 `ARGVAULT` 独立 magic/格式，不被 A1/T1/A2 解析；`ParseVault` 先检查文件长度、magic/version/kdf/flags/reserved/参数/限额，再执行一次 Argon2id；JSON 与 seed 长度在认证后才解析。`A2Open` 不接受 Vault 文件，`T1Inspect` 等旧解析器也不接受。
- `RecipientPublic.Marshal/ParseRecipientPublic` 固定 schema、1216 字节 X-Wing 公钥、32 字符 hex hint，并对解码后的 hint 与公钥重新计算核对；未知字段和尾随 JSON 拒绝，输入/输出都限制 16 KiB。公钥包不含 seed 或 AK，发送端无需口令/Vault。
- CLI 的 `--to` 可重复且顺序即槽顺序，至少一个；`vault-init/vault-pub` 需要的 `-o/-i/--passphrase-file`、A2 命令的输入/输出重叠检查、目标不存在检查、staging 0600、关闭/同步后不替换重命名、失败清理均与既有 A1 规则一致。Vault/接收者文件读取上限为 1 MiB/16 KiB；A2 输出私有文件走现有 `privatefs` 限制性 DACL（Windows）与 0600（POSIX）。
- 丢失 Vault、错误 Vault、多个 Vault 各自身份的行为符合规范：库只接受已解锁 `*Vault`，不会自动尝试口令；同一归档多接收者任一匹配槽可解开，错误 Vault 不能解槽，全部候选失败为统一认证错误。Vault 丢失无恢复路径属于已声明的不可恢复边界，不是实现缺陷。

### 5.4 Pack/Unpack、CLI、版本与依赖

- `a2_archive.go` 复用修复后的源根 `Clean`、reparse/符号链接拒绝、根对象 `SameFile` 复核、tar 名称/PAX/类型/碰撞/路径规则、staging 私有目录、精确 `CopyN`、最终不替换 rename；A2Unpack 在创建 staging 前检查 `payload_kind=2`，`MaxOutputBytes`/`ExtractLimits` 透传正确。Go 1.27.5 下 junction 根与别名测试通过，说明显式 `FILE_ATTRIBUTE_REPARSE_POINT` 检测未因旧 junction 行为变化而退化。
- A2 CLI 仅按 `a2*`/`a2x*` 分派，旧 A1 `seal/open/pack/unpack` 与 T1 `c*`、T1X `x*` 的 flags 和语义未被覆盖；`--to` 的重复收集、`--vault`/`-i` 值校验、未知组合 flags、重复单值 flags、`--` 后的位置参数解析符合约定；`--compress` 只影响编码候选，不在解码端形成开关。
- `inspect` 按 magic 自动识别 A1/T1/T1X/A2/A2X；A2 JSON 含 `authenticated:false`、format（A2/A2-X）、version 3、suite/transform、payload_kind、slot_count、experimental、warning，不含 seed/AK，不读正文；A1/T1/T1X 既有 inspect 字段未改。
- `--version` 为 `argoseal 3.0.0`；`selftest` 调用 A1 + T1/T1X + A2 自测，成功退出 0，任一失败经 `internalErr` 返回 8。`A2SelfTest` 覆盖 A2 KAT、Vault 往返/错误口令、A2-S/A2-X 往返、Suite 互拒与数据篡改。
- `go.mod` 只新增 `filippo.io/mlkem768` 固定伪版本与所需 xwing 子包，`go.sum` 有相应校验和；vendor 保留该模块 LICENSE 且 `-mod=vendor` 可离线运行测试/构建。Go 版本声明符合冻结基线 `go 1.25.0`，实际 Go 1.27.5 运行定向测试通过。未发现多余依赖、版本漂移或 vendor 不一致（在正确模块根执行时）。

### 5.5 T64-2 / TEM-512 与验证报告边界

- `t64_2.go:22-150` 按 SPEC-A2 §5 实现 10 个 double-round 的列/斜线 ChaCha QuarterRound、C20c 的 RC0/RC1 包装、`Λ_tensor` 的 mode 0/1/2 MDS + σ 置换、EM 白化与前/后逆序。核对到 `C20c(X)=C20(X⊕RC0)⊕RC1`、`C20c⁻¹(Y)=C20⁻¹(Y⊕RC1)⊕RC0`、`EM_Enc=P(X⊕K_in)⊕K_out`、`EM_Dec=P⁻¹(Y⊕K_out)⊕K_in`；K_in/K_out 使用 HKDF-SHA-512、`H_full` salt、独立 `key-in/key-out` 标签和 `P=0005 0002 0001 0001`，suite 4 不构造 T64-2 cipher。
- T64-2 KAT、独立 C20/GF/σ/M/M⁻¹ 测试、帧长度/尾字节/输入不变测试与实际 `go test` 通过。此次评审将 `t64_2.go` 的代码事实与 SPEC/向量报告核对到实现/算术层面；没有声称完成 G3 密码分析，也没有把 KAT 通过当作安全性。
- 对 `review/A2_T64_2_VALIDATION.md` 的诚实性核对：§2 明确记录 rev.0 的 `P_T(0)=0` 历史结构性缺陷和 rev.1 的公开 RC 修订，§7 明确 G3 未完成，§1/§9 反复限制不得声称安全/晋升/额外位数；全文未发现把统计阴性、自实现 Python 参考或 fuzz 阴性写成正式密码学证明。报告对“独立 Python”身份（另一实现但仍同队生成）和未做项的说明不构成实现缺陷，也不能替代 G4/G5 外部评审。

## 6. 残余风险与使用边界

- Vault 口令/私钥在解锁期间存在于进程内存，交换、核心转储、内存取证、终端失陷不在密码格式保护范围内；A2-L1 的清零缺口应如实告知，而不是用“已擦除”措辞掩盖。
- X-Wing 是草案组合，不是发送者认证 KEM；A2-S 不提供静态归档前向保密、抗整档回滚、门限恢复、匿名接收者或压缩预言机防护。这些在 SPEC §0/§9 已声明，未发现实现越过该边界。
- A2-X/T64-2 的 G3 密码分析、G4 公开专家评审和 G5 组合/工程审计仍未完成；A2-X 只能保持 `EXPERIMENTAL`，不应进入默认发布路径或对外作安全强度比较。当前实现和验证报告没有把其放入 A2-S。

## 7. 最终判断

在本次范围、Go 1.27.5 环境与可见代码下，A2-S 的密钥封装/槽绑定/Vault/记录层及其 CLI 包装未发现 Blocker、High 或 Medium；A2-X 的隔离与“未验证、试验性”声明符合规范，T64-2 的算术实现和验证报告边界没有发现过度声称。唯一 Low 是 `Vault.Close`/`CreateVault` 的私钥内存清零与注释不一致，不影响正常流程或认证安全，但应在正式发布说明或后续版本中修正。
