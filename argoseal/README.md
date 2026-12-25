# ArgoSeal v3.0.0

> **新研究品牌：参同密码 / Cantong Cipher。** 本仓库是 Cantong Cipher 计划的 v3.0.0 参考实现与历史证据（代码/格式标识仍保留 `argoseal` / `ARGSEAL3` 以兼容）。阶段预印本见 [Cantong Cipher Preprint](../cantong-cipher/papers/Cantong-Cipher-Preprint-2026-12-26.md)（[PDF](../cantong-cipher/papers/Cantong-Cipher-Preprint-2026-12-26.pdf) · [DOCX](../cantong-cipher/papers/Cantong-Cipher-Preprint-2026-12-26.docx)）；命名说明见 [NAMING](../cantong-cipher/NAMING.md)；路线图见 [ROADMAP](../cantong-cipher/ROADMAP.md)。

ArgoSeal 现在有五条清晰隔离的路线：

| 路线 | 格式 / suite | 定位 | 命令 |
|---|---|---|---|
| **A1**（保留） | `ARGSEAL1` / 1 | 原始口令加密；无压缩；旧归档/KAT/命令不变 | `seal/open/pack/unpack` |
| **T1**（保留） | `ARGSEAL2` / 2 | 标准 Argon2id+ROM+AEAD + 逐帧 raw/DEFLATE/zstd 压缩 | `cseal/copen/cpack/cunpack` |
| **T1X**（旧实验，保留） | `ARGSEAL2` / 3 | T64-1（16 轮自创张量 SPN）实验层；显式 `--experimental` | `xseal/xopen/xpack/xunpack` |
| **A2-S**（新稳定平面） | `ARGSEAL3` / 4 | **Vault + X-Wing（X25519+ML-KEM-768）多接收者 + 随机每归档 AK + T1 压缩/链式 AEAD** | `vault-init`, `vault-pub`, `a2seal/a2open/a2pack/a2unpack` |
| **A2-X**（新实验张量平面） | `ARGSEAL3` / 5 | A2-S + **T64-2 / TEM-512 rev.1**（公开置换 + Even–Mansour）；显式 `--experimental` | `a2xseal/a2xopen/a2xpack/a2xunpack` |

> **先说清楚**
> - A2-S 是一次真正的密钥架构升级：口令只解锁本地 Vault，每个归档使用独立随机 AK，经固定版本 X-Wing 封装给接收者；载荷继续使用标准 XChaCha20-Poly1305 与 T1 压缩。**它不发明新的 KEM 组合器，不声称“量子安全”或“翻倍安全”**。
> - **A2-X 的 T64-2/TEM-512 仍是实验研究候选**。阶段 1 完成了 G0/G1 自动化实现子集与 G2 初步统计/结构观察；G3.1–G3.4 随后完成结构/缩轮/对称/分支数分析。G3.3 已可靠闭合 `B_byte(Λ)=B_lin(Λ)=20`；G3.4 进一步**闭合了 C20c/P_T 的全空间 GF(2)-线性对称性与 GF(2)-线性不变子空间**（轨道张成证书，裁判独立重算）。G3.5 的 EM 定理级工作只证明了随机置换模型下的条件命题与“固定公开 P 无通用 EM 定理”的否证，**实际 T64-2 EM 安全未证明**；还发现 `H_full` 依赖 AK（含 raw AK 计算的 header_tag），不是独立公开盐。`B_bit` 仍 OPEN（`[20,32]`，K=31 搜索全部 UNKNOWN）、仿射/非线性对称与全轮 trail 未完成，**G3 = PARTIAL / OPEN，NO-GO for G4**；T64-2 不进入默认或产品化。详见 [T64-2 验证报告](review/A2_T64_2_VALIDATION.md)、[G3.1](review/G3_T64_2_REPORT.md)、[G3.2](review/G3.2_REPORT.md)、[G3.3](review/G3.3_REPORT.md)、[G3.4](review/G3.4_REPORT.md) 与 [G3.5 EM 报告](review/G3.5_EM_REPORT.md)。
> - 全部实现尚未经过外部正式密码学审计。不要把本工具描述为“不可破解”“军用级”“抗量子”或“已证明绝对安全”。
> - 压缩会泄露与明文可压缩性相关的长度信息（CRIME/BREACH 类）；静态归档可接受此取舍，交互式/可注入场景请 `--compress none`。压缩不是加密。
> - 静态归档**没有前向保密**：未来接收者私钥泄露可解开该身份的历史归档。Vault 是新的单点：丢失 Vault/口令且无备份即无法恢复。

完整规范：[A1 SPEC](docs/SPEC.md)、[T1/T1X SPEC](docs/SPEC-T1.md)、[A2 SPEC](docs/SPEC-A2.md)。

## 立即使用 A2（新路线）

构建工具链要求 **Go 1.25+**（本项目用 Go 1.27.5 验证），依赖已 vendor，可离线构建。发布目录带 Windows/Linux amd64 二进制，校验和见 `dist/SHA256SUMS.txt`。

### 1. 创建 Vault 并导出接收者公钥包

```powershell
cd argoseal
.\dist\argoseal.exe vault-init -o .\me.avlt --profile balanced
.\dist\argoseal.exe vault-pub -i .\me.avlt -o .\me.recipient.json
```

`vault-init` 提示输入两遍无回显口令；可用 `--passphrase-file FILE` 非交互提供（文件末尾恰好一个 LF/CRLF/CR 被去掉）。Vault 含 X-Wing 身份种子，必须离线备份；`--profile fast|balanced|paranoid` 只决定 Vault 解锁的 Argon2id 成本。

`me.recipient.json` 是公开的接收者公钥包（`public_key` + `hint`）；可以安全交给发送者。**不要分享 `.avlt` 或口令。**

### 2. 用公钥加密（不需要 Vault/口令）

```powershell
.\dist\argoseal.exe a2seal --to .\alice.recipient.json --to .\bob.recipient.json -o .\backup.zip.a2.aseal .\backup.zip
```

- `--to` 可重复：每个接收者一个 X-Wing 槽；同一份载荷只加密一次，AK 被多个槽封装。
- 默认 `--compress auto`（raw/DEFLATE-9/zstd 逐帧取最小）；`none/deflate/zstd` 可限制候选。支持任意文件（压缩包只是一个文件）。
- 发送者只需接收者公钥包；无需口令或 Vault。

### 3. 用 Vault 打开/解包

```powershell
.\dist\argoseal.exe a2open -i .\backup.zip.a2.aseal -o .\backup.restored.zip --vault .\me.avlt
.\dist\argoseal.exe a2pack --to .\me.recipient.json -o .\team-docs.a2.aseal .\team-docs
.\dist\argoseal.exe a2unpack -i .\team-docs.a2.aseal -o .\team-docs-restored --vault .\me.avlt
```

`a2open`/`a2unpack` 只使用与归档槽匹配的 Vault 身份；错误 Vault/口令退出 3 且不创建最终输出。`a2pack` 内部为规范 tar、再逐帧压缩与认证加密；`a2unpack` 复用 A1 的 tar 路径安全、限额、私有 staging、不覆盖与原子提交规则。目标路径已存在一律拒绝（没有 `--force`）。

### 4. A2-X 实验张量平面（仅研究，必须显式确认）

```powershell
.\dist\argoseal.exe a2xseal --experimental --to .\me.recipient.json -o .\demo.a2x.aseal .\demo.txt
.\dist\argoseal.exe a2xopen --experimental -i .\demo.a2x.aseal -o .\demo.out --vault .\me.avlt
```

`a2x*` 缺少 `--experimental` 退出 2；成功时 stderr 也打印实验警告。`a2*` 拒绝 suite 5，`a2x*` 拒绝 suite 4，不能交叉读取。**不要用 A2-X 保护真实高价值秘密**；它只用于研究 T64-2 与测试门禁隔离。T1X/T64-1 旧实验命令继续保留，互不混用。

### 5. 检查 Header

```powershell
.\dist\argoseal.exe inspect --json .\backup.zip.a2.aseal
```

`inspect` 自动识别 A1/T1/T1X/A2/A2X；**不需要口令，也不认证任何内容**。A2 JSON 显示 `authenticated:false`、version 3、suite_id 4/5、transform_id 0/2、slot_count、experimental 等。A2-Inspect 不读取正文、不调用 KEM/Argon2id。

### 旧路线（A1/T1/T1X）仍可用

```powershell
.\dist\argoseal.exe seal -o .\old.a1.aseal .\old.zip
.\dist\argoseal.exe cseal -o .\work.t1.aseal .\work.zip
.\dist\argoseal.exe copen -o .\work.restored.zip .\work.t1.aseal
```

T1 的命令/选项/格式与 v2 相同；A1 旧归档与 KAT 不变。示例（公开演示口令）见 [examples/README.md](examples/README.md)。

## A2 架构与密码学

### A2-S 稳定平面

```
口令 ──Argon2id一次──► Vault Key ──XChaCha20-Poly1305──► Vault（X-Wing 身份种子）
                                                             │
接收者公钥包 ──X-Wing.Encapsulate──► (ss, kem_ct) ──► 槽 KEK ──► 包装 AK
                                                             │
随机每归档 AK ──HKDF(nonce_prefix, H_full)──► K_aead ──► T1 Frame/AEAD 记录/Footer
```

- **Vault 文件（`ARGVAULT`）**：68 字节头（Argon2id m/t/p 参数、salt、nonce）+ AEAD 密文；口令经 NFC、Argon2id（每个 Vault 解锁一次）→ HKDF-SHA-256 → Vault Key；明文仅含版本化 JSON 的 32 字节 X-Wing 种子。无 keyfile；错误口令/篡改统一认证失败。一个 Vault 一个身份；多设备/身份用多个 Vault。
- **接收者槽**：X-Wing 公钥 1216 B、密文 1120 B（ML-KEM-768 1088 B + X25519 32 B）；每槽 `hint(16)||slot_nonce(24)||kem_ct(1120)||wrapped_ak(48)` = 1208 B；Header = `48 + 1208*N + 16` 字节（N=1..256，最大 309,312 B）。每槽 `K_slot = HKDF-SHA-256(ss, slot_nonce, info=slot-key||HBIND||index)`，用 XChaCha20-Poly1305 包装 32 B AK，AAD 绑定 HBIND/index。
- **Header 绑定**：`HBIND=SHA-256(header-bind || prefix(48) || 所有槽公开部分(1160B each))`；`header_tag` 是 AK 对完整 prefix+slots（含 wrapped_ak）的空明文 XChaCha20-Poly1305 tag（nonce 域 `11`）；`H_full=SHA-256(完整 Header)`。
- **载荷**：`K_aead=HKDF-SHA-256(AK, nonce_prefix, aead-key||H_full)`；1 MiB 帧（与 T1 相同的 8 B Frame 头、raw/DEFLATE/zstd 严格解码与 raw 回退）、记录 AAD 绑定 `R_i||H_full||i||prevTag`、Footer 含 `n` 与 decoded 总长；非末条必须解出 1 MiB，短帧后只能 Footer；Footer 后 EOF、无尾随。
- **多接收者/轮换**：增加/移除接收者发布新 generation（新 AK、新 Header、新槽）；旧私钥泄露可解开写给它的历史归档；无前向保密、无发送者签名/匿名槽、无抗回滚。
- **X-Wing 依赖**：固定 `filippo.io/mlkem768 v0.0.0-20260214141301-2e7bebc7d88d` 的 `xwing` 子包（X-Wing draft-connolly-cfrg-xwing-kem；仍是 Internet-Draft，不是 RFC；不是发送者认证 KEM）。Go 模块声明 `go 1.25.0`；不再支持旧 Go 1.20 构建该版本（旧二进制/旧归档仍可读）。迁移只能解密后重新加密，不自动升级旧归档。

### A2-X：T64-2 / TEM-512 rev.1（实验）

T64-2 对**已压缩 Frame** 在 AEAD 内做 64 字节宽块置换；解密先验 AEAD tag，再逆 T64-2，再解析 Frame/解压。完整定义见 [SPEC-A2](docs/SPEC-A2.md) §5：

```
C20  = 20 轮 ChaCha 公共 512-bit 置换（无 key/counter，QuarterRound 标准 rotl 16/12/8/7）
RC   = SHAKE256("ARGSEAL3/tensor64-v2/perm-const/v1" || 0x00, 128 B)；RC0=前64B，RC1=后64B
C20c(X) = C20(X xor RC0) xor RC1
Λ_tensor = 4×4×4 GF(2^8) 上沿三 mode 的固定 AES MixColumns MDS 收缩 + 坐标置换 σ(n)=(5n+17) mod 64
P_T  = C20c ∘ Λ_tensor ∘ C20c
K_in,K_out = HKDF-SHA-512(AK, H_full, 独立域标签 || P_T64, 各 64B)
E_K(X) = P_T(X xor K_in) xor K_out；D_K(Y) = P_T^{-1}(Y xor K_out) xor K_in
```

- **升级点**：T64-1 是只有可逆/KAT、无分析起点的 16 轮自创 SPN；T64-2 把安全性分析起点放到 Even–Mansour 外壳（公开置换下的经典理想置换模型生日界论证）和标准 ChaCha 轮函数，秘密相关运算只剩前后异或，实现更短，没有逐轮密钥/秘密 S-box。
- **rev.0 → rev.1 的历史**：首次实现发现 rev.0 `P_T(0)=0` 的结构性零固定点（`C20(0)=0`、`Λ(0)=0`）；已加公开常量 RC0/RC1 形成 C20c，rev.1 `P_T(0)≠0`。4 个样本无固定点不等于“无固定点”。旧 KAT 不进 rev.1 期望。
- **G0/G1/G2 证据（阶段 1）**：rev.1 的 Go 与独立 Python 参考 KAT/置换一致；正逆、尾部/边界、fuzz 种子、性能基线；G2 指定样本雪崩 mean=256.13、stddev=11.22（4096 样本，512 bit 理想均值 256），bit bias 接近 0.5；已知 ChaCha 列旋转 λ 在 C20c/Λ/P_T 的特定映射上不再交换；15 个网格平移探针中 P_T 未检测到交换。**这些是初步观察，不是安全性证明。**
- **G3.1 第一轮（已做，判定 PARTIAL / OPEN、NO-GO for G4）**：独立结构分析扫描 280 个自然线性/仿射候选与 1536 个字网格仿射置换（P_T 只有恒等通过）；确认 C20c/P_T 破坏已知 ChaCha 列平移 λ，但 C20c 仍有两侧仿射协变；Λ 每个 mode 是 MDS（分支数 5），但**整体 B(Λ)≤20**（重量 4 输入→重量 16 输出；单字节子集才是 65），且 Λ 有 256 个常量块固定点，`rank(I+Λ)=504`；Z3 固定单比特差分缩轮搜索给出 r=1 最小输出重量 13（W≤12 UNSAT），r=2 输出重量 ≥2 但 W≥2/r=4/r=6 UNKNOWN，**20 轮无全轮结果**；有限固定点/短环/统计探针与随机相容，但不构成证明。独立裁判抓出并纠正了自动子报告“Λ 分支数 65/任意非零输入全扩散”的错误。EM 归约的量子/相关密钥/HKDF 共用熵前提仍需定理级工作。详见 [G3.1 报告](review/G3_T64_2_REPORT.md)。
- **G3.2 第二轮（已做，判定 PARTIAL / OPEN、NO-GO for G4）**：**B_byte 与 B_bit 仍未精确闭合**；在证区间仅 `[2,20]` 与 `[2,34]`，`B_lin=B_byte` 同样 OPEN。A 组曾用活动性 CNF+DRUP 宣称证明 B_byte=20，独立裁判发现脚本在相邻层间重复施加三个 mode（144 组 vs 正确的 48 组），该 CNF 过度约束、连重量 20 见证都不满足；A 已撤回并将旧证书改名 `INVALID_overconstrained_*`，DRUP 只证明错误公式无解。B 组独立完整 XOR/CryptoMiniSat 模型在 K=19 多次 300s 超时（UNKNOWN），K=20 SAT 见证 16+4=20。可证进展：Λ 在 F256 上是单个 64 阶 Jordan 块，`C_F256(Λ)≅F256[ε]/(ε^64)` 维数 64，**F256-线性不变子空间恰有 65 个**；`C_GF2(Λ)≅M8(F2[ε]/(ε^64))` 维数 4096；`C_F256(Λ)∩C(C20c)=C_F256(Λ)∩C(P_T)={I}`；1536 个字网格仿射置换中 C20c/P_T 只有恒等；Fix(Λ) 的 256 个常量块不被 C20c/P_T 保持；C20c 两侧协变不能直接转成 P_T 等变，也未找到实际攻击。全空间 GF(2)-交换子/仿射等变、B_bit 精确值、全轮 trail 与 EM 定理级工作仍 OPEN。详见 [G3.2 报告](review/G3.2_REPORT.md) 与 [裁判](review/G3.2_REFEREE.md)。
- **G3.3 第三轮（已做，**B_byte/B_lin=20 已闭合**，整体仍 PARTIAL / OPEN、NO-GO for G4）**：用**正确的 3 次转移、48 组线约束**重新建模活动性松弛（304 个二元变量、433 条约束）。HiGHS 1.16.1 与 OR-Tools CP-SAT 9.15.6755 两个求解器、g33-code/g33-milp/裁判三套独立建模，均给出 **Optimal 20（dual bound 20、gap 0）/ K=19 Infeasible**；无 WLOG 版本亦为 20；证明是 computer-assisted/solver-certified（非 DRUP 日志），裁判逐项审查模型 soundness 后确认 **`B_byte(Λ)=B_lin(Λ)=20` 闭合**。真实上界见证仍是 `0e090d0b||0^60`（4+16=20）。`B_bit` 新上界 **32**（CMS 独立见证 22+10，两种独立实现复算；字节重量 12+8=20），下界由 `wt_bit≥wt_byte` 得 20，因此当前 **`20≤B_bit≤32`、OPEN**；K=31 为 UNKNOWN，无 UNSAT/证书。直接 SAT/CNF 路线 28 次超时+1 次崩溃，全部 UNKNOWN，不提供下界；旧错误编码产物被隔离且不得引用。全空间 GF(2)-对称/不变子空间分类、B_bit 精确值、全轮 trail 与 EM 定理级工作仍 OPEN。详见 [G3.3 报告](review/G3.3_REPORT.md) 与 [裁判](review/G3.3_REFEREE.md)。
- **G3.4 第四轮（已做，整体仍 PARTIAL / OPEN、NO-GO for G4）**：**全空间 GF(2)-线性对称 CLOSED**——若置换 h 的 0-轨道张成 F2^512，则与 h 交换的所有 GF(2)-线性映射只有 I，且 h 的 GF(2)-线性不变子空间只有 {0},V。独立证书与裁判重算：C20c/C20c⁻¹ 前 513 个 0-轨道点秩 512；P_T/P_T⁻¹ 前 514 个点秩 512；故 `C_GF2(C20c)=C_GF2(P_T)={I}`、与 `C_GF2(Λ)` 的两交集为 {I}，线性不变子空间只有平凡。覆盖所有 512×512 GF(2)-线性映射（含不可逆/低秩）；**仿射/两侧等变与非线性对称仍 OPEN**（小反例表明线性闭合不意味着仿射只有平移）。Λ 的 GF(2)-不变子空间精确总数已用子模计数 DP 算得（Fix(Λ) 的子空间 417,199），逐项分类仍 OPEN。**B_bit 仍 OPEN [20,32]**：K=31 的 24 个 CMS 原生 XOR 运行（约 31,000 thread-seconds/8.6 thread-hours）与多个 CP-SAT 900 s 配置全部 UNKNOWN，无 UNSAT、无 <32 见证；`B_bit≥20` 已无条件成立，要闭合需证 K=31 UNSAT（即得 B_bit=32）或找到 <32 见证。EM 初稿的 H1/H2 条件归约因循环/无 formal game 被裁判驳回并撤回，EM 定理级归约未完成；全轮 20 轮 trail 只有 toy 验证，无 20 轮结果。详见 [G3.4 报告](review/G3.4_REPORT.md)、[对称](review/G3.4_SYMMETRY.md)、[SAT](review/G3.4_BIT_SAT.md)、[MILP](review/G3.4_BIT_MILP.md)、[EM](review/G3.4_EM.md)、[TRAIL](review/G3.4_TRAIL.md) 与 [裁判](review/G3.4_REFEREE.md)。
- **G3.5 EM 定理级（已做，PARTIAL/OPEN）**：严格给出经典自适应 EM-PRP game（E/E⁻¹/P/P⁻¹），确认随机 P + 独立均匀白化密钥下 t=1 紧阈值约 2^256、条件 q_E q_P≈2^512；证明随机 P 且**无 P oracle** 时 E 对任意固定/相关白化密钥仍精确为均匀随机置换（有 P oracle 时不成立）。**任何固定公开 P 的相对随机置换 PRP 优势在 Q=1 时已 ≥1−2^{-n}**，因此旧“P_T 的 PRP 假设下条件归约”是空洞的并已撤回；P=identity 时两次 E 查询可区分，说明不存在对所有固定公开 P 成立的通用 EM 小界，实际 P_T 必须做具体 PRP/全轮分析。仅保留条件命题：若把 P_T 建模为独立均匀公开随机置换且 HKDF 输出满足 KI，则 EM 界为 `Adv^KI + Adv^EM_ideal`（非实际定理）；在 trio KI 下 suite-5 AEAD 条件界不含 EM 加性项，无可分离端到端增益。**密钥审计更正**：`H_full=SHA-256(完整Header)` 含由 raw AK 计算的 `header_tag`，不是独立公开盐；raw AK 还有 header_tag 用途，联合假设须纳入至少四用途。详见 [G3.5 EM 报告](review/G3.5_EM_REPORT.md)、[理论](review/G3.5_EM_THEORY.md)、[文献核对](review/G3.5_EM_LIT.md)、[实例/组合](review/G3.5_EM_INSTANCE.md)。
- **G3.6 B_bit 六方案并行（已做，PARTIAL/OPEN，NO-GO for G4）**：用户批准后同时执行六条线。**B_bit 仍 OPEN [20,32]**；P5 证明 **C_bit 是偶码**（Λ 的 512 列重量全奇），故 B_bit 必偶、K=31 等价于 K≤30，已用于 P1/P2/P3。P1 的 24 个 cube（固定首个活跃字节、s=wt_byte(x)=1..3）在 K≤30 下 UNSAT 并生成 24 个 DRUP（20,448,545 行），独立 RUP 检查 9/24 PASS、15 待完成、0 失败；s≥4 的 >90% cube 网格未证，**不是全空间结论**。P3 生成 13,067 条合法 Benders 支撑割（2,245 轨道，全部 s+t=20），加回主问题仍 Optimal 20；P2 的 8 个 RC2 MaxSAT 配置无终态（partial lb≤17<20 不作下界），K≤30 决策 SAT 超时；P4 完成代数线型修正/有限枚举，P6 约 8,170 单核秒（23 runs，墙钟16–22分钟）未找到 <32 见证。独立裁判确认偶码/局部 DRUP/割合法性，G3.6 PARTIAL/OPEN；无新下界、无 <32 见证、未改生产二进制。详见 [G3.6 报告](review/G3.6_REPORT.md)、[P1](review/G3.6_P1_SAT.md)、[P2](review/G3.6_P2_MAXSAT.md)、[P3](review/G3.6_P3_DECOMP.md)、[P4](review/G3.6_P4_ALGEBRA.md)、[P5](review/G3.6_P5_CODE_LP.md)、[P6](review/G3.6_P6_SEARCH.md)、[裁判](review/G3.6_REFEREE.md)。
- **未完成**：G3 全范围（B_bit 精确值、完整 GF(2)-线性交换子/仿射等变分类、全轮差分/线性/积分/代数 trail 概率界、全局固定点/短环证明、滑动/相关密钥/多盐、EM 定理级归约、统计功效/多重校正）；G4 独立人类评审、G5 组合/外部审计。T64-2 仍显式实验，**不默认、不晋升**。任何“T64-2 已通过验证/比 T1 更强/后量子 PRP”的说法都不成立。

## 安全边界

**能说的**：A2-S 在 X-Wing、HKDF、XChaCha20-Poly1305、Argon2id 及组合假设成立时提供归档机密性/完整性与多接收者封装；A2 不产生新的底层原语（除隔离的 T64-2 研究候选）。门限份额的隐私在未来若实现可单独称为信息论性质（本轮不实现）。

**范围外/不保证**：弱口令、Vault/私钥丢失、泄露或终端被攻陷、内存取证/交换/休眠/核心转储、同机高精度侧信道、压缩长度预言机、流量分析、长度隐藏、匿名/可否认、发送者认证、静态归档前向保密、抗整档回放/回滚、抗量子对称密码声明、门限恢复、随机访问、续写、原地改密、T64-2 任何未分析的安全属性。Vault.Close 只失效引用；vendored X-Wing 没有零化 API，内部私钥留给 GC，不保证安全擦除。

**工程安全**：沿用 A1 的先认证再解压/解释、逐帧 1 MiB 输出硬上限、严格长度/消耗/尾随/多成员检查、staging 私有创建（Windows 创建时 protected DACL）、不覆盖、不替换重命名；新命令输入/输出重叠、Vault/公钥文件严格解析、槽/hint/索引绑定、AEAD 失败路径不进入 T64-2/解压。`ExtractLimits` 等于上限允许、超过拒绝；`MaxOutputBytes` 零值 64 GiB。

## Go 库

```go
// 创建 Vault 与接收者公钥包
vaultBytes, recipient, err := argoseal.CreateVault(pass, argoseal.DefaultParams(), nil)
pubJSON, _ := recipient.Marshal()

// 发送者只持有公钥包
var ct bytes.Buffer
hdr, err := argoseal.A2Seal(&ct, plaintextReader, []*argoseal.RecipientPublic{recipient}, nil)

// 接收者解锁 Vault 后打开
v, err := argoseal.ParseVault(vaultBytes, pass, nil)
defer v.Close()
var pt bytes.Buffer
_, err = argoseal.A2Open(&pt, bytes.NewReader(ct.Bytes()), v, nil)
```

- 新导出：`CreateVault`, `ParseVault`, `(*Vault).Recipient/Close`, `RecipientPublic.Marshal`, `ParseRecipientPublic`；`A2Header/A2SealOptions/A2OpenOptions/A2UnpackOptions`；`A2Seal/A2Open/A2Pack/A2Unpack/A2Inspect/A2SelfTest`；实验 `A2XSeal/A2XOpen/A2XPack/A2XUnpack`（只读写 suite 5，不强制 CLI 实验门，集成方必须自行显著警告并默认禁用）。
- A2 读写 API 不需要口令；`A2Seal` 只要接收者公钥，`A2Open` 只要已解锁 Vault；不自动解锁/读口令。`A2Inspect` 只解析 Header（suite 4/5），不认证；`A2*` 拒绝 suite 5、`A2X*` 拒绝 suite 4。A1/T1/T1X 既有 API 不变。
- Vault 文件（`ARGVAULT`）与 A2 归档是不同格式；不要把 Vault 发给发送者（只发公钥包）。

## 测试与验证（最终 v3.0.0，2026-12-25）

| 验证 | 最终结果 | 证据 |
|---|---|---|
| Go 离线全量测试（`GOFLAGS=-mod=vendor GOPROXY=off`） | **943 个 pass 事件、100 个顶层 pass、1 个 skip、0 fail** | [test-results/go-test-summary.txt](test-results/go-test-summary.txt)、[go-test.txt](test-results/go-test.txt) |
| `go vet` | 退出 0 | [test-results/go-vet.txt](test-results/go-vet.txt) |
| A1 旧 CLI 黑盒 | **221 PASS / 0 FAIL / 1 SKIP** | [test-results/cli-blackbox.txt](test-results/cli-blackbox.txt) |
| T1/T1X CLI 黑盒 | **341 PASS / 0 FAIL / 0 SKIP** | [test-results/cli-t1-blackbox.txt](test-results/cli-t1-blackbox.txt) |
| A2/A2X CLI 黑盒 | **627 PASS / 0 FAIL / 0 SKIP**（46 用例 + 全局残留扫描） | [test-results/cli-a2-blackbox.txt](test-results/cli-a2-blackbox.txt) |
| A2 归档 `selftest` | 退出 0（A1；T1/T1X；A2 Vault/KEM 槽、A2-S/A2-X 往返与篡改） | [test-results/selftest.txt](test-results/selftest.txt) |
| 独立纯 Python A2 向量复核 | 退出 0，82+ 项 PASS（另用 Go helper 核对 X-Wing 公钥，最多 84 项） | [test-results/protocol-a2-upgrade.txt](test-results/protocol-a2-upgrade.txt)、[A2_PROTOCOL_REVIEW.md](review/A2_PROTOCOL_REVIEW.md) |
| 独立纯 Python T64-2 rev.1 复核 | 退出 0，47 项 PASS | [test-results/protocol-a2-t64-2.txt](test-results/protocol-a2-t64-2.txt) |
| 独立 A2 安全评审 | 未发现 Blocker/High/Medium；1 项 Low（Vault.Close 清零说明）已修订为准确措辞 | [A2_SECURITY_REVIEW.md](review/A2_SECURITY_REVIEW.md)、[A2_REMEDIATION.md](review/A2_REMEDIATION.md) |
| 独立 A2 CLI 测试 | 627 PASS / 0 FAIL / 0 SKIP（独立脚本 `tests/test_a2_cli.py`，最终二进制重复跑通） | 同上 CLI 证据 |
| 发布构建 | Windows 5,402,112 B；Linux amd64 5,148,832 B；离线 vendor | [dist/SHA256SUMS.txt](dist/SHA256SUMS.txt) |

**跳过项**：Windows 私有 DACL 的“宽泛父目录动态继承”测试（当前受限沙箱不能设置父目录 DACL；受保护 DACL 创建/主体/继承由另一测试覆盖）；A1 旧 CLI 的“仅大小写不同的两个源文件”在 Windows 文件系统无法创建（恶意 tar 碰撞由 Go 测试覆盖）。A2/T1 CLI 套件无跳过。 

**未验证/未完成**：T64-2 G3 全范围、G4、G5（G3.1–G3.6 均判定 PARTIAL / OPEN；B_byte/B_lin 与全空间 GF(2)-线性对称已闭合，B_bit 仍 OPEN [20,32]，G3.6 只得到 s≤3 的局部 DRUP 与偶码约束；实际 EM 安全未证明；见 [G3.1](review/G3_T64_2_REPORT.md)、[G3.2](review/G3.2_REPORT.md)、[G3.3](review/G3.3_REPORT.md)、[G3.4 报告](review/G3.4_REPORT.md)、[G3.5 EM 报告](review/G3.5_EM_REPORT.md)、[G3.6 报告](review/G3.6_REPORT.md)）；外部正式密码学审计；真实交互终端无回显；真实 Linux/macOS 完整运行；真实跨账户 Windows 宽泛父目录 ACL；独立 X-Wing 解封装的 A2 端到端协议复核（向量中 KEM 密文为合成字节 + 给定共享秘密）；跨设备性能。A2 新组合的独立协议复核缺口已在 [A2_PROTOCOL_REVIEW.md](review/A2_PROTOCOL_REVIEW.md) 记录。

## 从源码构建

要求 **Go 1.25+**（本项目最终用 Go 1.27.5 验证），依赖固定并全部在 `vendor/`：`filippo.io/mlkem768 v0.0.0-20260214141301-2e7bebc7d88d`（仅 xwing 子包）、`golang.org/x/crypto v0.32.0`、`x/sys v0.29.0`、`x/text v0.21.0`、`github.com/klauspost/compress v1.17.9`（仅 zstd 子包）。无 C 库；运行时无需网络。

```powershell
# 在 argoseal 目录；离线 vendor
go test -mod=vendor -count=1 ./...
go vet -mod=vendor ./...
go build -mod=vendor -trimpath -o dist\argoseal.exe .\cmd\argoseal
```

Linux：`GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -mod=vendor -trimpath -o dist/argoseal-linux-amd64 ./cmd/argoseal`。或运行 `scripts/build.ps1 -Go <go.exe>`（测试/vet、Windows+Linux 构建、selftest、SHA256SUMS；PowerShell 执行策略阻止时用 `powershell -ExecutionPolicy Bypass -File`）。删除 vendor 或改依赖后才需要联网 `go mod tidy && go mod vendor`；Go 1.25 后旧构建说明不再适用。

## 目录

```text
argoseal/
  README.md                      本说明
  docs/SPEC.md                   A1 规范
  docs/SPEC-T1.md                T1/T1X 规范
  docs/SPEC-A2.md                A2/Vault/T64-2 冻结规范（v3.0，阶段 1）
  docs/vectors.json / vectors-t1.json / vectors-a2.json / vectors-a2-t64.json
  design/ design-t1/ design-t2/  A1、T1、A2 设计与红队过程
  review/                        独立安全/协议复核、T64-2 验证、处置报告
  lab-t1/                        压缩基准源码与结果
  format.go kdf.go ...           A1 实现（保留）
  t1_*.go                        T1/T1X（保留）
  a2_format.go a2_vault.go       A2 Header、Vault、X-Wing 接收者槽
  a2_stream.go a2_archive.go     A2 流式 AEAD/压缩帧、pack/unpack
  a2_selftest.go                 A2/A2-X 自测
  t64_2.go                       T64-2 / TEM-512 rev.1（实验）
  cmd/argoseal/                  CLI（A1/T1/T1X/A2/A2X）
  cmd/t64lab/                    T64-2 G0–G2 验证 harness
  internal/privatefs/            平台私有 staging 创建
  tests/                         独立 Python CLI 黑盒：A1/T1/T1X/A2
  examples/                      公开演示归档与说明
  vendor/                        离线 Go 依赖（含 zstd、mlkem768/xwing）
  dist/ release/ scripts/        发布二进制、压缩包、构建脚本
  test-results/                  最终 v3 测试日志与独立复核输出
```

## 相关文档

- [A2 规范](docs/SPEC-A2.md) · [A2 KAT/Header 向量](docs/vectors-a2.json) · [T64-2 rev.1 向量](docs/vectors-a2-t64.json)
- [A2 阶段 1 处置与残余风险](review/A2_REMEDIATION.md)
- [A2 独立安全评审](review/A2_SECURITY_REVIEW.md) · [A2 独立协议复核](review/A2_PROTOCOL_REVIEW.md) · [T64-2 验证报告](review/A2_T64_2_VALIDATION.md) · [G3.1 报告](review/G3_T64_2_REPORT.md) · [G3.2 报告](review/G3.2_REPORT.md) · [G3.3 报告](review/G3.3_REPORT.md) · [G3.4 报告](review/G3.4_REPORT.md) · [G3.5 EM 报告](review/G3.5_EM_REPORT.md) · [G3.6 报告](review/G3.6_REPORT.md)
- [A2 升级提案](design-t2/00-upgrade-proposal.md) · [架构设计](design-t2/01-axiom-architecture.md) · [红队评审](design-t2/02-redteam.md)
- [T1/T1X 规范](docs/SPEC-T1.md) · [T1 安全评审](review/T1_SECURITY_REVIEW.md) · [T1 处置](review/T1_REMEDIATION.md) · [A1 规范](docs/SPEC.md)
- [示例说明](examples/README.md) · [最终测试记录](test-results/README.md)

版本：`argoseal 3.0.0`；格式：A1 v1/suite 1，T1/T1X v2/suite 2/3，A2/A2X v3/suite 4/5（A2X 与 T1X 为实验/不默认）。
