# A2 / Axiom 阶段 1 评审处置与验证结论

日期：2026-12-25  
基线：[SPEC-A2](../docs/SPEC-A2.md)（v3.0 冻结实现基线，T64-2 rev.1）  
输入：[A2 安全评审](A2_SECURITY_REVIEW.md)、[A2 协议复核](A2_PROTOCOL_REVIEW.md)、[T64-2 验证报告](A2_T64_2_VALIDATION.md)、[红队评审](../design-t2/02-redteam.md)。

## 1. 结论

阶段 1 已完成：**A2-S 稳定平面（Vault + X-Wing 多接收者 + T1 压缩/AEAD）**、**A2-X 实验平面（T64-2/TEM-512 rev.1，suite 5，显式 `--experimental`）**、T64-2 验证 harness 与 G0–G2 证据、CLI/测试/文档/构建均已落地。

**T64-2 未通过 G3–G5，不进入默认或产品化。** T64-1/T1X（suite 3）继续作为旧实验基线保留。A2 新格式、Vault 与 T64-2 都未经外部正式密码学审计。

| 项目 | 结论 |
|---|---|
| 独立安全评审（A2 阶段 1） | **未发现 Blocker/High/Medium**；1 项 Low（Vault.Close 的清零说明过强）已修订为准确注释和文档 |
| 独立协议复核（A2 向量 + T64-2 rev.1） | **未发现不一致**；A2 向量复核 82–84 项 PASS，T64-2 rev.1 47 项 PASS |
| T64-2 G0/G1（自动化实现子集） | KAT/双射/逆/边界/尾部/输入不变/性能基线通过；rev.0 的结构性零固定点被发现并修订为 rev.1 |
| T64-2 G2（统计/结构初步观察） | 指定样本的雪崩、偏差、零固定点、特定旋转/平移对称性探针已做；**只是初步观察，不是安全证明** |
| T64-2 G3–G4（完整密码分析/公开专家评审） | **未完成**（未做 MILP/SAT/SMT 差分/线性界、积分/代数/完整不变子空间/区分器/相关密钥/量子等分析；未委托人类专家） |
| T64-2 G5/G6（组合审计/产品晋升） | **未开始**；仍显式实验，不默认 |
| A2-S 生产可用性 | 代码/测试/评审通过（受下列残余风险约束）；没有外部审计；Go 工具链提升至 1.25+（构建用 1.27.5） |

## 2. 评审发现与处置

### A2-L1（Low）：`Vault.Close` 未真正清零 X-Wing 私钥

原实现注释称“wipes best-effort private key state”，但实际只置空 `v.dk` 和清公开字段；vendored `filippo.io/mlkem768/xwing` 的 `DecapsulationKey` 没有暴露清零 API，内部种子/ML-KEM 与 X25519 私钥留给 Go GC。影响仅限内存取证/交换/转储，不是认证/流程缺陷。

处置：修改 `a2_vault.go` 中 `Vault.Close` 注释与文档，明确它是**失效引用、尽力而为**，不保证安全擦除；调用者需要内存取证抗性时使用 OS 级保护（锁定内存、加密 swap、禁用 core dump）。没有上游零化 API，未伪造清零能力。Vault 的显式临时 secret 副本（口令规范化、Argon2id 输出、HKDF 密钥、seed/JSON 明文等）仍按现有代码尽力清零。

### P1（非阻断）：A2Inspect 的 `limits` 参数未使用

A2 Header 没有 KDF 成本参数；A2Inspect 只读 Header 并执行固定结构/槽数硬界（≤309,312 字节），不进行 Argon2id/KEM，因此无需 Limits。这是设计如此，非缺陷。

### T64-2 rev.0 的零固定点 → rev.1

首次 G0/G2 实现与独立 Python 参考对拍发现：无常量注入时 `C20(0)=0`、`Λ_tensor(0)=0`，所以原候选 `P_T(0)=P_T^{-1}(0)=0` 是**结构性**零固定点，不是随机置换偶发。虽然单个固定点不构成对 Even–Mansour 的实际攻击，但它使“公开置换近似理想随机”的启发式更弱；原始规范已被修订为 **rev.1**：

```
RC = SHAKE256("ARGSEAL3/tensor64-v2/perm-const/v1" || 0x00, 128)
RC0=RC[0:64], RC1=RC[64:128]
C20c(X) = C20(X xor RC0) xor RC1
P_T(X) = C20c(Λ_tensor(C20c(X)))
```

`C20c^{-1}` 和 `P_T^{-1}` 相应定义；K_in/K_out、EM 与帧位置不变；rev.1 的 `P_T(0)=696e15b8...afd45c` 非零（4 个样本无固定点，但不声称无固定点）。所有测试/KAT/验证脚本已按 rev.1 重算；旧 rev.0 KAT 只作为修订历史，不进入测试期望。

### P2（非阻断）：独立协议复核覆盖缺口

独立协议复核确认了 A2 Header/HBIND/H_full/header_tag/slot KDF/K_aead/K_in/K_out 向量与 T64-2 rev.1，但明确未做：(a) 真实 A2-S 归档的独立完整 X-Wing 解封装端到端认证（X-Wing 解封装依赖固定库；向量中的 kem_ct 是合成字节 + 给定共享秘密）；(b) Vault 格式/KDF/口令的实际独立复算；(c) A2 CLI 负向/篡改矩阵（由独立 CLI 套件覆盖，非协议复核者）。这些限制保留在 [A2_PROTOCOL_REVIEW.md](A2_PROTOCOL_REVIEW.md) §5；A2 下轮若进入外部审计，应补上独立 X-Wing 实现和真实归档端到端复核。

## 3. T64-2 验证状态（不得过度解读）

**可以说的**
- rev.1 的 Go 实现与两个独立 Python 参考（`review/t64lab/t64v2_ref.py`、`review/a2verify/verify_t64_2.py`）在 C20/C20c/Λ_tensor/P_T/EM/KAT 上算术一致；正逆、尾部、输入不变、边界、fuzz 种子通过。
- 单线程 16 MiB 基准（含分配/拷贝）forward 约 39.5 MB/s、inverse 约 42.4 MB/s；具体机器/日志见验证报告。
- G2 的特定样本：雪崩 mean=256.1279 / stddev 11.2164（4096 样本，512 bit 理想均值 256）；bit bias 8192 样本接近 0.5；独立 Python 参考对 rev.1 的公开置换/固定点探针一致；C20 的已知列旋转不变性在 C20c/Λ/P_T 上测试的特定 λ 不再交换；15 个网格平移探针中 P_T 未检测到交换。
- T64-2 失败/修订的历史（rev.0 零固定点）已公开记录。

**不能说的**
- T64-2 “安全”“已验证”“门禁通过”“比 T64-1 更强”“后量子 PRP”；G3–G5 尚未完成，且即使自动化全绿也不能代替密码分析。
- 雪崩/偏差/交换性阴性只针对样本/特定映射，不能推出无其他低秩交换子、不变子空间、统计偏差、区分器或密钥恢复攻击。
- Even–Mansour 的经典理想置换模型界不等于实际 `P_T` 的证明；白化密钥由 256-bit AK 派生，熵上限是 256 bit；对量子叠加查询经典界不适用。
- T64-2 在标准 AEAD 内部不提供可分离的端到端安全增益，不能替代 XChaCha20-Poly1305。

**下一步建议（需用户另确认）**：为 TEM-512 rev.1 定义 G3 的预登记分析范围（缩轮与全轮的差分/线性 trail、积分/division property、代数次数、不变子空间/低秩交换子、相关密钥、EM 假设检查），再安排独立密码学者做 G4；在此之前保持 suite 5 显式实验。没有过 G3/G4 之前不投入 G5/G6，也不调整默认。

## 3A. G3.1 第一轮后续结果（2026-12-25，分析更新）

之后按用户确认进入 G3 第一轮，产物见 [G3.1 报告](G3_T64_2_REPORT.md)、[结构子报告](G3_T64_2_STRUCTURE.md)、[自动/缩轮子报告](G3_T64_2_AUTOMATED.md) 与 [独立裁判](G3_T64_2_REFEREE.md)。判定：**G3 = PARTIAL / OPEN，NO-GO for G4**；在已检窄范围内未发现实际可利用且优于通用界的区分器/密钥恢复，但范围远未闭合，且裁判抓出并更正了“Λ 整体分支数 65/任意非零输入全扩散”的错误（正确：单字节子集 65；整体 B(Λ)≤20；精确值未知；Λ 有 256 个常量固定块）。rev.1 已知 λ 不交换不能排除所有旋转/协变攻击；EM 归约的 P_T 理想化、HKDF 同源 256-bit AK 熵上限、相关密钥/多盐/量子等前提仍未完成定理级工作。T64-2 继续 EXPERIMENTAL，不进入 G4/G5/G6。该分析没有修改生产代码或发布二进制；`docs/SPEC-A2.md` 与 v3.0.0 二进制保持不变。

## 3B. G3.2 并发验证后续结果（2026-12-25，分析更新）

随后按用户指示并发分析 Λ 分支数与线性对称。产物见 [G3.2 报告](G3.2_REPORT.md)、[分支 A（已勘误）](G3.2_BRANCH.md)、[独立分支 B](G3.2_BRANCH_INDEPENDENT.md)、[对称分类](G3.2_SYMMETRY.md)、[对抗验证](G3.2_ATTACK.md)、[独立裁判](G3.2_REFEREE.md) 与 `review/g3/referee2/`。判定仍为 **G3 = PARTIAL / OPEN，NO-GO for G4**；T64-2 保持 EXPERIMENTAL、默认关闭。

- **分支数**：`B_byte(Λ)` 仍只证 `[2,20]`、精确值 OPEN；`B_lin=B_byte` 同样 OPEN；`B_bit(Λ)` 无条件 `[2,34]`、OPEN。A 组曾宣称用活动性 CNF + DRUP 证明 `B_byte=20`，独立裁判发现脚本把三个 mode 在每对相邻层间重复施加（144 组而非正确 48 组线约束），该 CNF 过度约束、连重量 20 见证也不满足；旧 UNSAT/DRUP 只对应错误公式，已撤回并改名 `INVALID_overconstrained_*`；正确 48 组修正脚本未重新求解。B 组完整 XOR/CryptoMiniSat 模型在 K=19 多次 300 s 超时（UNKNOWN），K=20 SAT 见证一致为 20。**并发独立验证在此处阻止了错误“精确值”进入报告。**
- **对称**：Λ 在 F256 上是单个 64 阶 Jordan 块，`C_F256(Λ)≅F256[ε]/(ε^64)` 维数 64，F256-线性不变子空间恰有 65 个链；GF(2)-线性中心化子同构于 `M8(F2[ε]/(ε^64))`、维数 4096；`C_F256(Λ)∩C(C20c)=C_F256(Λ)∩C(P_T)={I}`；1536 个字网格仿射置换中 C20c/P_T 仅恒等；Fix(Λ) 的 256 个常量块不被 C20c/P_T 保持；C20c 两侧仿射协变 `d,e` 不能直接扩展为 P_T 等变。全空间 GF(2)-交换子/仿射等变分类与 GF(2)-不变子空间格仍 OPEN。
- **对抗验证**：未在所检有限族发现实际可利用区分器/密钥恢复；对 EM–C20c（非 P_T）存在依赖秘密 K1 的两侧自相似，P_T 不保留该协变；Fix(Λ) 不可直接转用；EM 归约前提/多盐/相关密钥/量子等仍未完成定理级工作。任何“未发现”都不是安全性证明。
- 本轮仍未修改生产代码、SPEC、KAT 或 v3.0.0 发布二进制；分析工具 z3/PySAT 不进入产品依赖与发布包。

## 3C. G3.3 后续结果（2026-12-25，分析更新）

之后继续按预登记修复 48 组活动性约束并重解；产物见 [G3.3 报告](G3.3_REPORT.md)、[code 路线](G3.3_CODE.md)、[MILP 路线](G3.3_MILP.md)、[SAT 路线](G3.3_SAT.md)、[B_bit](G3.3_BIT.md)、[独立裁判](G3.3_REFEREE.md) 与 `review/g3/referee3/`。判定：**G3.3 = PARTIAL / OPEN；G3 总判定仍 PARTIAL / OPEN、NO-GO for G4；T64-2 保持 EXPERIMENTAL、默认关闭**。

- **B_byte/B_lin 闭合**：使用正确的 3 次转移、48 组 MDS 活性约束（304 个二元变量、433 条约束）。HiGHS 1.16.1 与 OR-Tools CP-SAT 9.15.6755 两个求解器、g33-code/g33-milp/裁判三套独立建模均得到 **Optimal 20（dual bound 20、gap 0）** 或 **K=19 Infeasible**；无 WLOG 版本亦为 20。裁判逐项审查约束/索引/WLOG，并独立重建模型复跑确认。此前 [G3.2 报告](G3.2_REPORT.md) 的 `[2,20] OPEN` 分支数结论由本结论取代。证据等级为 **computer-assisted / solver-certified MILP**（非 DRUP 日志），模型/日志/脚本已保留；真实上界见证仍是 `0e090d0b||0^60`（4+16=20）。
- **B_bit 仍 OPEN**：新上界 **32**（CMS 原生 XOR 独立见证 22+10，两种独立实现复算；同一见证字节重量 12+8=20）；由 `wt_bit≥wt_byte` 且 B_byte=20 得无条件下界 20，故当前 **`20≤B_bit≤32`**。K=31 75s UNKNOWN；无 K=31 UNSAT/证书。G3.2 的 `[2,34]`/旧 [20,34] 上界由 [20,32] 取代。
- **SAT/CNF 路线**：正确 48 组 CNF 的 K=19 两轮共 28 次超时 + 1 次崩溃，全部 UNKNOWN，不贡献下界；早期“无条件 AtLeast5”错误编码产物隔离于 `INVALID_unconditional_zline/`，不得引用。
- **对称/对抗**：本轮未产生新的全空间 GF(2)-线性/仿射交换子、不变子空间格或全轮 trail/EM 定理结果，均仍 OPEN；没有新的实际攻击结果。
- 仍未修改生产代码、SPEC、KAT 或 v3.0.0 发布二进制；分析用求解器依赖均不进入产品/发布包。

## 3D. G3.4 后续结果（2026-12-25，分析更新）

继续按预登记推进 B_bit 精确闭合与全空间对称/EM 定理级工作；产物见 [G3.4 报告](G3.4_REPORT.md)、[对称](G3.4_SYMMETRY.md)、[B_bit SAT](G3.4_BIT_SAT.md)、[B_bit MILP](G3.4_BIT_MILP.md)、[EM](G3.4_EM.md)、[TRAIL](G3.4_TRAIL.md)、[裁判](G3.4_REFEREE.md) 与 `review/g3/referee4/`。判定：**G3.4 = PARTIAL / OPEN；G3 总判定仍 PARTIAL / OPEN、NO-GO for G4；T64-2 保持 EXPERIMENTAL、默认关闭**。

- **全空间 GF(2)-线性对称 CLOSED**：轨道张成定理——若置换 h 的 0-轨道张成 F2^512，则 C_GF2(h)={I} 且 GF(2)-线性 h-不变子空间只有 {0},V。证书与裁判独立重算：C20c/C20c^-1 前 513 个点、P_T/P_T^-1 前 514 个点 rank=512；故 C_GF2(C20c)=C_GF2(P_T)={I}、与 C_GF2(Λ) 的交集均 {I}，线性不变子空间只有平凡。覆盖全部 512×512 线性映射（含不可逆/低秩）；**仿射/两侧等变、非线性共轭仍 OPEN**（小反例表明线性闭合不意味着仿射只有平移）。这取代 G3.2/G3.3 中“全空间线性对称 OPEN”的状态。Λ 的 GF(2)-不变子空间精确总数已求得（子模计数 DP，Fix(Λ) 子空间数 417,199），逐项分类仍 OPEN。
- **B_bit 仍 OPEN [20,32]**：24 个 K=31 CMS 原生 XOR 运行（约 31,000 thread-seconds/8.6 thread-hours）与多个 CP-SAT 900 s 配置全部 UNKNOWN，无 UNSAT、无 <32 见证；`B_bit≥20` 已无条件成立，要闭合需 K=31 UNSAT（即得 B_bit=32）或更低位级见证。不接受把 timeout/UNKNOWN 或旧不 sound 松弛当证明。
- **EM 定理级**：标准理想随机置换/独立均匀白化密钥下的条件命题已整理，但与实际 T64-2（P_T 固定公开、K_in/K_out 同源 256-bit AK、HKDF、多盐/相关密钥/量子）存在本质差距；初稿 H1/H2 条件归约被裁判指出循环/无 formal game，已撤回；EM 定理级归约未完成。**全轮 20 轮 trail** 仅 toy 验证，无 20 轮结果；不得外推。
- 仍未修改生产代码、SPEC、KAT 或 v3.0.0 发布二进制；分析求解器依赖已清理，不进入产品/发布包。

## 3E. G3.5 EM 定理级工作（2026-12-25，分析更新）

按用户指定先推进 EM 定理级工作；产物见 [G3.5 EM 报告](G3.5_EM_REPORT.md)、[理论](G3.5_EM_THEORY.md)、[文献核对](G3.5_EM_LIT.md)、[实例与组合](G3.5_EM_INSTANCE.md)、`review/g3/em2*/`。判定：**EM 子项 PARTIAL / OPEN；实际 T64-2 EM 安全仍未证明；G3 总判定仍 PARTIAL / OPEN、NO-GO for G4；T64-2 EXPERIMENTAL/默认关闭**。

- **可证/已核对**：经典 EM-PRP game 定义（E/E^-1/P/P^-1）；随机 P 且无 P oracle 时 E 对任意（甚至固定/相关）白化密钥仍精确为均匀随机置换；随机 P+独立均匀密钥下 t=1 紧阈值约 2^256、条件 q_E q_P≈2^512（CS14/DKS12/ABKM22 等文献核对；未锁定精确常数/定理号）。
- **关键否证**：任何固定公开 P 的标准 PRP 优势在 Q=1 时已 ≥1−2^{-n}（查 O(0) 是否等于公开 P(0)），所以 G3.5 初版“P_T PRP 假设下的条件归约”是空洞的并已撤回；P=identity 的两次 E 查询反例说明不存在对所有固定公开 P 的通用 EM 小界。实际 P_T 必须做具体 PRP/全轮分析，标准随机-P 定理不能直接用。G3.4 的 H1/H2 也继续撤回。
- **仅理想化条件命题**：若把 P_T 建模为独立均匀公开随机置换并假设 KI，则 EM 界 = KI + random-P EM；在 trio KI 下 suite-5 AEAD 条件界不含 EM 加性项，无可分离端到端增益；KI/完整 archive 组合/P_T 随机建模都未证。
- **密钥审计更正**：H_full=SHA-256(完整 Header) 含由 raw AK 计算的 header_tag，故 H_full 不是独立于 AK 的公开盐；raw AK 至少用于 header_tag、K_aead、K_in、K_out 四用途；G3.4 关于“公开盐/H_full 独立”的隐含说法须更正。HKDF Extract 公开盐/秘密 message 的联合 PRF 假设跨 SHA-256/512、多盐/多用户/相关密钥均未证明。文献核对亦纠正 ML15 为单密钥共享随机 π 变体，MN21 依赖线性不变置换/rank。
- **B_bit**：本轮不执行新求解；提出 [G3.5 BIT 方案](G3.5_BIT_PLAN.md) 六条（正确分层 SAT+cube/证明日志；MaxSAT；支撑分解 Benders；低符号重码字代数分类；编码论/对偶 LP；低重见证搜索），待用户确认后再多智能体并行尝试。当前 B_bit 仍 OPEN [20,32]。
- 本轮未改生产代码/SPEC/KAT/v3.0.0 发布二进制；未执行新的 B_bit 求解。

## 3F. G3.6 六条 B_bit 方案并行（2026-12-26，分析更新）

用户批准六线并行后执行；产物见 [G3.6 报告](G3.6_REPORT.md)、[P1](G3.6_P1_SAT.md)、[P2](G3.6_P2_MAXSAT.md)、[P3](G3.6_P3_DECOMP.md)、[P4](G3.6_P4_ALGEBRA.md)、[P5](G3.6_P5_CODE_LP.md)、[P6](G3.6_P6_SEARCH.md)、[裁判](G3.6_REFEREE.md) 与 `review/g3/g36_*`、`referee6/`。判定：**G3.6 PARTIAL/OPEN；B_bit 仍 OPEN [20,32]；G3 总判仍 PARTIAL/OPEN、NO-GO for G4；T64-2 EXPERIMENTAL/默认关闭**。

- **新 sound 约束（P5）**：C_bit 是偶码（Λ 的 512 列重量 {103,127,195,255} 全奇），任何码字位重和为偶数；故 **B_bit 必偶、K=31 等价 K≤30**。裁判独立重算确认，已用于 P1/P2/P3。通用 Delsarte/权重枚举 LP 不能仅凭 (n,k) 证 d≥32；本轮无 >20 的新下界。
- **P1 局部闭合**：固定首活跃字节 w0=1..8 × 输入字节重 s=1..3 的 24 个 cube 互斥覆盖 s≤3；K≤30 下 24/24 UNSAT，CaDiCaL DRUP 共 20,448,545 行；独立 RUP 检查 9/24 PASS、15 待完成、0 失败。s≥4 的 216/240 以上网格（>90%）无结果，**不是全空间证明**。
- **P3 Benders**：3 个并行 run 各约 13.7 分钟，13,067 个支撑对（2,245 平移轨道，全部 s+t=20）的合法 no-good 割；加回主问题仍 Optimal 20，未穷尽，**无新下界**。
- **P2 MaxSAT**：8 个 RC2 配置（300s 波）全部非终态；solver partial lb 最大 17（<sound 20，且无证书）不作下界；K≤30 决策 SAT 未返回结果。软子句极性 bug 在重跑前已修复并重验。
- **P4/P6**：P4 修正线型位重表（旧污染表 deprecated）并做有限枚举/对称分析，未给出全空间证明；P6 23 runs、约 8,170 单核秒（墙钟16–22分钟）没有 <32 见证（阴性不构成下界）。
- **裁判**：六线全部执行且总体远超十分钟；P5 单线约 4 分 35 秒，是预登记“每条 10 分钟”的单项例外（整体不影响结论）。偶码/局部 DRUP/割合法性经独立复核；无新下界、无 <32 见证。生产代码/SPEC/KAT/v3.0.0 二进制未改。

## 4. 最终验证（2026-12-25，v3.0.0 最终剥离二进制）

环境：Windows 10 19045 x64，Ryzen 9 5900X，Go 1.27.5（模块声明 go 1.25.0），内置 Python 3.12.14；离线 `GOFLAGS=-mod=vendor GOPROXY=off`、独立 GOMODCACHE/GOCACHE。

| 验证 | 结果 | 证据 |
|---|---|---|
| Go 全量离线测试 | 退出 0；**943 个 pass 事件、100 个顶层 pass、1 个 skip、0 fail** | [test-results/go-test-summary.txt](../test-results/go-test-summary.txt)、[go-test.txt](../test-results/go-test.txt) |
| `go vet -mod=vendor ./...` | 退出 0 | [test-results/go-vet.txt](../test-results/go-vet.txt) |
| A1 旧 CLI 黑盒 | **221 PASS / 0 FAIL / 1 SKIP** | [test-results/cli-blackbox.txt](../test-results/cli-blackbox.txt) |
| T1/T1X CLI 黑盒 | **341 PASS / 0 FAIL / 0 SKIP** | [test-results/cli-t1-blackbox.txt](../test-results/cli-t1-blackbox.txt) |
| A2/A2X CLI 黑盒 | **627 PASS / 0 FAIL / 0 SKIP**（46 用例 + 全局残留扫描，约 20 s） | [test-results/cli-a2-blackbox.txt](../test-results/cli-a2-blackbox.txt) |
| `argoseal.exe selftest` | 退出 0（A1；T1/T1X；A2 Vault/KEM 槽、A2-S/A2-X 往返与篡改） | [test-results/selftest.txt](../test-results/selftest.txt) |
| 独立 A2 向量复核（纯 Python） | 退出 0，82+ 项 PASS（无 Go helper 时） | [test-results/protocol-a2-upgrade.txt](../test-results/protocol-a2-upgrade.txt)、[A2_PROTOCOL_REVIEW.md](A2_PROTOCOL_REVIEW.md) |
| 独立 T64-2 rev.1 复核（纯 Python） | 退出 0，47 项 PASS | [test-results/protocol-a2-t64-2.txt](../test-results/protocol-a2-t64-2.txt) |
| 独立 A2 安全评审 | 无 Blocker/High/Medium；Low 已处置 | [A2_SECURITY_REVIEW.md](A2_SECURITY_REVIEW.md) |
| 离线发布构建 | 退出 0；Windows 5,402,112 B，Linux amd64 5,148,832 B | [dist/SHA256SUMS.txt](../dist/SHA256SUMS.txt) |
| A1/T1/T1X 旧 KAT/向量抽查 | 仍通过（旧 T1 验证脚本 83/39 项退出 0；旧 CLI 套件通过） | [test-results/](../test-results/README.md) |

最终哈希：
- Windows `argoseal.exe`：`40f698e9121b28d9ca3c21c6c07397f0927282a3838660e68850fc79a710835a`
- Linux `argoseal-linux-amd64`：`1c834030ad9a40eb6af57ceaf6c6327a6dd03f2314a2098d78264d527a355adb`

跳过项：`TestWindowsPrivateDACLIsNotInheritedFromBroadParent`（当前受限沙箱不能设置宽泛父目录 DACL；受保护 DACL 创建/主体/继承由另一 Windows ACL 测试覆盖）。旧 CLI 套件的大小写差异源文件子用例在 Windows 文件系统无法建立，跳过。A2/T1 CLI 套件无跳过项。

## 5. 残余风险与声明纪律

1. **无外部正式审计**：A2-S、Vault、X-Wing 组合、Go 1.27 适配与 T64-2 都只有 AI 子智能体独立复核，不等于人类密码学正式审计或产品认证。
2. **T64-2 仍是实验**：G3–G5 未完成；不得用于真实高价值秘密；suite 5 必须显式 `--experimental`，不得在默认命令/默认 UI 暴露；通过 G3/G4 之前不讨论主路径晋升。
3. **X-Wing**：使用固定伪版本 `filippo.io/mlkem768 v0.0.0-20260214141301-2e7bebc7d88d` 的 X-Wing 子包；X-Wing 仍为 Internet-Draft 不是 RFC；不是发送者认证 KEM；X25519 + ML-KEM-768 的混合组合安全性依赖规范/实现与标准假设，A2 新组合需评审。Go 1.25+（构建用 1.27.5）替代了原先 Go 1.20 构建基线，影响旧平台交叉构建/供应链。
4. **Vault 是新的单点**：丢失 Vault/口令且无备份即不可恢复；无门限/恢复进入核心；Vault 是本地文件，终端/恶意软件/备份泄露是范围外；Vault.Close 不保证安全清零。
5. **没有静态归档前向保密**：未来 X-Wing 私钥泄露可解开写给该身份的历史归档；AK 每归档随机不等于前向保密。没有发送者认证、匿名槽、整档抗回滚、抗重放、门限、随机访问或收件人撤销追溯。撤销只影响未来新 generation。
6. **压缩侧信道**：T1 压缩仍泄露与明文可压缩性相关的长度信息；交互式/可注入场景用 `--compress none`；A2 未改变这一点。
7. **A2 槽开销**：~1.2 KiB/接收者，Header 上限 256 槽；大量接收者会放大 Header 与解封装尝试次数；上限与 DoS 预算已有硬界。单接收者 Header 约 1.3 KiB。
8. **A2-X 组合不声称更高安全**：T64-2 在标准 AEAD 内，不增加可分离的端到端安全声明；T64-2 的 256-bit AK 熵上限、非 PQ-PRP、G3–G5 开放必须保留在文档中。
9. **跨平台**：Windows 10 amd64 实际运行；Linux amd64 构建/测试交叉编译通过但未在 Linux 运行；macOS/Darwin 构建未在本轮新依赖下重跑；真实终端无回显口令交互未自动化。
10. **T64-2-A（4D 宽 SPN）未实现**，只作为候选失败的备选研究；门限 Vault、ML-KEM-1024、自组合 combiner 均未实现。

## 6. 推荐下一步

- 把本阶段结果交用户确认是否进入 **T64-2 G3 正式分析**（预登记范围、缩轮/全轮分析、自动化工具、独立人类评审），或先冻结 A2-S + T64-2 实验版做外部安全评审。
- 任何 G3/G4 失败都停止晋升并记录；不通过加轮数/加常数掩盖失败。
- 在外部审计/真实 Linux 运行/交互式终端验收完成前，不写“已审计/已证明/极端安全/抗量子/更强”。
