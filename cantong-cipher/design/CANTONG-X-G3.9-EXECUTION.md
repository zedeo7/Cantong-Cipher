# Cantong-X G3.9 执行结果：小步快跑的一轮

**日期：** 2026-12-26  
**状态：** 执行结果汇总；报告与脚本已落地，生产代码/格式未改。  
**总判定：** G3.9 = **PARTIAL / OPEN**；G4 仍 **NO-GO**；T64-2 仍 **EXPERIMENTAL / suite 5 / 默认关闭**。没有任何新 suite 可以冻结或实现。

本轮按 [G3.9 研究计划](CANTONG-X-G3.9-PLAN.md) 分六个执行方向 + 两个独立复核方向并行推进。

## 1. 结果一览

| 工作包 | 结论 | 证据/产物 | 是否达到继续门槛 |
|---|---|---|---:|
| P0-A EM 白化密钥（X-Seed） | **BLOCKER，原修复主张撤回** | `argoseal/review/G3.9_XSEED_EM.md`、`G3.9_EM_REDTEAM.md`、`g39_em/`、`g39_em_redteam/` | 否；G4 NO-GO |
| P0-B X-Seed 新信封 | **BLOCKER / UNRESOLVED，不能冻结 suite 6** | `argoseal/review/G3.9_XSEED_ENVELOPE.md`、`g39_envelope/` | 否；不实现 |
| P1-A 缩轮 ARX trails | **INCOMPLETE / PARTIAL / BLOCKED / OPEN** | `argoseal/review/G3.9_REDUCED_ROUND_TRAILS.md`、`g39_trails/` | 否；没有 r≤3 的界/校准 |
| P1-B Λ 张量层活跃路径 | **独立复核通过（勘误后）；仅边界必要条件** | `argoseal/review/G3.9_TENSOR_TRAILS.md`、`G3.9_TENSOR_REFEREE.md`、`g39_tensor/`、`g39_tensor_referee/` | 不进入 G4；无全轮概率界 |
| P2 仿射对合/受约束对称 | **有限类 NEGATIVE；建议停止该搜索线** | `argoseal/review/G3.9_AFFINE_INVOLUTIONS.md`、`g39_affine/` | 否；全空间仍 OPEN |
| 独立总体复核 | **G3.9 PARTIAL/OPEN；无未闭合审稿错误** | `argoseal/review/G3.9_REFEREE.md`、`g39_referee/` | 不可进入 G4/G5 |

## 2. P0 EM：为什么 X-Seed 现方案不成立

G3.8 已给出固定公开 P_T 的 2-query 支持集区分器；本轮试图用每归档独立高熵 X-Seed 扩大白化密钥候选集合。实际审计得到两个关键反例：

1. **AK 包裹不达标。** 若 `K_wrap = HKDF-SHA256(AK, nonce, label)` 最终得到 32B 对称密钥、`xseed_ct` 公开，攻击者可枚举 `AK'`（或直接枚举最终 32B key），对密文流解密并忽略 tag，得到至多 `2^256` 个候选 X/K_in；真实 K_in 必在集合中。G3.8 的 2-query 攻击仍约 2^256 离线工作，KI 下界仍为 `1−2^-256`。
2. **单个或两个 X-Wing + 256-bit AEAD key 也不达标。** X-Wing 共享秘密/最终 XChaCha20-Poly1305 key 的密钥空间仍为 256-bit；512-bit 输入经 HKDF 压成 32B key 不会扩大最终尝试空间。攻击者可直接枚举最终 256-bit key，无需接收者私钥或 AK。

因此 P0 的准确门槛是：最终保护 X 的保密机制的**可枚举解密密钥空间 `W ≥ 2^512`**，而不是 KEM 根熵或 HKDF 输入长度。可能方向（仅 OPEN、未选原语、未证明、未实现）包括：

- 真正 512-bit-key 的宽块/流原语或经评审构造；
- 两个独立 256-bit 掩码 `C = X ⊕ S(K1) ⊕ S(K2)`，K1/K2 独立来自两个 X-Wing 槽，并另行定义完整性与 AAD；
- 带外/独立预共享 ≥512-bit 秘密；
- 放弃 EM 独立层，保留外层 AEAD 与公开预处理。

即使最终 `W=2^512`，两把密钥独立均匀、固定公开 P_T 时，全扫 2^512 的公开码簿差分像攻击仍可取得约 1/2 优势（生日阈值）；固定公开 P_T 的全轮 EM 安全仍 OPEN，随机 P 的结论仍是 CONDITIONAL。K_out 同样必须是独立高支持 512-bit；只修 K_in 不完整。整体 AK 仍为 256-bit，不能声称整个归档达到 512-bit 安全。

新信封 toy 已证明双 X-Wing 扩槽的字段/解封/篡改流程可工作，但状态明确为 `verdict=BLOCKER_UNRESOLVED`、`meets_P0_support_requirement=false`；槽开销约 2472B/接收者，header 约 `64 + 2472n` 字节，**不冻结 suite 6，不进入实现**。

独立红队报告：`argoseal/review/G3.9_EM_REDTEAM.md`；最终修订版 EM 报告 hash `15ac34d8…`；信封报告 hash `1187b7dd…`。

## 3. P1：轨迹与张量层

### 3.1 缩轮 ARX trails：部分构件，未得到界

- 环境无 z3/OR-Tools/PySAT/HiGHS；pip 安装挂起被取消。**没有跑任何 MILP/SAT，没有 r=1..3 的 trail weight、witness、OPTIMAL/UNSAT 或文献校准**。
- 已交付并验证的构件：32-bit 加法 XOR 差分权重 `xdp+=2^{-wt}`，`wt=#{j=0..30: NOT(α_j=β_j=γ_j)}`；6-state DFA 判定 valid；w=4 穷举 4096 三元组全部 0 mismatch（独立复核 1372 个有效三元组一致）。
- 交付了语法检查过的 CP-SAT builder 与 dry-run 规模（raw C20 r=1/2/3：2560/4608/6656 变量），但尚未在 solver 上运行。
- 经验采样仅完成 **56/128** 个 (role,bit) 组合：role0 全部 32 bits + role1 bits 0..23（24 bits），N=2^20；role2–3 未采、N=2^24 未跑，只有 `qr_diff_sampling_partial.json`。这些不是 trail 界，不能声称 r≤3 已校准。
- 因此 r≤3 与 20 轮 trail 全部保持 OPEN；报告明确 INCOMPLETE / PARTIAL / BLOCKED。

### 3.2 Λ 张量层：可复核的初等边界（不构成全轮界）

Λ 是 64 字节（4×4×4）、三层 GF(2^8) MDS（16 条线/层、共 48 组）再加 σ；无 S-box。独立复核重新从源码/向量检查 4/4 冻结向量、M 的 69 个子式非零、512×512 GF(2) rank=512、nnz=69888。

- 新初等推导（在 imported `B_byte=20` 之外）：`b_l + b_{l+1} ≥ 5`（l=0,1,2），从而 `b1+b2≥5`、四层总活跃字节 ≥ 25；`b0+b3≥20` 仍为 G3.3/G3.4 imported solver-cert。
- 单层无条件下界为 1；没有更高的单层下界。紧致见证包括 `[4,1,4,16]`、`[16,4,1,4]`（相邻和/tight），`[4,16,64,16]`、`[16,64,16,4]`（端点 20），以及 `[1,4,16,64]`、`[64,16,4,1]`（单层 1）。
- `4^16 = 2^32` 等是活动性**松弛路径数**，不是真实 trail 数；固定公开 P_T 的全轮概率界仍 OPEN。本报告给出的是 Λ 两端边界必要条件，不是 20 个 active S-box 或 20 轮概率界。
- 裁判勘误后最终 hash：`G3.9_TENSOR_TRAILS.md = 1002872f…`；`G3.9_TENSOR_REFEREE.md = 57f2ec51…`。

## 4. P2 仿射对合：有限类阴性，停止该线

- 取 `N=Λ+I`，`N^64=0`（G3.4）；线性部分 `L_{k,c}=I+cN^k`，`k=32..63`、`c∈GF(2^8)^×`，共 **8,160** 个；由 `(cN^k)^2=0` 可证 `L²=I`、可逆且 `L∈C_lin(Λ)`。
- 这只是 `C_lin(Λ)` 对合的一个有限类；`C_lin(C20c)={I}`，C20c 侧没有非平凡线性部分可用。
- 两组平移候选 A/B（`a∈{RC0,RC1,C20c(0),P_T(0)}` 或共轭形式）每个 q 各检查 32,640 对，合计 65,280 对/q；q=1 与 q=-1 的 x=0 必要条件测试均为 **0 幸存者**。`verify_g39.py` 独立重算 PASS。
- 结论：有限类阴性（proof）；全空间 `C_aff(P_T)`、一般仿射共轭/两侧等变、非线性对称仍 OPEN。按计划停止该搜索线，不再扩展同类自然候选。

## 5. 独立总体复核

`argoseal/review/G3.9_REFEREE.md`（SHA-256 `ee71c5e15be0f53188e91b51ff396b5fff781381f5fd6e2b09ae137c8f8930bd`，23,569 B）复核结论：

- EM blocker 成立，原 X-Seed 成功声明已由作者撤回；X-Seed-R2 等替代仅 OPEN。
- 仿射、张量数值结论成立；张量报告的文字勘误（线性组合搜索、b1/b2 取值、逆像非一般规律、三条→四条 mode0 线、尾部 marker）已修正并复跑。
- trails 报告诚实为 PARTIAL/OPEN；没有 r≤3 的界/校准。
- **无未关闭的 Blocker / High / Medium 审稿错误**；P0 的 blocker 是研究对象失败，不是报告错误。G3.9 = PARTIAL/OPEN；G4 仍 NO-GO；T64-2 仍 EXPERIMENTAL / suite 5 / 默认关闭。

## 6. 本轮“落地”的东西与下一步

**已落地（研究与证据）：** 7 份 G3.9 报告（含红队与两份独立复核）、6 组可重跑脚本/JSON/玩具验证；没有修改生产代码、现有格式、KAT、suite 编号或默认行为。

**下一小步建议（按停止条件）：**

1. **不再尝试** AK 包裹、单/双 X-Wing + 32B AEAD key 的 X-Seed；任何新 EM 候选必须具备真正 `W≥512` 的最终保密密钥空间，并先过 G4 证明/原语审查。若无法选择并评审这样的原语，则冻结 TEM-512 作为研究公开预处理，不保留“独立安全层”目标。
2. **为缩轮模型补 solver 环境**（z3-solver/OR-Tools 或等价 SAT/CP-SAT），完成 r=1..3 的 CP-SAT 模型与校准；若仍无法给出超出平凡界的结构信息，按计划停止，不再扩随机 cube/spot。
3. **P2 停止**；不重复 U/对合类搜索。保留张量层边界结论（imported `B_byte=20` + 新的初等联合界）作为后续全轮 trail 的约束。
4. 在 G4 未通过前，**不新增 suite、不改 CTZIP 归档默认、不做产品发布**。现有 suite 5 继续默认关闭。
