# Cantong-X G3.13：G4 实际安全证明冲刺（分布式 + Codex 数学输入）

**日期：** 2026-12-30  
**目标：** 在 G3.12 canonical v1.1 与 KAT 基础上，尝试把 H512 的 G4 从“条件候选”推进到明确的定理/反例：重点拆解（1）HMAC 嵌套联合 PRF 与 pad/tag transcript；（2）随机置换下支持受限/相关密钥的 EM q≤2 界；（3）固定公开 `P_T` 的不可归约障碍与所需结构性质；（4）完整 Header/多接收者/known-X 的联合 game。  
**外部输入：** `CANTONG-X-G3.13-CODEX-NOTES.md`（Codex Messenger 只读回答；TwinRelay CLI 不可用，使用同后端）。Codex 只提供数学意见，不是本地证明。

> **执行结果（2026-12-30）：** 已执行，见 [CANTONG-X-G3.13-EXECUTION.md](CANTONG-X-G3.13-EXECUTION.md) 与 [G3.13_REFEREE.md](../../argoseal/review/G3.13_REFEREE.md)。得到条件定理（ideal jPRF + random P + CT-only）；support-only EM 界被反例否定；固定公开 P_T 的随机-P 模型不能自动迁移。**G3.13 = CONDITIONAL THEORY / EMPIRICAL SMALL-n TOY；G4 仍 NO-GO，生产未改。**

## 工作流

| ID | 工作流 | 产出（唯一） | 目标/停止条件 |
|---|---|---|---|
| T1 | G4 定理整合 | g38-em：`argoseal/review/G3.13_H512_G4_PROOF.md` + `g313_g4/` | 在明确 ideal jPRF + random P + 假设下写完整定理/证明，或指出不可证障碍；不把假设写成真实结论 |
| T2 | HMAC 联合 PRF 归约 | g34-em：`argoseal/review/G3.13_HMAC_PRF_REDUCTION.md` + `g313_hmac/` | 检验 Codex 的 joint PRF 定理；给 formal hybrid/反例（单独 PRF 不够）与 pad/tag transcript；记录 key 暴露 caveat |
| T3 | EM 随机置换/相关密钥障碍 | em35-theory：`argoseal/review/G3.13_EM_SUPPORT_OBSTRUCTIONS.md` + `g313_support/` | 尝试证明支持受限 q≤2 界或找反例；小 n toy/反例；若只能 random-P 标准 EM 则明确，不外推固定 P_T |
| T4 | 固定 P_T 结构/反例边界 | g3-structure：`argoseal/review/G3.13_FIXED_PT_BARRIER.md` + `g313_fixedpt/` | 构造任意固定 P 的 trivial counterexample/讨论所需性质；对 P_T 给出可检验的假设清单；不假称证明 |
| T5 | 小 n EM/密钥分布 toy | ctzip-verify：`argoseal/review/G3.13_G4_TOY.md` + `g313_toy/` | 小 n 全枚举/随机 P，测试 uniform independent pair vs support-limited correlated keys、q≤2、T 扫描；找反例或支持直觉；只作 toy |
| T6 | 独立复核 | g38-referee / g36-referee（后续）：`G3.13_REFEREE.md` / `G3.13_TOY_REFEREE.md` | 核对定理/反例/假设，给最终 verdict；G4 未实际通过前不升级 |

## 判定原则

- **G4 只接受真实对象的证明**：固定公开 `P_T`、真实 HMAC/PRF、完整 Header/AK/外层及所有 oracle 的正式归约；理想 jPRF/random P 只能成为条件定理，不能冒充 G4/G5 通过。
- 若只得到 conditional reduction：明确列出仍需的 G4 obligations；不改 suite 6/生产默认。
- 若发现反例/更优攻击：立即记录并撤回相关 H512 主张；负结果也是结果。
