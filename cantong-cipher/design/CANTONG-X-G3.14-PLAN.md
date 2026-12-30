# Cantong-X G3.14：解决 G3.13 的三个理论障碍

**日期：** 2026-12-30  
**目标：** 对 G3.13 三个障碍给出可执行修复：  
1. HMAC-SHA512/SHA256 跨哈希联合 PRF → 用同一 HMAC-SHA512 派生 K_ak，形成 H512 canonical v1.2 候选；  
2. support-only 反例 → 区分 H512 真实独立均匀密钥采样与攻击者候选像，形成正确游戏陈述；  
3. 固定公开 `P_T` 反例 → 评估 keyed-permutation、ideal-permutation 假设与放弃独立 EM 层三条路线，给明确推荐。  
仍不进入生产；任何新规范都是研究候选，需独立复核/G4/G5。

> **执行结果（2026-12-30）：** 已执行，见 [CANTONG-X-G3.14-EXECUTION.md](CANTONG-X-G3.14-EXECUTION.md) 与 [G3.14_REFEREE.md](../../argoseal/review/G3.14_REFEREE.md)。canonical v1.2 采纳为条件研究候选；跨哈希 joint 障碍用同族 HMAC-SHA512 消除（剩余 HMAC PRF 假设 OPEN）；support-only 反例被限定到错误采样模型；固定 P_T 三路线明确（无实际 G4）。**G4 仍 NO-GO；suite7 不冻结/不实现；无生产。**

## 工作流

| ID | 工作流 | 负责人 | 唯一产出 | 目标 |
|---|---|---|---|---|
| T1 | H512 v1.2 same-family PRF | g38-em | `G3.14_H512_V12.md` + `g314_v12/` | 只把 K_ak 改为 `Trunc32(HMAC-SHA512(K_raw,L_AK||ctx))`；证明同一 HMAC-SHA512 多点 PRF/嵌套归约、K_ak 32B 截断、标签/域分离；评估是否消除 joint 假设、新残留 |
| T2 | v1.2 规范/KAT | g3-structure | `G3.14_H512_SPEC_V12.md` + `g314_spec/` | 新规范候选 v1.2（保留 v1.1）；冻结新 KAT/输入；标签版本隔离；不把 v1.2 冒充生产；参考旧 v1.1 不可混用 |
| T3 | support-only 障碍修复/红队 v1.2 | em35-theory | `G3.14_SUPPORT_RESOLUTION.md` + `g314_support/` | 证明 C1/C2 不适用于真实 H512 独立均匀 X 模型；明确候选像/采样分布区分；回答“support-only 能否替代”；尝试新 v1.2 攻击/反例（K_ak same-family 是否引入问题） |
| T4 | 固定 P_T 三条解决路线 | g34-em | `G3.14_FIXEDPT_RESOLUTION.md` + `g314_fixedpt/` | 比较（A）理想置换假设作为显式标准、（B）keyed permutation/标准 cipher 替代、（C）放弃独立 EM 层；给可行设计、安全假设/成本/停止条件与推荐 |
| T5 | Python v1.2 KAT | ctzip-verify | `g314_pyref/` + `G3.14_H512_PYREF_V12.md` | 独立 stdlib 实现 v1.2，输出 K_ak 等新 KAT；不依赖旧 ref；错误/负例 |
| T6 | Go v1.2 KAT | ctzip-impl | `g314_goref/` + `G3.14_H512_GOREF_V12.md` | 独立 Go 标准库 v1.2 实现；与 v1.2 spec/Python KAT 交叉；不修改生产 |
| T7 | 总体裁判 | g38-referee | `G3.14_REFEREE.md` | 复核 v1.2/障碍解决/推荐；确认 G4 是否仍 OPEN、何者可接受 |
| T8 | 规范/KAT 二审 | g36-referee | `G3.14_TOY_REFEREE.md` | 独立重算 v1.2 KAT、核对旧 v1.1 隔离、标签、负例 |

## 统一 v1.2 变更（待 T1/T2 确认）

- 保持 v1.1 的 `X` 作用域、字段/槽长、K1/K2 标签、Pad、T 公式、K_in/K_out。
- 仅改 `K_ak = first 32 bytes of HMAC-SHA512(K_raw, L_AK || ctx)`（原 v1.1 为 HMAC-SHA256(K_raw, ...)）。
- 新的规范版本/标签应避免与 v1.1 的 suite6 tag 混用；具体由 T2 冻结。v1.1 规范/KAT 保留为历史基线。
- 必须检查 `K_ak` 32B 截断、同族 key 多点 PRF、嵌套 Kp/Kt、K 暴露、known-X、多目标与 KEM 上限不变。

## 停止规则

- 若 same-family v1.2 仍不能归约或引入新问题：撤回 v1.2，保留 v1.1；不冒充解决。
- 若固定 P_T 路线没有可证明方案：明确写“只能改标准/换标准原语/放弃独立 EM”。
- 不修改生产代码/suite 4/5，不新增已冻结 suite6。
