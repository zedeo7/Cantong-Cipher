# Cantong-X G3.12：H512 全面收敛计划（饱和式并行）

**日期：** 2026-12-30  
**目标：** 把 G3.11 的条件候选 X-Seed-H512 推进到可审查的规范、G4 形式化游戏、独立参考实现/KAT 与攻击面结论；仍不进入生产，除非正式证明/独立评审通过。

> **执行结果（2026-12-30）：** 已执行，见 [CANTONG-X-G3.12-EXECUTION.md](CANTONG-X-G3.12-EXECUTION.md) 与 [G3.12_REFEREE.md](../../argoseal/review/G3.12_REFEREE.md)。canonical v1.1 规范与核心 KAT 通过（Python/Go/第三实现一致）；G4 只得到条件归约（真实 jPRF、随机 P→固定 P_T、完整 Header 等 OPEN）；旧 multi-target 2^504 已撤回；KEM 约128-bit 上限仍主导。**G4 仍 NO-GO，suite6 不冻结/不实现，生产未改。**

## 1. 输入与现状

- H512 canonical v1：`K_raw=ss1||ss2`（两个独立 X-Wing 32B 共享秘密），`K_pad/K_tag=HMAC-SHA512(K_raw, label||ctx)`，`K_ak=HMAC-SHA256(K_raw, label||ctx)`；Pad 为两 HMAC-SHA512 块，`C=X xor Pad`，`T=HMAC-SHA512(K_tag, label||ctx||nonce||C)`；`K_in=X[0:64]`、`K_out=X[64:128]`。
- 当前判定：CONDITIONAL RESEARCH CANDIDATE / G4 OPEN；独立裁判无未关闭 Blocker/High/Medium 审稿错误。
- 最新接口/状态分支（`codex/h512-status-and-release-gate`，6提交）：
  - `G3.11_H512_STATUS.md`：状态索引、OPEN 跟踪、发布门禁；现有 A2 必须拒绝候选 v4 magic/suite6。
  - `G3.11_H512_INTERFACES.md`：字段偏移/长度/接口连接顺序复核；F1/F2/S1 通过。
  - 未决：S2 — X 归档级作用域 vs §1.4 可能被读成按接收者采样；ctx 的槽下标未明示零基；S1 — 前缀部分多字节字段大端未逐项明示；T2 — 无生产 H512 编解码往返/固定向量（只有合成布局检查）。
- 仍需解决：G4 游戏/归约、HMAC 联合 PRF 与无 key-splitting、`K_ak` 先验/跨用途、多接收者交集/多目标、外层 K_aead/header_tag 的组合、X-Wing ~128-bit 上限、固定 P_T 全轮。

## 2. 工作流与交付物

| ID | 工作流 | 负责人 | 唯一产出（不碰生产） | 成功/停止判据 |
|---|---|---|---|---|
| T1 | G4 形式化游戏与归约 | g38-em | `argoseal/review/G3.12_H512_GAME.md` + `g312_game/` | 给出明确游戏/假设/定理或反例；不能把未证写成 theorem；发现反例即撤回/修订 |
| T2 | 规范收口 canonical v1.1 | g3-structure | `argoseal/review/G3.12_H512_SPEC.md` + `g312_spec/`；必要时给出 ENVELOPE 修订片段 | 关闭 S2 X 作用域/ctx 零基、明示大端、固定标签/长度/记录表；不破坏 G3.11 文件或伪造 G4 |
| T3 | 攻击性红队（饱和） | em35-theory | `argoseal/review/G3.12_H512_ATTACKS.md` + `g312_attacks/` | 尝试 HMAC key-splitting/MITM、known-X、K_ak prior、多接收者 4SUM/交集、nonce、tag collisions；给反例或明确未发现/OPEN |
| T4 | KEM 安全上限与路线 | g34-em | `argoseal/review/G3.12_H512_KEM_CEILING.md` + `g312_kem/` | 解释 X-Wing 约128/单ss256/AK256 预算；评估 ≥256-bit KEM/hybrid 或独立根的可行选项与代价；给目标决策建议 |
| T5 | 独立 Python 参考实现 + KAT | ctzip-verify | `argoseal/review/g312_pyref/` + `G3.12_H512_PYREF.md` | 从 spec 独立实现 K_raw/K_pad/K_tag/K_ak/Pad/C/T、固定向量/测试；不依赖 g311 实现；列出标签/向量 hash |
| T6 | 独立 Go 参考实现 + KAT 交叉 | ctzip-impl | `argoseal/review/g312_goref/` + `G3.12_H512_GOREF.md` | 从 spec 独立实现（Go 标准库 HMAC/SHA-512/256），与 Python KAT/固定向量一致；不修改生产包/默认行为 |
| T7 | 独立复核（封稿） | g38-referee / g36-referee / g33-referee | `G3.12_REFEREE.md` / `G3.12_TOY_REFEREE.md` / `G3.12_TRAILS_REFEREE.md`（如需） | 复跑 KAT、核对规范/游戏/攻击边界；给最终 hashes 与 G4 判定 |

## 3. 步骤与停止规则

1. **先在本地工作区落盘**；各 agent 只写自己唯一目录/文件，最后由 lead 汇总、交叉引用、同步 GitHub。
2. 规范、游戏、攻击、KEM、Python、Go 六条并行； referee 输入定稿后开始。若任务冲突/未决，以最终 `G3.12_H512_SPEC.md` 为规范候选来源，并明确版本。
3. 如红队找到 <2^512 的已知-X/未知-X 攻击、`K_ak`/多接收者捷径或 HMAC key splitting：立即报告 lead，修订或撤回 H512 主张；不得掩盖。
4. 参考实现只证明字节/公式一致，不证明密码学安全；KAT 不能替代 G4/G5。
5. 只有同时通过正式 G4 证明、独立复核、外部评审与 G5 实现/侧信道流程，才可冻结 suite 6；本轮仍 **不改生产/默认 suite 4/5**。
6. 交付物要求：报告 + 可复跑脚本/测试 + 明确假设/证据等级/停止条件；所有结果与 hash 可由 lead 检查。
