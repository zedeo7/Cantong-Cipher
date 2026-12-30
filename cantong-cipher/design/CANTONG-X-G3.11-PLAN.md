# Cantong-X G3.11 研究计划：从 DP2 到单 512-bit-key HMAC-SHA512 掩码

**日期：** 2026-12-30  
**状态：** 计划 + 随后的并行实现/验证；不直接进入生产。  
**背景：** G3.10 的 DP2 canonical v1 在未知 X 条件下把支持集扫描推到约 2^512，但已知 X 时 `C xor X = Pad(K1) xor Pad(K2)` 可用约 2^256 时间/内存 MITM；X-Wing 约 128-bit、整体 AK 256-bit、固定公开 `P_T` 等限制也仍在。

> **执行结果（2026-12-30）：** 本轮已执行，见 [CANTONG-X-G3.11-EXECUTION.md](CANTONG-X-G3.11-EXECUTION.md) 与 [G3.11_REFEREE.md](../../argoseal/review/G3.11_REFEREE.md)。H512 成为新的 primary conditional research candidate；独立红队/toy 审计/总体裁判均完成。T6 z3 solver 重试成功，得到 raw C20 r1/r2 的有限精确结果。G4 仍 NO-GO，suite 6 不冻结/不实现，suite 5 默认关闭，生产未改。

## 1. 新假说：X-Seed-H512

思路：不再把两个 256-bit 共享秘密分别压成两个 additive pads；把它们当作**一个 512-bit 密钥材料**，用标准 HMAC-SHA512（最终密钥空间 512-bit）直接产生流掩码与联合 MAC。

每接收者仍为**两次独立 X-Wing 封装**，得 `ss1, ss2`（各 32B），不再有第三封装：

- `K_raw = ss1 || ss2`（512-bit 秘密，不是再压成 32B AEAD key）。
- 用 secret-key HMAC-SHA512 做域分离子密钥（输出 64B）：
  - `K_pad = HMAC-SHA512(K_raw, L_PADKEY || ctx)`
  - `K_tag = HMAC-SHA512(K_raw, L_TAGKEY || ctx)`
- 用 `K_ak = HMAC-SHA256(K_raw, L_AK || ctx)`（32B）同时依赖两个 ss 包装 AK；若 `K_ak` 只依赖 ss1，单 ss 枚举会恢复 K_raw 一半并使安全退化。
- `Pad`：两个 HMAC-SHA512 块（各 64B）拼 128B，`HMAC-SHA512(K_pad, L_PAD || ctx || slot_nonce || BE32(c))`，`c=0,1`。
- `C = X xor Pad`（X 为 128B CSPRNG，`K_in=X[0:64]`、`K_out=X[64:128]`）。
- `T = HMAC-SHA512(K_tag, L_TAG || ctx || slot_nonce || C)`，完整 64B，先常数时间验证再解 X。
- 槽/Header 与 G3.10 DP2 同量级（每槽 2520B，Header `64+2520N`），新 suite 6/v4 草案不冻结、不实现生产。

### 预期改进与硬边界

- **未知 X**：候选对 `(ss1,ss2)` 空间 2^512；给定 C 的 X 候选集合 ≤约 2^512；旧的 2^256 G3.8 支持集攻击应被推到约 2^512。
- **已知 X**：需要从 HMAC-SHA512 流恢复 512-bit `K_raw`/`K_pad`；不再有 DP2 的两 pad 加法 MITM，预期通用密钥恢复约 2^512（在 HMAC-SHA512 为 PRF 等假设下）。若仍能找出 <2^512 的 MITM/相关密钥攻击则本候选作废。
- **单 ss 泄漏**：知道一半 512-bit 材料后余下 256-bit；但 X-Wing 自身的 ~128-bit 目标、两次独立封装各约 128-bit、整体 AK 256-bit 仍是系统上限；不能声称 512-bit 安全等级。
- 仍需 G4：HMAC-SHA512 作为 PRF 的正式假设/联合 PRF、域分离与跨用途、nonce 唯一性、tag 完整 64B、两 ss 独立、多接收者交集/已知 X 边界、K_ak 包裹、外层旧 K_aead、固定公开 P_T 全轮、整体 AK 256-bit、完整归档 game；G5/KAT/实现未做。

## 2. 分布式步骤（先并行，后统一复核）

1. **T1 理论/规范/toy（g38-em）**：写 `G3.11_H512.md` + `g311_h512/`；冻结精确公式、候选计数、已知 X 的预期 2^512 通用攻击成本，给出与 DP2 的最坏情况对比、toy（n=8/12）与证据等级/停止条件。重点尝试**证明无 <2^512 的两 pad 式 MITM**，并诚实标出 HMAC 作为 PRF 的假设。
2. **T2 信封（g3-structure）**：写 `G3.11_H512_ENVELOPE.md` + `g311_envelope/`；复用 G3.10 的 v4/suite6 两槽布局，冻结 H512 子密钥/Pad/Tag/K_ak 标签，确认 K_raw 组合、nonce/ctx/两 X-Wing 槽、槽长/解封顺序、失败路径与开销。
3. **T3 红队（em35-theory）**：写 `G3.11_H512_REDTEAM.md` + `g311_redteam/`；专攻：HMAC key 是 ss1||ss2 是否有 key-splitting/MITM、tag/pad 子密钥是否可分离、已知 X 是否仍 <2^512、两接收者交集、nonce、K_ak 先验、X-Wing ~128 与单 ss 泄漏、与 DP2/C2 的关系；必须给反例或确认。
4. **T4 备选/边界（g34-em）**：写 `G3.11_H512_COMPARISON.md` + `g311_compare/`；比较 H512 与 DP2、wide-block/Threefish-512、只用标准 256-bit AEAD的路线；专门判定 H512 是否比 DP2 理论更强、是否存在重要残留弱点（例如 HMAC-SHA512 key 长度/PRF 假设、两个 X-Wing 128-bit、已知 X）。
5. **T5 独立复核与 toy 审计（g38-referee / g36-referee，等 T1–T4 产出后）**：独立重跑、核对 EM↔ENVELOPE 公式/哈希、判定是否可把 H512 升级为新的条件候选、是否仍 G4 NO-GO、不可冻结 suite 6。
6. **T6（可选并行，解决上轮 BLOCKED）**：`g38-trails` 重试安装 z3-solver/OR-Tools，完成 r=1..3 CP-SAT 校准；若成功给证书/界，若仍不可行如实报告 OPEN，不把随机采样当界。

## 3. 统一停止/落地判据

- 若 H512 的已知 X 恢复能 <2^512（MITM/相关密钥/标签 oracle 等）或 HMAC-SHA512 不能支撑 512-bit 最终密钥空间，则撤回 H512 假说（不进入 G4）。
- 若 T1–T4 支持窄目标且独立复核无未关闭高等级错误：H512 可取代/并列 DP2 作为 **新的条件研究候选**；G4 仍需正式 game/证明，suite 6 仍不冻结/不实现，suite 5 继续默认关闭。
- 任何实现/产品变化必须等 G4/G5 与外部评审；本轮先落报告、toy、信封与审稿证据。
