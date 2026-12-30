# Cantong-X G3.13 执行结果：G4 证明冲刺与数学障碍

**日期：** 2026-12-30  
**状态：** **CONDITIONAL THEORY / EMPIRICAL SMALL-n TOY；G4 仍 NO-GO；NO PRODUCTION。**  
**结论：** 没有实际 G4 通过。H512 仍为 primary conditional research candidate；canonical v1.1 KAT 仍有效；suite 6 不冻结/不实现/不默认启用；suite 5 仍 EXPERIMENTAL / 默认关闭。

本轮按 [G3.13 计划](CANTONG-X-G3.13-PLAN.md) 并行 5 条证明/反例线 + 2 条独立复核；外部数学问题通过 Codex Messenger 只读提交（直接 TwinRelay 接口报 Codex CLI 缺失，同后端可用），记录见 [CANTONG-X-G3.13-CODEX-NOTES.md](CANTONG-X-G3.13-CODEX-NOTES.md)。Codex 意见只作外部输入，不当作本地证明。

## 1. 得到的条件定理（G4 输入，不是实际 G4）

在明确假设下：

- **A1** 理想 KEM：每槽两次独立 X-Wing，`ss1,ss2` 独立均匀 256-bit（实际 X-Wing 约 128-bit 目标不满足此理想化，只是模型）。
- **A2** `X←U_1024` 独立均匀，`K_in=X[0:64]`、`K_out=X[64:128]`。
- **A3** 嵌套联合 PRF `(F0,F1,G)`（同一 HMAC-SHA512 系列、512-bit `K_raw`、输出又作下层 key；`K_ak` 的 HMAC-SHA256 不在 reduced A3 内）。
- **A4** `P` 为独立均匀随机公开置换（**实际固定公开 `P_T` 不满足**）。
- **A5** 仅公开 `ctx,C,T/独立 KEM ct`；不给对手 `K_raw/K_pad/K_tag` 或 `K_ak/wrapped_ak/header_tag/H_full`。
- **A6** 完整 Header 的公开模拟仍 **OPEN**，不由 A3 推出。

则对 q_E 次 E 查询、q_P 次 P/P^{-1} 查询（随机置换模型）：

`Adv^{prp-CT}_{H512} ≤ Adv^{jPRF}_{F0,F1,G} + Adv^{EM-ideal, independent uniform keys}(q_E,q_P)`  
使用标准独立均匀两密钥 Even–Mansour 随机置换界（Codex 提供、本地只作为外部/标准 baseline 引用，未独立证明其常数与逆查询版本）：  
`≤ Adv^{jPRF} + min{1, 2 q_E q_P / 2^512}`；`q_E=2` 时 `min{1, 4 q_P / 2^512}`；`q_P=0` 理想项为 0。

**证明思路：** 先以 jPRF 混合将 `C=X⊕uniform pad`、`T=uniform` 替换为随机，给定 CT 后 X 仍独立均匀；K_in/K_out 成为独立均匀 512-bit key，再套随机置换两密钥 EM 界。**Codex 的 HMAC transcript 归约指出：单独 HMAC-SHA512 PRF 与单独 HMAC-SHA256 PRF 不推出同 key 联合性；必须显式假设 joint PRF。** 完整 Header 需要同一 HMAC-SHA512/SHA256 跨哈希联合假设；reduced CT-only 定理不需要 K_ak/跨哈希项。若 `K` 暴露，pad/tag transcript 独立主张为假；在理想 keyed-function 模型下主密钥恢复上界约 `(q+1)/2^512`，真实 HMAC 只有计算归约 `2^-512 + Adv^{joint PRF}`；定性 PRF 不提供具体 2^512 下界。

**仍未闭合：** 真实 HMAC-SHA512/SHA256 联合 PRF、固定公开 `P_T`、完整 Header A6、known-X/ K_ak 联合 game、多目标紧界、随机置换 baseline 常数/逆查询独立核验、X-Wing ~128-bit、AK 256/外层旧 HKDF、完整归档/实现/KAT、G5。

## 2. 关键理论负结果：support-only EM 界不成立

“只依赖支持大小 M 的 q²/N+qT/N+T/M 界”为 **FALSE**：

- **C1：** `D=uniform{(0,b): b∈B}`、`|B|=M`，q=1、T=1；查询 `E(0)`, `P(0)`，检查 `y⊕z∈B`。真实接受 1，理想接受 `M/N`，优势 `1−M/N`。N=64,M=4 时 0.9375，而提议界 0.28125；取 M=√N 右边趋 0 而优势趋 1。
- **C2：** `D=uniform{(a,a): a∈A}`，两个边际都在 A 上均匀但完全相关；q=2、T=M/2 时优势至少 `1−M/N`；N=64,M=8 得约 0.8835 > 提议界 0.6875。
- **T=0 引理仍成立：** 无 P-oracle 时，对任意相关/低支持 D，E 本身仍恰为均匀随机置换；但不能外推到有 P 查询/固定公开 `P_T`。
- H512 的真实 `X` 是独立均匀 1024-bit；`≈0.632N`、`≈0.468N` 是枚举 `K_raw→K_pad→Pad` 的**候选像大小**，不是采样分布。不能把候选像当密钥采样分布，也不能用 support-only 界替代 random-P 独立密钥定理。
- 结论：若拒绝理想 jPRF 归约，没有可用的 support-only 或相关密钥 H512 EM 定理。

## 3. 固定公开 `P_T` 的不可归约障碍

- 随机 P 定理是平均情况，不能自动给具体固定 `P_T=C20c∘Λ∘C20c`。
- **明确反例：** `P=identity` 时 `E(x)=x⊕K_in⊕K_out`，对任意密钥有 `E(0)⊕E(Δ)=Δ`；q_E=2、q_P=0 对独立均匀 512+512-bit keys 的优势为 `1−1/(N−1)`（N=2^512）。可逆线性/平移/含全局差分的非线性 P 同样失败：不存在对所有固定 P 都成立的非平凡 q_E=2、q_P=0 上界。
- **满码本下界：** 固定 Δ 的差分至多 N/2 个值，随机参照在 N−1 个非零值均匀，总变差至少 `(N−2)/(2(N−1))≈1/2`；需要 q_P≈N 求值，q_E=2 即可达到。H512 的 2^512 支持攻击正触及这个公开码簿阈值，不是 2^512 下的安全保证。
- 现有 P_T 结构结果（GF(2)-线性中心化子、仿射阴性、Λ B_byte=20、有限 trail/代数样本）不足推出 P_T 的 DDT/TV 界、20 轮概率界或 fixed-P EM 安全；反之也不能说 P_T 有 identity 类反例。
- 若要在现实 G4 口径下继续，只有：① 得到 P_T-specific 且限定 q_P≪N 的定理（当前无路径）；② 明确接受“P_T 视为随机公开置换”作为启发式假设并修改评审标准；③ 换标准宽块/分组密码或放弃独立 EM 层。

## 4. HMAC 归约与 toy 证据

- `G3.13_HMAC_PRF_REDUCTION.md` 形式化 joint PRF 必要性、hybrid、pad/tag transcript、K 暴露 caveat、IFM key-recovery 与查询计数；单独 PRF 不够的反例（Trunc 关系）已独立复核；位宽已修至 512→256。
- `G3.13_G4_TOY.md`（随机 P、小 n，**EMPIRICAL 不是证明**）：full_uniform（X 独立均匀）未发现新反例；支持受限/相关密钥出现明显攻击，如 n=12 `left_sqrt`（仅 K_in 支持 64）D2 优势 0.985、约 125.5 P 输入、q2 唯一率 0.943；而 full_uniform D2≈0.608（完整 P 表阈值），说明保持 K_in/K_out 独立均匀至关重要。toy 不把 n=12 数字当成 n=512 攻击。

## 5. 独立复核与最终 hashes

- 总体裁判 `G3.13_REFEREE.md`：**`8b009ca5…`**；第二审计 `G3.13_TOY_REFEREE.md`：**`be42368d…`**。无未关闭 Blocker/High/Medium；条件定理与反例成立；剩余 Low 说明已记录（T1 A3 措辞已修正为“同一 HMAC-SHA512 嵌套联合 PRF；K_ak 跨哈希另需 A6/T2”）。
- 主要报告：
  - `G3.13_H512_G4_PROOF.md` `ae96dba8…`
  - `G3.13_HMAC_PRF_REDUCTION.md` `1199160a…`
  - `G3.13_EM_SUPPORT_OBSTRUCTIONS.md` `c056a4de…`
  - `G3.13_FIXED_PT_BARRIER.md` `a24ba833…`
  - `G3.13_G4_TOY.md` `e6ed2bcb…`
- Codex 外部输入记录：`CANTONG-X-G3.13-CODEX-NOTES.md`（3 题 + 追加 1 题：独立均匀两-key EM 标准界 `min{1,2qT/N}` 的 proof sketch；Codex 未给出 support-only/correlated key 界或 fixed-P 普适界）。

## 6. 最终判定

**G3.13 = CONDITIONAL THEORY / EMPIRICAL SMALL-n TOY；G4 仍 NO-GO；NO PRODUCTION。**

- 没有得到实际 G4 的完整证明；条件归约依赖理想 jPRF、随机公开置换、独立均匀 KEM/X 与 CT-only transcript。
- 公开固定 `P_T`、真实 HMAC 联合 PRF、完整 Header A6、KEM 128-bit/AK 256-bit、G5 仍未解。
- 现有 H512 canonical v1.1 规范/KAT 仍有效（KAT 只证明实现一致性，不证明安全）；suite 6 不冻结、不实现、不默认启用，suite 5 默认关闭，生产未改。
