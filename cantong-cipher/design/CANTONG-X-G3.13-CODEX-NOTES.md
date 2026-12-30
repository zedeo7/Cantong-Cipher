# G3.13 Codex 纯数学审阅记录（外部输入）

**日期：** 2026-12-30  
**来源：** 用户要求通过 TwinRelay 交给 Codex 的数学问题。直接 `twinrelay_*` 接口报告本机 Codex CLI executable 缺失；同一主机的 `mcp__codex_messenger__connection_status` 报告 Codex 1.6.0 可用（只读、3 并行、每任务 100s）。以下为通过 Codex Messenger `run_batch` 得到的三份外部回答的摘要；它们属于外部模型意见，非本地证明，需本地复核。

## 问题 1：随机置换 + 相关密钥的 Even–Mansour 支持限制界

问：`P` 为 `{0,1}^{512}` 上均匀随机置换，已知集合 `S` 大小 `M`，密钥 `(a,b)∈S`，`E=P(x⊕a)⊕b`，q≤2 次 E 查询、T 次 P 查询；是否对所有 D（支持 ≤M）有 `Adv≤q²/N+qT/N+T/M`？以及随机 M-子集 / 随机函数像分布。

Codex 回答（长度截断前的有效部分）：

- **未能推导** Even–Mansour distinguishing bound，也未能构造反例或刻画抗该对手的密钥分布；明确不作“open”的断言（仅表示本次未能给出）。
- 两个采样模型的精确分布关系：若 `S` 为均匀随机 `M`-子集、对子均匀取自 S，则无条件每个 pair 概率 `1/U`（U=N²），给定 S 后均匀；若 `F` 为随机函数、`K` 均匀、pair=`F(K)`，无条件也均匀，给定完整 F 时候选质量按原像数加权；仅给定 image S 时按对称性均匀；在 image 大小固定并只公开 image、且采样与 P 独立时，两者联合分布相同。
- **本地判断：** 这只给出理想化随机函数的分布等价，不能作为 H512 的 G4 证明，也无法给出 q=2 支持界；保留为 OPEN。

## 问题 2：HMAC 嵌套子密钥与 Pad/Tag 联合 PRF

问：HMAC-SHA512/SHA256 同一 512-bit `K` 派生 `Kp,Kt,Ka`，再以 `Kp/Kt` 作 HMAC-SHA512 key；是否可从标准 PRF 证明 join？pad/tag transcript 是否独立？

Codex 的核心回答：

- **必须把 `(H64,H32)` 在同一 master key 下作为 joint PRF 假设**。普通单独的 HMAC-SHA512、HMAC-SHA256 PRF 不推出跨哈希同密钥联合性。反例：`G_K(x)=Trunc256(F_K(π(x)))`，两者各自是 PRF，却总有 `Ka=Trunc256(Kp)`。
- 在 joint PRF 下：`(Kp,Kt,Ka)` 联合替换为独立均匀 key，是一个 hybrid；随后 Pad（key Kp）与 Tag（key Kt）各自用单 key HMAC-SHA512 PRF 挑战替换，得到 transcript 指标（hidden-key）与 K 不可区分。多查询需保持重复输入一致性；`C` 可以在 pad 知道了之后选择，tag 输入 fresh 即可。无额外 Kp=Kt 碰撞项，因为挑战 key 独立采样、真实分支已含碰撞概率。
- **若把 K 暴露给 distinguisher，独立性主张为假**：给出 K、公开输入可重算 pad，真实 pad 匹配概率 1，独立均匀 pad 匹配概率 `2^-512`。G4 必须显式计入辅助信息（我们的 GAME 的 known-X/K_ak 等游戏）。
- **主密钥恢复：** 理想 keyed-function 模型中，若每个 key 对应独立随机函数，允许泄漏 `Ka`/任何由 `(Kp,Kt)` 计算的函数，直到查询到真 K 之前回答可耦合为与 K 无关，因此 `Pr[K^=K] ≤ min{1,(q+1)/2^512}`。真实 HMAC 下只有计算归约：`Pr[K^=K] ≤ 2^-512 + Adv^{joint PRF}_{F,G}(B)`（Kp/Kt 的泄漏可用普通 F PRF；仅 Ka 可用 G PRF，随机匹配项 2^-256）。定性 PRF 假设不给出具体 2^512 攻击下界。
- **本地判断：** 这是 G4 形式的可引用归约蓝图；joint PRF 仍是显式计算假设，不是 HMAC 无条件证明；key-recovery 的 2^512 结论限于理想函数/PRF 归约，不是具体下界。

## 问题 3：固定公开置换的普适两查询界障碍

问：对所有 fixed public permutation P，能否由随机-P 的 q≤2 bound 得到普适界？需要哪些 P 的性质？

Codex 回答：

- 未能构造 P 的 distinguisher 或给出 sufficient structural criteria；明确不作 open 断言。
- 随机置换模型定理不能自动转到某个具体公开置换 P_T；平均情况界不蕴含每个 P；即使“绝大多数随机 P”也需另证 P_T 满足假设。
- 一个对 P_T 的条件证明有两条义务：① 精确性质 + 密钥分布假设 ⇒ 目标 q≤2 优势界；② 证明具体 `P_T=C20c∘Λ∘C20c` 具有该性质。问题 ② 是关于该具体置换的数学问题；把性质作为前提只得到条件结果。
- **本地判断：** 固定公开 P_T 仍是 G4 核心障碍；Codex 没有给出证明或反例，本地继续 OPEN。

## 备注

- 直接 TwinRelay 接口返回“Codex CLI executable was not found”；Codex Messenger 是其可用后端，以上由它返回。
- 这些回答只能作为 G3.13 的理论参考/外部审阅，不得写成“已证明 H512 G4”或“Codex 已证”。

## 追加问题：独立均匀两-key EM 的标准界（仅窄问题）

Codex 的补充回答（只回答窄问题，不评相关密钥情形）：

- 对 `P` 均匀随机置换、`a,b` 独立均匀，允许自适应 `q` 次 E 查询与 `T` 次 `P/P^{-1}` 查询，区分独立均匀理想置换的优势 `≤ min{1, 2qT/N}`。
- Transcript proof sketch：固定攻击随机币；坏 transcript 为公共 P 的输入或输出与构造查询移位后有重叠，union bound 概率 `≤2qT/N`；好 transcript 中真实世界约束 `r+s` 个同一随机置换映射、理想世界为 `r` 与 `s` 两个独立置换映射，likelihood ratio `(N)_r(N)_s/(N)_{r+s} ≥1`，正优势只在坏 transcript。
- Codex 明确表示**无法判断** `(a,b)` 相关/仅支持大小 `M` 的情形。这条标准界只在 G3.13 条件归约的 ideal jPRF 混合后（`K_in/K_out` 独立均匀）使用；不能用于 support-limited keys。
