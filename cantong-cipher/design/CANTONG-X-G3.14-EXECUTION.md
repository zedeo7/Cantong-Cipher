# Cantong-X G3.14 执行结果：三个 G3.13 障碍的修复方案

**日期：** 2026-12-30  
**状态：** H512 canonical v1.2 规范/KAT 可接受为研究候选；**G4 仍 NO-GO；suite7 不冻结/不实现/不默认启用；NO PRODUCTION**。  
**总判定：** 三个障碍分别得到“构造修复 / 定理陈述修正 / 路线选择”的处理，但没有一个把 G4 变成实际通过。

## 1. 障碍一：HMAC-SHA512/SHA256 跨哈希 joint PRF → v1.2 same-family 修复

**已采纳的 v1.2 研究候选：**

- 唯一密码学变更：`K_ak = Trunc32(HMAC-SHA512(K_raw, L_H512V2_AK || ctx))`（原 v1.1 是 HMAC-SHA256；截取完整 64B HMAC 的最左 32B）。
- 其余 X/字段/Pad/T/K_in/K_out/槽长不变。
- 版本隔离：magic `ARGSEAL4` / version 4；新 `suite_id=7`、`transform_id=4`；8 个信封/AK 标签升 `/v2`（HBIND、AK、AK_AAD、HTAG、AEADKEY、CHUNK、FOOTER、EOF）；4 个共享核心 KDF 标签保持 `/v1`（PADKEY、TAGKEY、PAD、TAG）。v1.1 仍为 suite6/transform3；解析器按 suite 硬分派，禁止混用/回退。
- 核心 KAT（同 v1.1 输入）：只有 `K_ak` 改变，`da13f12c…0499ad → 7b67169aa6c154c72f96f1d45d833a37cdf0819d916d7f489cf83f0c877a2289`；K_raw/K_pad/K_tag/Pad/C/T/K_in/K_out 逐字节同 v1.1。完整 Header 的 ctx 因 v2 HBIND/suite7 改变，wrapped_ak/header_tag/H_full 不在核心 KAT 中，仍需完整信封实现/KAT。

**解决的障碍：** 三个子密钥不再是“同 key HMAC-SHA512 + HMAC-SHA256 的跨哈希联合 PRF”；全部来自同一 HMAC-SHA512，只需 HMAC-SHA512 多点（PRF512-MQ）与嵌套/多实例（PRF512-OUT）PRF 假设；截断 32B 仍均匀独立。Codex 的“单独 PRF 不推出 joint”反例不再阻断跨哈希 `K_ak`。

**仍未解决：** 真实 HMAC-SHA512 的多点/嵌套/多实例 PRF、key-splitting、K 暴露时 transcript 非独立、IFM key recovery 仅条件、KEM/AK/A6/固定 P 等全部 OPEN；v1.2 并未证明 HMAC 或 G4。

**验证：** 规范 checker 48/48；Python v1.2 KAT（6 tests、selftest 13/13、verify、compare）与 Go v1.2 KAT（6 tests、vet、self-test 10 checks）及第三独立实现一致；core SHA `4346c68f…`。两个参考实现只做核心派生，无 X-Wing/完整 Header/suite codec。

## 2. 障碍二：support-only EM 反例 → 修正定理/采样模型

- C1/C2 反例确实否定“仅依赖支持大小 M 的任意相关密钥分布”界；它们**不适用于 H512 的真实采样**：H512 的 `X←U_1024` 独立均匀，故 `K_in,K_out = X` 两半是独立均匀 `U_512×U_512`（支撑 `N²=2^1024`），不是任意 M-支持相关分布。
- `0.632N`、`0.468N` 是攻击者枚举 `K_raw→K_pad→Pad` 得到的**候选像覆盖集合大小**，不是采样分布；full-image 与两个投影的乘积差别很大，候选对强耦合。不能把像大小当概率律。
- 在 G3.13 的 jPRF 理想混合下，公开 C/T 与 X 独立，D_view 回到独立均匀密钥，才能套随机置换两-key EM 标准界；若拒绝 jPRF，只是没有证明，不自动产生 C1/C2 攻击。
- 低熵 X-seed（若改成 `X=G(R)`、`|R|<1024`）会破坏 A2，可能回到支持集风险；当前 v1.1/v1.2 的 X 是独立均匀 1024-bit，不存在该 seed 限缩。低熵 K_ak/泄漏不属于 X 采样 seed。
- v1.2 same-family 红队：未发现新攻击/反例；K_ak 截断、标签、版本隔离、Kp/Kt 碰撞、K 暴露、多目标、K_ak+AK/wrapped 的影响已审计；旧 v1.1/v1.2 不混用。

**结论：** 这是“改对定理陈述和游戏”的解决，不是证明一般 support-only 界；H512 的 G4 仍需 jPRF 等假设。

## 3. 障碍三：固定公开 `P_T` → 三条可行路线，无“补证明”捷径

- **A. 明确接受理想置换假设：** 把 `P_T` 视为随机公开置换（A4），得到 G3.13 条件定理；`q_E=2,q_P=0` 理想项 0，`q_P≪N` 时项为 `4q_P/2^512`；`q_P≈N` 时有满码本约 1/2 下界。必须向评审明示这是模型假设，**不能称实际固定 `P_T` 证明**。
- **B. 换 keyed permutation/标准原语：** Threefish-512（512-bit block/key、tweak、72 轮；未标准化/无正式 PRP 证明/需新实现审计）或 AES-256（标准、分析充分，但 16B block/32B key，H512 的 512-bit 候选口径不再保留）等；需要新 suite/G4/实现与侧信道，不是当前 H512 小修。AES-256 还使候选密钥空间降到约 2^256。
- **C. 放弃独立 EM 层：** 只保留外层 XChaCha20-Poly1305 及其 A2 边界，T64-2/H512 留 suite5 实验默认关闭；不在产品安全声明依赖固定 `P_T`。这是范围移除，不是数学证明；当前产品最小风险推荐。
- **D. P_T-specific 严格证明：** 只能继续对 `C20c∘Λ∘C20c` 证明足够的 q≤2 优势/TV/无低复杂度结构界；当前无已知路径、OPEN。
- 推荐：产品→C；研究保留 EM 512-bit 条件候选→A（明确条件）；若必须独立 EM 纵深→B 重新设计并走 G4；若要求 G4 证明真实固定 `P_T`→D OPEN。

## 4. 独立复核与最终判定

- 总体裁判 `G3.14_REFEREE.md`：`156f5bb6…`；第二审计 `G3.14_TOY_REFEREE.md`：`91e679a5…`。两者：canonical v1.2 研究规范 + 核心 KAT 可接受；无未关闭 Blocker/High/Medium；G4 仍 NO-GO、无生产。
- `G3.14_H512_V12.md` `70e12422…`；`G3.14_H512_SPEC_V12.md` `58972368…`；`G3.14_SUPPORT_RESOLUTION.md` `55b67a47…`；`G3.14_FIXEDPT_RESOLUTION.md` `4eb0365e…`；`G3.14_H512_PYREF_V12.md` `28d460eb…`；`G3.14_H512_GOREF_V12.md` `6f99125d…`。
- 规范/KAT 接受为 **研究候选**；不是 suite7 生产冻结、不是 G4/G5、不是 HMAC/P_ONLY 证明。v1.1 规范/KAT 永久历史保留；旧 suite4/5 不变。
