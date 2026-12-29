# Cantong-X G3.10：EM 白化密钥 DP2（Double-Pad）候选

**日期：** 2026-12-30  
**状态：** **CONDITIONAL CANDIDATE / OPEN-G4**；研究草案 + toy + 独立红队/裁判，未冻结 suite 6、未实现、未进生产。  
**结论一句话：** canonical DP2 在明确条件模型下把 G3.8 的 2-query 支持集攻击从约 `2^256` 推到约 `2^512`；这是**条件候选通过**，不是 512-bit 安全等级，也不是 G4/G5 通过。

G3.9 已证明：X-Seed 若由 AK、单个 X-Wing 或“两 X-Wing 后压成 32B AEAD key”保护，公开密文下攻击者枚举最终 256-bit key 即可得到 `≤2^256` 个候选 X。本轮按计划深化为 **DP2 双重掩码**：两把独立 256-bit 掩码共同保护 X，任何单把 key 都不能单独验证或剥层。

## 1. DP2 canonical v1 规范（摘要，完整字段/标签以 ENVELOPE 为准）

- 每归档随机 `X = X_in || X_out`，各 64B（128B CSPRNG）；`K_in = X_in`，`K_out = X_out`。
- 每接收者 **恰好两次独立 X-Wing 封装**，得共享秘密 `ss1, ss2` 各 32B；没有第三个 `ss_ak`。
- 令 `ctx_i = HBIND_v2 || BE16(i)`，`HBIND_v2 = SHA-256(L_HBIND || v4_prefix || 每槽 hint/slot_nonce/ct1/ct2)`；标签字符串、HBIND 与槽布局按 `G3.10_DP2_ENVELOPE.md`。
- `K1_i = HMAC-SHA256(key=ss1_i, msg=L_DP2_K1 || ctx_i)`；`K2_i = HMAC-SHA256(key=ss2_i, msg=L_DP2_K2 || ctx_i)`。
- `K_ak_i = HMAC-SHA256(key=ss1_i||ss2_i, msg=L_DP2_AK || ctx_i)`；**AK 必须由两个秘密共同包裹**。
- `Pad(K, role)` = 4 个 HMAC-SHA256 块：`HMAC-SHA256(K, L_DP2_PAD || role_byte || ctx_i || slot_nonce_i || BE32(c))`，`c=0..3`，拼成 128B；role1/2 对应两把 key。
- `C_i = X xor Pad(K1_i, 0x01) xor Pad(K2_i, 0x02)`（128B）。
- `T_i = HMAC-SHA512(key=K1_i||K2_i, msg=L_DP2_TAG || ctx_i || slot_nonce_i || C_i)`（完整 64B，不截断、不派生 TagKey、不使用公开盐 HKDF）。
- 新格式草案仅属 `ARGSEAL4` / v4 / suite 6 / transform 3：每槽 2520B（hint16 + nonce24 + ct1 1120 + ct2 1120 + wrapped_ak48 + C128 + T64），Header `64 + 2520N`，N=1..256。旧 suite 4/5、v3 与生产代码 **完全未改**。
- 验证顺序：先验证格式/长度/旧 suite 拒绝 → 两次解封装 → 推导 `K_ak`、解 `wrapped_ak` 并验完整 header tag → 计算并**先以常数时间验证完整 64B `T_i`** → 再恢复 X。任一失败 fail-closed。

## 2. 支持集结果：条件性达到目标

在“X 未知、无 KEM 破缺、HMAC 为理想联合 PRF、只公开 C/T”的窄模型中：

- 对每对 `(a,b) ∈ {0,1}^256 × {0,1}^256` 计算 `X_{a,b} = C xor Pad(K1(a),1) xor Pad(K2(b),2)`；真 X 必在，完整 X 候选集合 ≤`2^512`；
- 理想 PRF 下 `K_in/K_out` 投影均值约 `0.632·2^512`（占位率启发式；独立 toy 实测约 0.629–0.636N）；
- 错误 pair 的 64B tag 通过概率约 `2^-512`；全扫后 tag-valid 期望约 `1+Poisson(1)`，但产生这些候选仍需约 `2^512` 扫描；
- 约 `2^256` 的扫描只覆盖 `2^-256`，不再有 G3.8 的常数优势；全扫到 `2^512` 后仍有公开码簿差分像阈值（约 1/2，toy 0.646–0.649），**这不是对 2^512 对手的非平凡两查询安全**；
- `K_out` 对称攻击同样需要约 `2^512`；只修 `K_in` 不够。

## 3. 必须同时承认的限制（不可省略）

1. **X-Wing 安全等级约 128-bit**（IETF 草案，NIST PQC level 1）。两把 32B `ss` 输出不等于 256-bit 或 512-bit 安全；`2^512` 只是条件候选枚举空间。DP2 不提升 X-Wing/AK/整个归档的安全上限。
2. **已知 X 的 MITM 约 2^256 时间/内存**：`C xor X = Pad(K1,1) xor Pad(K2,2)` 可两边建表相交恢复 `(K1,K2)`。所以 DP2 不是标准 512-bit-key AEAD；若 X/KEM 私钥/ss 泄漏，其他接收者不隔离（共享 X；逐槽约 2^256 可恢复）。
3. **两把 ss 必须独立**：单 ss 派生两把 key、两个 KEM 槽复用、只用一个 ss 包裹 AK、或两把 key 同 role/同 pad 都会退回 2^256 或直接相消。`K_ak` 只依赖 ss1 时，先枚举 ss1 恢复 K1 再枚举 K2，约 2^257 即得候选 X，故 canonical 采用 `ss1||ss2`。
4. **tag 必须是完整联合 64B HMAC-SHA512**；只用 K1、K2、`K1 xor K2`、两 tag 的 XOR/拼接或截断都可能单 key/256-bit 过滤。
5. **不是标准 512-bit-key 原语**；HMAC 联合 PRF、相关密钥、`K_ak`/Tag/K1 跨用途、多接收者交集/广义生日、外层旧 `K_aead` 公开盐 HKDF、完整归档 game、固定公开 `P_T` 全轮、整体 AK 256-bit 等仍 OPEN。G4 NO-GO，suite 6 不冻结/不实现，suite 5 继续 EXPERIMENTAL / 默认关闭。
6. G3.8 的固定公开 `P_T` 全轮 EM 安全与公开码簿阈值问题没有因此解决；DP2 只是白化密钥分发/候选分布候选。

## 4. 被评估并否定的替代方案

- **“两份 AEAD 密文都公开”**：单把 key 可单独解开一层；不达标。
- **Cascade double AEAD（仅公开最外层密文，外层 tag 公开）**：外层 tag 只依赖 K2，可先枚举/过滤 K2（128-bit tag → 约 `2^384` 尝试；≥256-bit tag → 约 `2^257`），再解内层；**失败**，只作反例。
- **两轮 Even–Mansour（每轮 256-bit 轮密钥扩展）**：约 `2^256` 猜钥攻击；3-mask MITM 也约 `2^256` 时间/内存；不行。
- **3 轮/更多 256-bit 轮密钥**：无已证 2^512 保证；标准界要求随机置换/独立轮密钥，且 r≥3 也达不到 512-bit。r≥4 的强上界 OPEN。
- **key-dependent P_T / AK 混合轮常量**：枚举 256-bit AK 可同时算 P/K；若用独立密钥则对象不再是公开 P_T，需新 PRF 假设与全轮分析。
- **K_in/K_out 各直接用 256-bit 扩展**：G3.8 支持集/`K_out` 对称攻击仍在约 2^256。
- **Wide-block 路线（Threefish-512 类）**：作为**第二研究候选**可避免 known-X 的 2^256 加法 MITM（理想 512-bit-key 密码下 generic 密钥恢复约 2^512），但仍受 X-Wing ~128-bit、单 ss 暴露 2^256、非标准原语/无全轮分析、实现/审计成本等限制；不是 DP2 的简单替代，也未过 G4。详见 `G3.10_WIDEBLOCK_ALTERNATIVE.md`。

## 5. 复核与落地

- EM 报告：`argoseal/review/G3.10_DP2_EM.md`（`4ca8b742…`）
- 信封草案：`argoseal/review/G3.10_DP2_ENVELOPE.md`（`96193a0d…`）
- 独立红队：`G3.10_DP2_REDTEAM_FINAL.md`（`d0003158…`；旧 `G3.10_DP2_REDTEAM.md` 是历史快照）
- 总体裁判：`G3.10_REFEREE.md`（`c5376757…`；最终以工作区文件为准）
- toy 专项审计：`G3.10_DP2_TOY_REFEREE.md`（`3bec6260…`，审计时快照；报告中的旧文档 hash 以本执行报告最终值为准）
- 备选：`G3.10_EM_ALTERNATIVES.md`（`9a505f36…`）、`G3.10_WIDEBLOCK_ALTERNATIVE.md`（`02caddd6…`）
- 五套 toy 已在隔离副本重跑并一致；canonical DP2 的独立 toy `g310_dp2_toy.py` 只实现 K1/K2/Pad/Tag；`K_ak`/wrapped_ak/header_tag 由 envelope toy 验证。完整字段/记录标签表以 ENVELOPE 为准，不声称 EM 报告全文逐字相同。
- 独立总体裁判结论：**无未关闭的 Blocker / High / Medium 审稿错误**；DP2 = CONDITIONAL CANDIDATE / OPEN-G4；G4 NO-GO；不能冻结/实现/默认启用 suite 6。此前 High/Medium 修正（X-Wing 128-bit、known-X、两报告不一致、公开盐 HKDF、旧数字、r4 错误上界等）均已关闭或撤回。

**本轮落地产物：** DP2 canonical v1 规范草案、信封布局与 toy、独立红队、toy 审计、总体裁判；**没有**生产代码/新 suite/默认行为改变。下一步若继续：在 G4 中正式证明联合 HMAC PRF/完整 game，明确 X-Wing 128-bit 是否可接受（若要求 ≥512-bit 则 DP2 不满足），评估已知 X/多接收者紧界与宽块替代，再决定是否值得进入 suite 6/KAT/实现/G5。
