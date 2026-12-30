# Cantong-X G3.11 执行结果：H512 与缩轮 trail 新证据

**日期：** 2026-12-30  
**状态：** 研究候选与独立复核；未改生产代码、格式、KAT 或默认行为。  
**总判定：** G3.11 = **CONDITIONAL RESEARCH CANDIDATE / G4 OPEN / NO PRODUCTION**。G4 仍 NO-GO；suite 6 不可冻结/实现/默认启用；suite 5 仍 EXPERIMENTAL / 默认关闭。

本轮按 [G3.11 计划](CANTONG-X-G3.11-PLAN.md) 并行推进五条工作流，并由独立红队、toy 审计与总体裁判复核。

## 1. 新主候选：X-Seed-H512

### 1.1 设计（canonical v1，研究规范候选；完整字段/标签以 ENVELOPE 为准）

每接收者仍为**恰好两次独立 X-Wing 封装** → `ss1, ss2` 各 32B：

- `K_raw = ss1 || ss2`（64B / 512-bit 秘密，不再压成 32B AEAD key，也不拆成两个 additive pad）。
- `K_pad = HMAC-SHA512(K_raw, L_PADKEY || ctx)`（64B）。
- `K_tag = HMAC-SHA512(K_raw, L_TAGKEY || ctx)`（64B）。
- `K_ak = HMAC-SHA256(K_raw, L_AK || ctx)`（32B，同时依赖两把 ss）。
- `Pad = HMAC-SHA512(K_pad, L_PAD || ctx || nonce || BE32(0)) || HMAC-SHA512(..., BE32(1))` = 128B。
- `C = X xor Pad`；`T = HMAC-SHA512(K_tag, L_TAG || ctx || nonce || C)` 完整 64B；先常数时间验证 tag 再解 X。
- `X = X_in || X_out` 各 64B 随机；`K_in=X[0:64]`、`K_out=X[64:128]`。
- 新 suite 6/v4 草案与原 DP2 同槽长：每槽 2520B（hint16 + nonce24 + ct1/ct2 各1120 + wrapped_ak48 + C128 + T64），Header `64 + 2520N`；H512 使用独立 `ARGSEAL4/h512/.../v1` 标签，**不能与 DP2 的标签/域混用**。旧 suite 4/5、v3 未改、未迁移。

### 1.2 理论结果（条件性）

在“两 ss 独立、HMAC-SHA512 为 512-bit-key PRF、联合子密钥/无内部拆分、X 未知”的明确模型下：

- 未知 X：枚举 `(ss1,ss2)` 对 2^512 个，每个给一个候选 X；真值在内，完整 X 候选集合 ≤2^512。按真实的 `K_raw-pair → K_pad → X` 像（理想 PRF 占位率）约为 `0.632·2^512`；`K_in/K_out` 投影约 `0.468·2^512`；全扫差分像优势约 0.696–0.699。
- 对照：若直接枚举**任意 2^512 个 K_pad 字符串**（超集、不能验证 tag），X 候选约 2^512、`K_in/K_out` 约 0.632N、优势约 0.650；两种口径成本都为 2^512，报告已明确区分。
- 只有 `K_raw-pair` 枚举能验证 tag；`K_tag` 的 512→512 像碰撞使 valid pair 期望约 3（T1 scaled toy 3.156/2.75；T4 toy 3.25/2.67），distinct valid K_pad/X 才约 2；不降低 2^512 扫描成本。
- **已知 X 改进：** 公开 `C xor X = Pad(K_pad)`；H512 不再有 DP2 的 `Pad(K1) xor Pad(K2)` 加法两表 MITM。在 HMAC-SHA512 512-bit-key PRF、无 key-splitting 条件下，通用恢复 `K_raw/K_pad` 约 2^512（不是下界证明，未发现 <2^512 攻击）。DP2 已知 X 的特定 MITM 约 2^256 时间/内存。因此 **H512 可取代 DP2 成为新的 primary conditional research candidate**；DP2 保留为 baseline，wide-block 为后备。此比较不构成已证安全的严格排序。
- G3.8 的 2-query 支持集攻击：H512 下仍需约 2^512 候选枚举；约 2^256 部分扫描无常数优势；全扫是公开码簿阈值（约 1/2，toy ~0.65），不是对 2^512 对手的非平凡保证。

### 1.3 仍不可省略的边界

1. **X-Wing 安全等级约 128-bit**（IETF 草案，NIST level 1）；32B ss 不叠加成 256/512-bit；两独立封装不把整体提到 512-bit。
2. **单 ss 泄漏**：剩约 2^256；K_ak 由 K_raw 导出，枚举 K_ak 可得 AK 约 2^256，且给 K_raw 约 256-bit 条件熵，但得到真 K_raw/通过 Pad 仍约 2^512；不构成 2^256 得 X 的已知捷径。
3. 任一接收者/私钥/ss/X 泄漏即得 X；多接收者共享 X、不隔离；已知 X 对每槽 H512 约 2^512（DP2 为每槽 2^256）；`K_raw`/nonce 必须每次新鲜。
4. K_pad/K_tag/K_ak 同根多用途、联合 HMAC PRF、域分离、完整 64B tag、HMAC-SHA512 512-bit-key PRF/无内部拆分、KEM 安全、多接收者交集/广义生日、完整归档 game、外层旧 K_aead 公开盐 HKDF、固定公开 `P_T` 全轮、整体 AK 256-bit **仍 OPEN/G4 NO-GO**；不证明实际固定 P_T 全轮 EM 安全，不带来端到端增益。
5. 仍无生产实现/KAT/侧信道/G5/外部人类评审。

## 2. T6 缩轮 ARX trails：solver 成功，得到有限精确结果

本轮成功安装 z3-solver 5.5.0（`<workspace>/_g311_deps`；wheel SHA `da263914…fef5c`；使用 Python urllib 下载绕过 pip 临时目录权限）。修复三个模型问题（三参 `z3.Xor` 只取两参、输入状态别名、逐档 `push` 未 `pop`），早期受影响结果已隔离到 `invalid_pre_pop_fix/`，不得引用。以下为修复后结果，已由独立裁判重算/前向模拟复核：

| raw C20 搜索空间 | 结果 | 证据 |
|---|---|---|
| r=1（一个 column round，4 QR/16 加），任意非零输入差 | **min weight = 0** | z3 SAT + 独立真实前向模拟 1,048,576/1,048,576 命中（概率 1 差分） |
| r=1，输入差为单 bit | **min weight = 2** | W=0/1 UNSAT，W=2 SAT；独立模拟 2^22 命中率约 0.24985 |
| r=1，输入单 bit 且输出单 bit | **W=0..20 全 UNSAT** | 该类 trail 最小 weight >20/未找到（不是通用下界） |
| r=2（column+diagonal，8 QR/32 加），任意非零输入差 | **min weight = 2** | W=0/1 UNSAT，W=2 SAT；独立模拟约 0.25 |
| r=2，输入差单 bit | **OPEN；W=0..19 UNSAT → 已证 ≥20** | g38 log/partial JSON；lead 补跑 W=19 UNSAT（39.1 s）；g33 独立复核到 W0..18 并另存结果 |
| r=3 | **OPEN；W=0..3 UNSAT → 已证 ≥4**；W=4 unknown（90s timeout） | 非完整最小 weight |
| r≥4 | 未做 | — |

- “轮”= 一个 ChaCha column 或 diagonal round；weight=Σ 每个 32-bit 加法的 exact xdp+ 权重（0..30 位计数，validity 独立校验）。weight0 witness 是**线性结构**，属于 raw C20 单个 column round；不是多轮区分器或密钥恢复。
- 未复现文献 headline 数字（2 轮 2^-24 / 1 轮单 bit 2^-5..2^-7）；轮口径/输入差限制/权重定义可能不同，**不能声称完成文献 trail 校准**。per-addition 权重与真实前向模拟一致是已校准项。
- **范围严格限定 raw C20 r≤2**；没有做 `Λ` 边界、前后 C20c 复合、P_T 全轮、线性/积分/代数或 20 轮安全结论；r=3 与 r=2 单 bit 均 OPEN。不得把结果外推到 T64-2/TEM-512 或默认路径。
- UNSAT 为 z3 solver-cert，非 DRUP/LRAT；SAT witness 已被独立模拟确认。

## 3. 独立复核与证据等级

- **独立总体裁判** `G3.11_REFEREE.md`（G3.12 更正后 SHA-256 `8c31f11c…`）：H512 可作为新的 primary conditional research candidate；无未关闭 Blocker/High/Medium 审稿错误；G4 NO-GO；不可冻结/实现/默认启用 suite 6。裁判重跑 H512/ENVELOPE/红队/比较四套 toy 一致；独立 z3/numpy 复核 r1/r2 结果。**G3.12 红队更正：旧“多目标 2^504”句已撤回（canonical 每槽 ctx/nonce 不同，逐槽验证成本抵消 N 目标倍率；仍约 2^512）**。
- **独立红队** `G3.11_H512_REDTEAM.md`（`96844e9e…`）：在明确假设下未发现 <2^512 HMAC key-splitting/MITM/tag-oracle/多接收者等攻击；X-Wing 128、known-X 只约 2^512（非下界）、单 ss 2^256 等边界已写入；计数口径已修正。
- **独立 toy 审计** `G3.11_H512_TOY_REFEREE.md`（`f9ac4c71…`）：公式一致，独立 toy 复现 pair 像约 `0.632N/0.468N/0.70`、full-K_pad 超集约 `N/0.632N/0.65`；K_pad/K_tag 碰撞与 known-X 无两表 MITM 已验证。
- **独立 trails 复核** `G3.11_TRAILS_REFEREE.md`（`9b37c5bd…`）：独立重写 ChaCha QR/Z3 模型确认 r1/r2 结果；r2 单 bit 的报告中“≥19”是复核时点（当时只看到 W≤18）；随后最终日志含 W19 UNSAT，lead 又独立重跑 W19 UNSAT（39.1s），所以最终≥20。此差异是收尾时间差，不是结果矛盾。缺少原始 `g311_r2_singlebit.json`（只有 logs/partial JSON），因此仍为 OPEN，不外推。
- `G3.11_H512.md`（`9997d906…`）、`G3.11_H512_ENVELOPE.md`（`1ab14006…`）、`G3.11_H512_COMPARISON.md`（G3.12 多目标更正后 `ee736c82…`）为最终文字版；最终 hash/口径以裁判表为准。

## 4. 下一步/停止条件

1. **H512 作为 G4 第一候选**：下一步先形式化游戏（HMAC-SHA512 512-bit-key PRF、联合子密钥、无 key-splitting、已知-X、多接收者、K_ak 先验、nonce、完整归档）。若这些假设无法被接受，H512 与 DP2 均不能称安全；wide-block 仅后备。
2. **明确系统安全目标**：若项目要求任何攻击成本 ≥512-bit，必须先处理 **X-Wing ~128-bit / AK 256-bit** 上限（升级 KEM/密钥根，或承认只以 128/256-bit 为整体边界）；H512 的 2^512 只是条件候选枚举空间，不是端到端安全等级。
3. **T6 下一步**：若继续，先让独立证明/解出 r=2 单 bit 的 ≥20 以上或 r=3 W=4 SAT/UNSAT；当前只保留 raw C20 r≤2 有限结果，不投入无界全轮搜索。求解日志/证书可复现，wheel 可按报告 hash 重下载（仓库不收录大 wheel）。
4. **不进入生产**：G4仍 NO-GO；不修改 suite 4/5、CTZIP 默认路径、归档格式或现有 KAT；suite 6 不冻结/不实现，直到正式证明、独立复核、G5/KAT 与外部评审完成。
