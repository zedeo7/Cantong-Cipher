# Cantong-X G3.12 执行结果：H512 canonical v1.1、G4 游戏与独立 KAT

**日期：** 2026-12-30  
**状态：** CORE SPEC v1.1 / KAT PASS；**CONDITIONAL RESEARCH CANDIDATE / G4 OPEN / NO PRODUCTION**。  
**结论：** 接受 canonical v1.1 作为 H512 研究规范候选，接受其参考核心 KAT；这不是 suite 6 生产冻结，也不是 G4/G5 通过。G4 仍 NO-GO；suite 6 不可冻结/实现/默认启用；suite 5 仍 EXPERIMENTAL / 默认关闭。

本轮按 [G3.12 饱和式计划](CANTONG-X-G3.12-PLAN.md) 并行完成 8 个工作流：规范收口、G4 形式化、攻击性红队、KEM 上限、Python 独立参考、Go 独立参考、总体裁判、KAT/规范第二审计。

## 1. 规范 v1.1 收口（关闭 S1/S2）

`G3.12_H512_SPEC.md` 只澄清接口歧义，不改密码构造：

- **X 作用域：** 每归档只采样一次 128B X，同一归档全部接收者槽共享同一 `X/K_in/K_out`；每槽各自随机 `slot_nonce` 与两次独立 X-Wing 封装，产生各自的 `K_raw_i/K_pad_i/K_tag_i/K_ak_i/Pad_i/C_i/T_i/wrapped_ak_i`。
- **ctx：** `ctx(i)=HBIND_v2||BE16(i)`，`i` 为 **零基实际槽下标**，`0 ≤ i < N`，槽起点 `48+2520 i`。
- **字节序：** 所有多字节协议整数（version、suite_id、flags、header_len、chunk_size、slot_count、reserved、BE16(i)、BE32 计数、BE64 常量等）统一无符号大端。
- 12 条 H512 标签字面/ASCII/终止 NUL/长度与 G3.11 一致；48B prefix、2520B 槽、Header `64+2520N`、N=1/2/256 边界均一致。
- 规范检查脚本 **41/41 通过**；`G3.12_H512_SPEC.md` SHA-256 `fe275f6f…`。

**核心 KAT（研究向量，不是完整信封/KEM KAT）：**  
`ss1=00..1f`（32B），`ss2=20..3f`（32B），`ctx=00..21`（34B），`slot_nonce=40..57`（24B），`X=00..7f`（128B）；核心 9 输出 `K_raw/K_pad/K_tag/K_ak/Pad/C/T/K_in/K_out` 三方一致（规范、Python、Go；总裁判另用标准库独立重算）。`core SHA-256 = c0b9dc9a0fe48d90b1ae66dc415417378d8edd39a43978c6b57bc561f77f52db`。核心 KAT 不含 X-Wing、wrapped_ak、HBIND、header_tag、完整 Header/codec。

## 2. G4 形式化游戏（条件归约，仍未通过 G4）

G3.12 GAME 报告定义 U-PRP-CT / U-SUP / HID / K-X-KR / K-ak / MU 游戏，并给出条件归约：

- 在 **A1** 独立均匀 KEM ss、**A2** X 均匀、**A3** 组合 `(F0,F1,G)` 在 512-bit `K_raw` 下为联合 PRF（嵌套 HMAC 输出作 key）、**A4** P 为独立随机公开置换、**A5** 只公开 CT 的模型下：  
  `Adv^{prp-CT}_{H512} ≤ Adv^{jPRF}_{F0,F1,G} + Adv^{EM-ideal, random P}_{independent uniform K_in,K_out}(q_E,q_P)`。
- 对真实 `q_E=2, q_P=0` 的理想项为 0；但 **A3 jPRF 组合假设、真实 HMAC 下的已知-X 密钥恢复、初始随机 P 到固定公开 `P_T`、完整 Header 的 A6 公开模拟、`K_ak`/AK/外层 KDF、主动 support、紧多目标/多接收者界均仍 OPEN**。
- Known-X 只有 IFM（独立函数模型）下的 q/N 引理；真实 HMAC 的“已知 X 约 2^512”仍是条件性/未证下界。`K_ak` 任一 preimage 约 2^256、真 `K_raw` 仍约 2^512；单 ss 泄漏约 2^256；X-Wing 约 128-bit 更低。
- 结论：**G4 仍 NO-GO**，报告明确不把条件归约或 KAT 当作实际安全证明。

## 3. 饱和式红队与重要更正

- 未发现 <2^512 的 H512 通用 HMAC、key-splitting、MITM、已知-X、K_ak 先验、nonce/tag、多接收者交集/4SUM 攻击；这是“未发现/理想 PRF 假设下成本”，不是下界证明。
- **正式撤回旧 multi-target `2^504` 说法：** 此前 G3.11 T4/裁判曾称 N≤256 接收者可把已知-X 成本从 2^512 降到约 2^504。canonical 下每槽 `ctx_i=HBIND||BE16(i)`、`slot_nonce_i` 不同，`K_pad/K_tag/K_ak/Pad` 验证函数逐槽不同；候选命中任一目标的倍率被“每候选逐槽验证成本 ×N”抵消。独立 toy（n=12, N=4096）R=256 时 Pad 求值均值约 4354，不是 N/R≈16；预计成本仍约 2^512。
- 已更新：`G3.12_H512_GAME.md`、`G3.12_H512_ATTACKS.md`；`G3.11_H512_COMPARISON.md`（最终 `ee736c82…`）与 `G3.11_REFEREE.md`（最终 `8c31f11c…`）同步撤回；历史更正记录见 `g311_referee/g312_multi_target_correction.md`。
- 多接收者共享 X、不隔离；任一接收者/私钥/ss/X 泄漏仍可逐槽攻击，多目标/紧多用户界 OPEN。

## 4. KEM 安全上限（明确路线决策）

- 当前 A2/H512 使用 `filippo.io/mlkem768/xwing`（X25519 + ML-KEM-768 + SHA3-256；ct=1120B、pk=1216B、ss=32B）。
- **X-Wing 总体约 128-bit 目标（NIST level1）**；两把独立 X-Wing 不叠加成 256/512-bit；KEM 层恢复两 ss 约 2^128–2^129。H512 的 2^512 仅条件候选枚举/通用 HMAC 成本，不是安全等级。单 ss 泄漏约 2^256；AK/外层约 256-bit；整体保守约 128-bit。
- 升级选项（均未实现/未证明、需新 suite 与 G4）：
  - 接受 ~128-bit：保留 X-Wing + H512，成本最低；
  - ML-KEM-1024 + X448 hybrid：约 PQ category5，但 X448 约 224-bit 经典；GO stdlib 有 ML-KEM-1024，X448 需第三方；槽约 3528B；
  - ML-KEM-1024 + P-521：P-521 约 256-bit 经典、ML-KEM-1024 category5；Go stdlib 可用但需自定义 combiner/证明；槽约 3682B；
  - 纯 ML-KEM-1024：无经典 hybrid 对冲；槽约 3416B；
  - 独立带外 512-bit 根：需新分发/信任锚，当前 A2 不支持；整体 AK/外层仍 256-bit。
- 目标要求“任何攻击 ≥512-bit”时，当前 H512+X-Wing 不满足；目标整体 ≥256-bit 还需升级 AK/外层 AEAD，而不只是 H512。

## 5. 独立参考实现与 KAT 交叉验证

- **Python 参考（`g312_pyref/`）**：纯标准库独立实现；unittest 7/7、selftest 7/7、spec 对照 5/5 输入 + 9/9 输出逐字节一致；负例覆盖错误 tag/nonce/C/K_pad 互换/截断。
- **Go 参考（`g312_goref/`）**：独立 module，仅 Go 标准库；`go test -mod=readonly ./...` 5 个测试 PASS，`go vet` PASS；9 个 KAT 输出与规范/Python 一致；负例覆盖 C/T 翻转、ctx/nonce 替换、ss 单改、非法长度。
- **独立第三实现**：总体裁判另用标准库重算 KAT，全字段一致；Python/Go/规范三方一致。Go 参考的 5 测试/vet 已由总体裁判实际重跑 PASS。
- 两个参考实现都**仅核心派生**：不含 X-Wing、wrapped_ak、header_tag、HBIND、完整 Header/记录/AEAD/Footer，不是生产 codec、不是 suite 6 实现、不证明密码学安全。

## 6. 独立复核结论与最终 hashes

- **总体裁判 `G3.12_REFEREE.md`：`cbe5333f…`**；**第二审计 `G3.12_TOY_REFEREE.md`：`bf541d26…`**。两者均：CORE SPEC v1.1/KAT PASS；conditional candidate/G4 OPEN；无未关闭 Blocker/High/Medium 审稿错误（参考 API 仅余“协议不输出”措辞提醒，不是阻断项）。
- 规范：`G3.12_H512_SPEC.md` `fe275f6f…`；`h512_spec_v1_1.json` `e9aeed03…`；核心 KAT `h512_kat_core_v1_1.json` `1fde2be6…`。
- 游戏：`G3.12_H512_GAME.md` `622a93da…`；攻击：`G3.12_H512_ATTACKS.md` `8dc5c968…`；KEM：`G3.12_H512_KEM_CEILING.md` `162f3dcc…`。
- Python 报告 `G3.12_H512_PYREF.md` `f8497292…`；Go 报告 `G3.12_H512_GOREF.md` `d55b6d7a…`。
- 旧报告更正：`G3.11_REFEREE.md` `8c31f11c…`、`G3.11_H512_COMPARISON.md` `ee736c82…` 已撤回旧 2^504 句。

## 7. 下一步（仍未完成）

1. **决定系统安全目标**：接受 X-Wing ~128-bit（H512 只是组件）还是升级 KEM/根/ AK/外层；否则 H512 不能改变整体安全等级。 
2. **G4 需补证明**：真实 HMAC-SHA512 联合 jPRF 与无 key-splitting、随机 P → 固定 P_T、完整 Header A6、K_ak/AK 联合 game、主动 support、多目标紧界；任何真实 <2^512 攻击/假设失效立即撤回。
3. **G5/生产前**：在 G4 与独立评审通过后，才做 suites/完整 reference codec/KAT/侧信道/资源审计；当前仅有 H512 核心参考实现，suite 6 未冻结、未实现，suite 5 默认关闭。
4. **不进入生产**：本轮所有改动仅为研究规范、游戏、KAT、参考实现、复核与证据；不改 A2/CTZIP 默认、format 或旧 suite 4/5。
