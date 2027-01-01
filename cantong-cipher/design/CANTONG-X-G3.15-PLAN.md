# Cantong-X G3.15 研究方向：Cantong-X-RP（公开随机置换重构）

**日期：** 2027-01-01  
**状态：** 方向设计与可执行研究计划；尚无实现、KAT 或 G4 证明。  
**GitHub 基线：** `main = 6accfc716c34ea2e618206c1a258fc49378776b7`（G3.14 已发布）；本次读取未见更新提交或分支。

## 0. 动机：不要再把固定公开 `P_T` 当成随机置换

G3.13/G3.14 已经把问题压缩到最清楚的形式：

- H512 v1.2 已把跨 HMAC-SHA512/SHA256 联合 PRF 障碍降为同族 HMAC-SHA512 假设；H512 的真实 `X` 是独立均匀 1024-bit，support-only 反例针对的是错误采样模型；
- 但在“真实固定公开 `P_T = C20c ∘ Λ ∘ C20c`”下，G4 仍缺实际证明：随机-P 平均界不能迁移到固定 P；`P=id` 等固定置换存在 q_E=2、q_P=0 的显式反例；满码本下任意固定 P 的 DDT/TV 也到约 1/2；
- 继续靠 G3.8 式有限 trail/仿射阴性，不足以证明固定 `P_T` 的 q≤2 安全；继续做“给任意固定置换一个普适界”已被反例否定。

因此新的方向应直接移除“固定 P”这一堵塞点，而不是继续在原命题上消耗循环搜索。G3.14 已经把路线分成 A（理想置换假设）、B（换 keyed/标准原语）、C（放弃独立 EM 层）、D（P_T-specific 严格证明）。本计划把 **B 中“公开随机置换”分支具体化为可检验的方案 `Cantong-X-RP`**；若 B 失败则 C 是产品回退，D 保留为开放数学项目。

## 1. 核心假说：每归档构造公开随机置换 `P_pub`

在现有 H512 v1.2 密钥隐藏层之上，定义新的研究候选 `Cantong-X-RP`：

- 每归档独立采样公开随机材料 `r ← U_512`（或对应 wide-block 原语的公开随机 key/tweak 组合）；
- `P_pub = P_r` 来自一个公开的、被独立分析的 `512`-bit-block 置换族（首选候选 Threefish-512 类；备选 AES-256 基 wide-block/标准宽块模式；原 `P_T` 不再是此方向的必需部件）；
- 公开 `r` 写入新 suite/transform 的 Header，并由认证层覆盖；`r` 与 `X`、AK、Vaccine 无关且每归档新鲜；
- `E_X(z) = P_pub(z ⊕ K_in) ⊕ K_out`，z 为 512-bit block；`X = X_in||X_out` 128B 由 H512 v1.2（或后续优化）保护，`K_in/K_out` 是前后 64B；
- 依然使用 H512 v1.2 的 HMAC-SHA512 same-family 派生、Pad/Tag、K_ak、两 X-Wing 槽及 v1.2 的域/版本隔离；新 suite/transform（下一空闲编号，格式待设计）不得与 suite7/v1.2 混用。

**关键区别：** 这里不是“假设固定 P_T 是随机置换”；`r` 是每归档新采样的公开随机值，`P_r` 在理想密码模型下是独立随机置换。 adversary 知道 r 并可以查询 `P_pub`，这正对应随机-P 定理允许的 `P/P^{-1}` oracle；`r` 不是秘密，不承担密钥作用。 

## 2. 理论目标：把 G4 归约成标准假设 + 随机-P 定理

在以下假设置下尝试得到正式 theorem：

- **R1** 公开置换族 `(P_r)` 是理想密码/PRP：随机公开 r 使 `P_r` 为独立均匀置换（标准 ideal-cipher/PRP 假设；需选具体 primitive 并独立分析）；
- **R2** H512 v1.2 的 HMAC-SHA512 same-family PRF（G3.14 A3′）成立；KEM ss 独立均匀（理想化 A1）；X uniform（A2）；完整 Header 公开模拟（A6）补齐；
- **R3** `r` 与 X、KEM、AK 独立；每归档只使用一次；Header 绑定 r。

目标形式（需逐步证明/修正常数）：

`Adv^{prp-CT}_{RP} ≤ Adv^{jPRF}_{H512} + Adv^{ideal-cipher}_{P_r-family} + Adv^{EM-ideal, random P}(q_E, q_P)`，

其中最后一项在独立均匀 `K_in,K_out` 下为 `min{1,2q_E q_P/N}`（q_E=2 时 `min{1,4q_P/N}`；q_P=0 时为 0）。“随机 P”现在由每归档的公开随机 `r` 真正提供，而不再需要固定 `P_T` 的全轮随机性证明。

**仍需诚实保留：** ideal cipher/PRP 是标准计算假设，不是无条件证明；实际 primitive（Threefish/AES-wide-block）需要审计、测试和侧信道；H512 的 HMAC-SHA512 PRF、KEM 128-bit、AK 256-bit、完整 Header A6、多目标紧界等不因 R1 自动关闭；G5 实现/KAT 全部待做。

## 3. 可执行研究步骤（小步、可停止）

### R0：先做方向决策与形式化（本计划之后立即）

1. 形式化 `RP-PRP` 游戏：公开 `r`、`P_r/P_r^{-1}` oracle、H512 v1.2 CT/T、E oracle、完整 Header；明确 q_P 包含公开 P 查询、随机 r 的生成/公开方式。
2. 写出随机-P EM 定理在公开随机 `P_r` 下的归约；检查 ideal-cipher 与“随机置换独立于 key”的量词差异；检查公开 r 是否被 adversary 选择（必须由归档构造者随机采样并认证）。
3. 给“每个 r 只允许一次 X-Seed”的 nonce/domain separation、公开 r 重用、跨归档重用和降级规则。
4. 成功判据：得到无逻辑跳跃的条件 G4 theorem；若发现 ideal-cipher 模型不能直接套随机-P EM（例如需要 P 与 r/x 独立性的额外条件不成立），写清最小额外假设或撤回 RP 方向。

### R1：选择公开置换族并做密码学审查（两条候选，不同时冻结）

- **首选研究候选：Threefish-512 类**（512-bit block、512-bit key、128-bit tweak、72 rounds；公开但非 NIST 标准，需缩轮/全轮分析与实现审计）。用公开随机 key/tweak 实例化为 `P_pub`；仅作公开置换，不作秘密加密。
- **备选候选：AES-256 基标准 wide-block/宽块模式**（如经过审查的 EME/CMC 等；需明确 block size、密钥/公开 tweak、PRP 证明、侧信道和 Go 实现）；若使用 128-bit block 或其扩展，需重新定义 512-bit state/组合，不可把 AES-CTR 直接当作单块置换。
- 对每个候选产出：安全假设、已知攻击/缩轮结果、结构性质（差分/线性/不可能差分/积分）、性能、代码依赖、公开参数大小和失败模式；若没有可接受 primitive，RP 方向不进入 G4。

### R2：规范与格式（研究 suite，不冻结生产）

- 新 suite/transform 编号、Header 中公开 `r` 的字节/长度/绑定、HBIND/header_tag/AAD、与 suite7/v1.2 的隔离；
- 公开 `r` 每归档随机采样的熵与生成器；多接收者共享同一 `r`/`X`/`P_pub`，但每槽仍两独立 X-Wing；
- 验证顺序：格式/身份 → Header 认证 → H512 v1.2 tag/Pad → public P 的 key 检查 → EM 解密；失败 fail-closed；
- 任何对 `r` 或 `P_pub` 的篡改、回退、跨归档替换必须被拒绝；资源上限/性能预算。

### R3：独立参考实现与 KAT（只研究，不进生产）

- 独立 Python/Go `P_pub` 参考实现（优先 Threefish-512；要有官方/公开测试向量交叉）、H512 v1.2 组合 KAT、完整 Header 往返、负例；
- 独立第三实现/复核；benchmark 512-bit block 吞吐、每归档开销、与 T64-2 的对比；
- 边界：不在 suite7 或默认路径加入任何新代码；不改 A2/CTZIP 默认；G5 前不做默认启用。

### R4：独立评审与 G4/G5 门槛

- 独立密码学裁判：R1–R3、ideal-cipher 量词、公开 r、H512 假设、A6、KEM/AK、格式/KAT；
- 只有“R1 得到可接受的公开置换族安全假设 + R2 条件证明成立 + R3 实现/KAT 独立通过 + 外部评审”才可讨论 G4；G5 仍需完整实现、侧信道、资源、互操作审计。
- **停止/回退：** 若没有可接受的公开置换族，或 ideal-cipher 归约不成立，或任何实际 `<2^512` 攻击/新结构问题，则停止 RP，不硬推 suite；产品路线回退 C（放弃独立 EM 层，仅外层 AEAD；T64-2/H512 保持 suite5 实验默认关闭），D（P_T-specific 严格证明）保留为开放数学问题。

## 4. 与 G3.14 三障碍的对应

| G3.14 障碍 | Cantong-X-RP 的处理 |
|---|---|
| HMAC-SHA512/SHA256 跨哈希 joint PRF | 沿用 H512 v1.2 same-family HMAC-SHA512；仍保留真实 HMAC PRF 假设（未证明） |
| support-only EM 反例 | 沿用真实独立均匀 X 采样，不把候选像当采样分布；R1 随机 P 也须与 X 独立 |
| 固定公开 P_T 不可归约 | **核心改变**：每归档公开随机 P_r，理想密码假设下 P_r 是随机置换，随机-P EM 定理可用；不再需要对固定 P_T 的全轮随机性证明 |
| X-Wing 128 / AK 256 / 完整 Header A6 | 不因 RP 自动关闭；另需 KEM 升级/目标决策、A6 证明与完整归档评审；若目标 ≥256/512-bit 必须先升级 KEM/根/AK/外层 |

## 5. 成功标准（下一阶段可验收）

1. 一份可审查的 `RP-G4` 定理（含 R1 公开 random-P 的准确抽象、R2 假设、常数/逆查询）；或者明确反例/归约失败并停止。
2. 一份公开置换族审查报告（Threefish 或标准 wide-block 备选），含已知分析、实现依赖、性能、风险。
3. suite/transform 规范草案 + 独立 Python/Go 核心 KAT/负例；无生产改动。
4. 独立总体裁判；明确 G4/G5 状态；若通过条件门槛，才允许讨论实现实验分支。

## 6. 立即第一步建议

先执行 **R0（形式化 RP 游戏）+ R1（Threefish-512 / 标准 wide-block 审查）**，不要先写生产代码。R0 的关键检查是：公开随机 `r` 的 ideal-cipher 模型是否真的给随机-P EM theorem 所需的 `P` 独立均匀置换；若是，G4 的主障碍从“证明固定 P_T”变成“接受/审查一个标准公开置换族的 ideal-cipher/PRP 假设”。这可能比继续证明 T64-2 更接近可交付的理论结论。
