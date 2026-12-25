# 参同密码 / Cantong Cipher

> **下一代高安全、高压缩归档加密研究计划**  
> 2026-12-26 阶段快照 · 研究预印本，未经同行评审或外部密码学审计

**Cantong Cipher（参同密码）** 是一个双平面归档加密框架：**Cantong-S** 用一次性口令解锁的 Vault、X-Wing（X25519 + ML-KEM-768）混合接收者、每归档随机 AK、压缩帧与 XChaCha20-Poly1305 提供可部署的稳定骨架；**Cantong-X** 在同一信封内研究 64 字节宽块的 Even–Mansour 张量层 T64-2/TEM-512 rev.1。稳定平面与实验平面共享格式与工程，但**实验平面在 G3–G5 完成前不得作为默认路径**。

## 先读

- **[Cantong Cipher 研究预印本（中文）](papers/Cantong-Cipher-Preprint-2026-12-26.md)** — 汇总 2026-12-25/26 的全部设计、A2-S/A2-X 实现、G3.1–G3.6 分析、形式化结果、证据等级、局限与路线图。
- 同文 DOCX/PDF（若已生成）：`papers/Cantong-Cipher-Preprint-2026-12-26.docx` / `.pdf`。
- [命名说明：参同密码 / Cantong Cipher](NAMING.md)
- [路线图（G3.7 起至下一代算法）](ROADMAP.md)

## 当前结论（一句话版）

- **Cantong-S**：功能、CLI、格式与 Go 测试已完成，作为 v3.0.0 参考实现（旧代码标识仍为 `argoseal`/`ARGSEAL3`）。尚无人类外部密码学审计；无静态前向保密；Vault 是单点；压缩存在长度侧信道。
- **Cantong-X / T64-2 rev.1**：实现、KAT、可逆性、受限统计与对称性分析通过；**G3 仍 PARTIAL/OPEN**。`B_byte(Λ)=B_lin(Λ)=20` 已由双求解器/MILP 闭合；`B_bit(Λ)` 仍 `20 ≤ B ≤ 32` 且 OPEN；GF(2)-线性对称已用 0-轨道张成定理完全闭合；仿射/非线性、全轮 trail、实际 EM 归约均 OPEN。**不得将 T64-2 宣称为已证明安全、后量子 PRP 或默认启用。**
- 下一步：G3.7 已把 P1 的 s=4 的 8 个 cube 报告为 UNSAT（DRUP 留证，RUP 未完整验证）、P3 增至 23,993 条割但主问题仍 Optimal 20；覆盖 32/240，**B_bit 仍 OPEN [20,32]**（见 [ROADMAP](ROADMAP.md) 与预印本附记）。稳定线可独立先行外部审计；最终目标是一个**高安全（可审计、标准化原语、可验证构造） + 高压缩（zstd/DEFLATE 逐帧、低开销）**的下一代归档算法。

## 参考实现与证据

现有 v3.0.0 参考实现、规范、测试、评审和全部原始日志位于 [`../argoseal/`](../argoseal/README.md)：

- 规范：[A2 规范](../argoseal/docs/SPEC-A2.md) · [T1/T1X 规范](../argoseal/docs/SPEC-T1.md) · [A1 规范](../argoseal/docs/SPEC.md)
- 阶段报告：[G3.6 汇总](../argoseal/review/G3.6_REPORT.md) · [G3.5 EM](../argoseal/review/G3.5_EM_REPORT.md) · [G3.4](../argoseal/review/G3.4_REPORT.md) · [G3.3](../argoseal/review/G3.3_REPORT.md) · [G3.2](../argoseal/review/G3.2_REPORT.md) · [G3.1](../argoseal/review/G3_T64_2_REPORT.md)
- 原始构建：[v3.0.0 发布包](../argoseal/release/argoseal-v3.0.0.zip) · [G3.6 分析包](../argoseal/release/argoseal-G3.6-analysis.zip)
- 复现入口：`../argoseal/README.md`（Go 1.25+，vendor；`a2*` 命令；`selftest`；三层 Python CLI 套件；独立协议复核脚本）。

## 命名与兼容

对外使用 **参同密码 / Cantong Cipher**；现有二进制、格式魔数和 Go 模块仍保留 `argoseal` / `ARGSEAL3` / `a2*` 作为历史与兼容标识（详见 [NAMING.md](NAMING.md)）。这不是偷偷改名：旧归档/旧命令继续有效；完整代码包与格式后缀的重命名将在兼容层和外部评审之后进行。

## 目录

```text
cantong-cipher/
  README.md          本页
  NAMING.md          名称、寓意、旧标识关系、备选
  ROADMAP.md         从 G3.7 到 G4/G5/G6 与下一代算法的路线
  papers/            预印本 Markdown + DOCX/PDF
```

> 研究性声明：本计划中的 T64-2/TEM-512 是**实验研究候选**，不是生产密码算法。任何“安全/通过/可部署”的说法必须以独立、可复现的 G3/G4/G5 证据为前提；在证据不足时，正确结论就是 OPEN。
