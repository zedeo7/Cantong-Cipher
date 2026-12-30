# Cantong Cipher · 参同密码 — 文档 / Documentation

项目总体介绍见仓库首页的 [中文](../README.md#中文) · [English](../README.md#english) 部分。本目录集中保存论文、设计、验证、代码签名与发行文档。

## 中文

### 从这里开始

- [研究预印本（PDF）](papers/Cantong-Cipher-Preprint-2026-12-26.pdf) · [Markdown](papers/Cantong-Cipher-Preprint-2026-12-26.md) · [DOCX](papers/Cantong-Cipher-Preprint-2026-12-26.docx)
- [路线图](ROADMAP.md) · [命名说明](NAMING.md) · [安全策略](../SECURITY.md)
- [A2 规范](../argoseal/docs/SPEC-A2.md) · [参考实现与构建](../argoseal/README.md)

### CTZIP 软件与桌面版

- [Windows 原生桌面版使用与构建](DESKTOP.md) · [浏览器图形界面](GUI.md) · [原型实现记录](PROTOTYPE.md)
- [CTZIP 文献透镜（Lens）](LENS.md) · [原生文献检索页签](LENS-GUI.md)
- [浏览器 Lens 页签](LENS-WEBUI.md) · [检索加速与基准](LENS-SPEED.md)
- [架构设计](design/CTZIP-DESIGN.md) · [压缩升级与安全边界](design/CTZIP-COMPRESSION.md) · [WinRAR 与后端可行性](design/CTZIP-FEASIBILITY.md)
- [实现记录](CTZIP-P0-IMPLEMENTATION.md) · [互操作夹具与结果](design/CTZIP-INTEROP-NOTES.md) · [WinRAR CLI 验证](design/CTZIP-WINRAR-CLI-VALIDATION.md)
- [代码签名与证书](SIGNING.md) · [证书公钥说明](certs/README.md)

### 独立复核与资源加固

- [CTZIP P0 复核](CTZIP-REVIEW.md) · [GUI 与加固复核](CTZIP-GUI-REVIEW.md) · [原生桌面复核](CTZIP-NATIVE-REVIEW.md)
- [文献透镜复核](CTZIP-LENS-REVIEW.md)
- [浏览器 Lens 与检索加速复核](CTZIP-LENS-WEBUI-REVIEW.md)
- [资源加固报告](CTZIP-HARDENING.md) · [旧浏览器壳复核（历史）](CTZIP-DESKTOP-REVIEW.md)

### 研究记录

- G3.8：[仿射/非线性对称](../argoseal/review/G3.8_AFFINE_NONLINEAR.md) · [全轮迹](../argoseal/review/G3.8_FULLROUND_TRAILS.md) · [固定公开 P_T 的 Even–Mansour](../argoseal/review/G3.8_EM_FIXED_PT.md) · [独立复核](../argoseal/review/G3.8_REFEREE.md)
- [Cantong-X G3.9 研究计划](design/CANTONG-X-G3.9-PLAN.md)
- [Cantong-X G3.9 执行结果](design/CANTONG-X-G3.9-EXECUTION.md) · [G3.9 独立复核](../argoseal/review/G3.9_REFEREE.md)
- [Cantong-X G3.10 EM DP2 候选](design/CANTONG-X-G3.10-DP2.md) · [G3.10 独立复核](../argoseal/review/G3.10_REFEREE.md)
- [Cantong-X G3.11 H512 与缩轮 trail](design/CANTONG-X-G3.11-EXECUTION.md) · [G3.11 独立复核](../argoseal/review/G3.11_REFEREE.md)
- [Cantong-X G3.12 H512 规范 v1.1、KAT 与 G4 游戏](design/CANTONG-X-G3.12-EXECUTION.md) · [G3.12 独立复核](../argoseal/review/G3.12_REFEREE.md)
- [Cantong-X G3.13 G4 证明冲刺与数学障碍](design/CANTONG-X-G3.13-EXECUTION.md) · [G3.13 独立复核](../argoseal/review/G3.13_REFEREE.md)
- [Cantong-X G3.14 三个障碍的修复](design/CANTONG-X-G3.14-EXECUTION.md) · [G3.14 独立复核](../argoseal/review/G3.14_REFEREE.md)
- G3.6：[汇总](../argoseal/review/G3.6_REPORT.md) · G3.5：[EM](../argoseal/review/G3.5_EM_REPORT.md) · G3.4：[张量分析](../argoseal/review/G3.4_REPORT.md) · G3.3：[分析](../argoseal/review/G3.3_REPORT.md)
- G3.7：[s=4 覆盖](../argoseal/review/G3.7_P1_S4.md) · [强割](../argoseal/review/G3.7_P3_STRONG.md)

### 发行物

- [Windows 便携发行包 0.6.0](release/CTZIP-0.6.0-windows-x64.zip) · [预编译二进制](bin/) · [原生界面截图](screenshots/)
- 早期版本的发行包已从主分支移除；对应复核仍作为历史保留。

## English

The project overview is on the repository home page in the [Chinese](../README.md#中文) and [English](../README.md#english) sections. This directory holds the preprint, design notes, verification records, code-signing information, and releases.

### Start here

- [Research preprint (PDF)](papers/Cantong-Cipher-Preprint-2026-12-26.pdf) · [Markdown](papers/Cantong-Cipher-Preprint-2026-12-26.md) · [DOCX](papers/Cantong-Cipher-Preprint-2026-12-26.docx)
- [Roadmap](ROADMAP.md) · [Naming](NAMING.md) · [Security policy](../SECURITY.md)
- [A2 specification](../argoseal/docs/SPEC-A2.md) · [Reference implementation and builds](../argoseal/README.md)

### CTZIP software and desktop app

- [Windows native desktop guide](DESKTOP.md) · [Browser GUI](GUI.md) · [Implementation notes](PROTOTYPE.md)
- [CTZIP Literature Lens](LENS.md) · [Native Lens workspace](LENS-GUI.md)
- [Browser Lens tab](LENS-WEBUI.md) · [Search acceleration and benchmarks](LENS-SPEED.md)
- [Architecture](design/CTZIP-DESIGN.md) · [Compression and security boundaries](design/CTZIP-COMPRESSION.md) · [WinRAR and backend feasibility](design/CTZIP-FEASIBILITY.md)
- [CTZIP implementation](CTZIP-P0-IMPLEMENTATION.md) · [Interop fixtures](design/CTZIP-INTEROP-NOTES.md) · [WinRAR CLI validation](design/CTZIP-WINRAR-CLI-VALIDATION.md)
- [Code signing and certificate](SIGNING.md) · [Public certificate notes](certs/README.md)

### Independent reviews and hardening

- [CTZIP P0 review](CTZIP-REVIEW.md) · [GUI and hardening review](CTZIP-GUI-REVIEW.md) · [Native desktop review](CTZIP-NATIVE-REVIEW.md)
- [Literature Lens review](CTZIP-LENS-REVIEW.md)
- [Browser Lens and acceleration review](CTZIP-LENS-WEBUI-REVIEW.md)
- [Resource hardening](CTZIP-HARDENING.md) · [Old browser wrapper review (historical)](CTZIP-DESKTOP-REVIEW.md)

### Research records

- G3.8: [Affine/nonlinear symmetry](../argoseal/review/G3.8_AFFINE_NONLINEAR.md) · [Full-round trails](../argoseal/review/G3.8_FULLROUND_TRAILS.md) · [Even–Mansour with fixed public P_T](../argoseal/review/G3.8_EM_FIXED_PT.md) · [Independent review](../argoseal/review/G3.8_REFEREE.md)
- [Cantong-X G3.9 research plan](design/CANTONG-X-G3.9-PLAN.md)
- [Cantong-X G3.9 execution results](design/CANTONG-X-G3.9-EXECUTION.md) · [G3.9 independent review](../argoseal/review/G3.9_REFEREE.md)
- [Cantong-X G3.10 EM DP2 candidate](design/CANTONG-X-G3.10-DP2.md) · [G3.10 independent review](../argoseal/review/G3.10_REFEREE.md)
- [Cantong-X G3.11 H512 and reduced-round trails](design/CANTONG-X-G3.11-EXECUTION.md) · [G3.11 independent review](../argoseal/review/G3.11_REFEREE.md)
- [Cantong-X G3.12 H512 spec v1.1, KAT and G4 game](design/CANTONG-X-G3.12-EXECUTION.md) · [G3.12 independent review](../argoseal/review/G3.12_REFEREE.md)
- [Cantong-X G3.13 G4 proof sprint and mathematical obstructions](design/CANTONG-X-G3.13-EXECUTION.md) · [G3.13 independent review](../argoseal/review/G3.13_REFEREE.md)
- [Cantong-X G3.14 fixes for the three obstructions](design/CANTONG-X-G3.14-EXECUTION.md) · [G3.14 independent review](../argoseal/review/G3.14_REFEREE.md)
- G3.6: [summary](../argoseal/review/G3.6_REPORT.md) · G3.5: [EM](../argoseal/review/G3.5_EM_REPORT.md) · G3.4: [tensor analysis](../argoseal/review/G3.4_REPORT.md) · G3.3: [analysis](../argoseal/review/G3.3_REPORT.md)
- G3.7: [s=4 coverage](../argoseal/review/G3.7_P1_S4.md) · [strong cuts](../argoseal/review/G3.7_P3_STRONG.md)

### Releases

- [Windows portable release 0.6.0](release/CTZIP-0.6.0-windows-x64.zip) · [Prebuilt binaries](bin/) · [Native screenshots](screenshots/)
- Earlier release packages were removed from the main branch; their reviews remain for history.
