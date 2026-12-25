# 设计过程稿

本目录保留三个子智能体独立完成的设计/调研草案，用于说明最终方案的来源：

- `01-kdf-proposal.md`：KDF、ROM 与密钥包装。
- `02-yescrypt-notes.md`：yescrypt 机制调研及借鉴边界。
- `03-archive-proposal.md`：归档容器、tar 安全与 CLI。

这些文件**不是最终规范**。三份草案在 nonce 长度、分块、Footer、keyfile 语义等地方互不兼容；最终实现以 [`../docs/SPEC.md`](../docs/SPEC.md) 为准（ArgoSeal-A1：XChaCha20-Poly1305、1 MiB 分块、链式 tag + Footer、单次 Argon2id、可选 keyfile 与口令组合）。过程稿中的参数、字段和承诺不要用于实现或互操作测试。
