# ArgoSeal 示例

这里的 Vault、压缩包、目录和密文都只使用**公开演示口令**，用于体验命令与核对往返结果，不能代表真实数据的安全性。

演示口令（不要用于任何真实文件）：

```text
ArgoSeal-Demo-2026!
```

`sample-tree/` 是公开示例源目录；`sample.zip` 是它的一个普通 ZIP。目录中同时保留 A1、T1、A2-S 与 A2-X 示例，便于核对兼容与互拒。

## 1. A2-S：新稳定架构（推荐）

`demo.avlt` 是用演示口令、`--profile fast` 创建的演示 Vault；`demo.recipient.json` 是从该 Vault 导出的公开接收者公钥包。**Vault 也是公开演示文件，绝不能用于真实数据。**

在 `argoseal` 目录中执行（`a2open/a2unpack/vault-pub` 会提示或通过 `--passphrase-file` 提供演示口令；`a2seal/a2pack` 只需要公钥包，不需要口令）：

```powershell
# 用演示 Vault 解开 sample.zip.a2.aseal，结果与 sample.zip 逐字节相同
.\dist\argoseal.exe a2open -i .\examples\sample.zip.a2.aseal -o .\out\sample.zip --vault .\examples\demo.avlt

# 解开目录归档；目标目录必须不存在；空目录也会保留
.\dist\argoseal.exe a2unpack -i .\examples\sample-tree.a2.aseal -o .\out-tree --vault .\examples\demo.avlt

# 自己重新加密：只需公开接收者包，无需 Vault/口令
.\dist\argoseal.exe a2seal --to .\examples\demo.recipient.json -o .\my-sample.a2.aseal .\examples\sample.zip
.\dist\argoseal.exe a2pack --to .\examples\demo.recipient.json -o .\my-tree.a2.aseal .\examples\sample-tree

# 可选：用非交互口令文件做 Vault 操作（末尾一个换行会被去掉）
Set-Content -NoNewline -Encoding utf8 .\demo-pass.txt 'ArgoSeal-Demo-2026!'
.\dist\argoseal.exe a2open --passphrase-file .\demo-pass.txt -i .\examples\sample.zip.a2.aseal -o .\out\sample.zip --vault .\examples\demo.avlt
Remove-Item .\demo-pass.txt
```

`sample.zip.a2.aseal`、`sample-tree.a2.aseal` 是 suite 4（A2-S）示例；`inspect --json` 会显示 `version:3`、`suite_id:4`、`transform_id:0`、`experimental:false`、`slot_count:1`、`authenticated:false`。真实使用请创建自己的 Vault：`vault-init -o my.avlt --profile balanced`，再 `vault-pub -i my.avlt -o my.recipient.json`。`--to` 可重复以添加多个接收者。

## 2. A2-X：T64-2 实验示例（仅研究，不要用于真实秘密）

`sample.zip.a2x.aseal` 是 suite 5 示例，使用 T64-2/TEM-512 rev.1。它必须显式 `--experimental`；**不代表 T64-2 已通过密码学验证**（阶段 1 只做了 G0–G2 的实现/初步观察，G3–G5 未完成）：

```powershell
.\dist\argoseal.exe a2xopen --experimental -i .\examples\sample.zip.a2x.aseal -o .\out\sample-x.zip --vault .\examples\demo.avlt
.\dist\argoseal.exe a2xseal --experimental --to .\examples\demo.recipient.json -o .\my-sample.a2x.aseal .\examples\sample.zip
```

成功时 stderr 会打印实验警告；`a2open` 拒绝 A2-X 文件，`a2xopen` 拒绝 A2-S 文件。`inspect --json` 对 A2-X 显示 suite 5/transform 2/experimental true。

## 3. T1：上一代高压缩套件（保留）

```powershell
.\dist\argoseal.exe copen -o .\out\sample-t1.zip .\examples\sample.zip.t1.aseal
.\dist\argoseal.exe cunpack -o .\out-tree-t1 .\examples\sample-tree.t1.aseal
.\dist\argoseal.exe cseal --compress auto -o .\my-sample.t1.aseal .\examples\sample.zip
```

T1 使用 `ARGSEAL2` suite 2；`copen/cunpack` 只接受 T1，`a2open/a2unpack` 只接受 A2-S；旧 `open/unpack` 只接受 A1。T1 示例没有 Vault，口令仍是公开演示口令。

## 4. A1 与 T1X 历史示例（保留）

```powershell
.\dist\argoseal.exe open -o .\out\sample-a1.zip .\examples\sample.zip.aseal
.\dist\argoseal.exe unpack -o .\out-tree-a1 .\examples\sample-tree.aseal
.\dist\argoseal.exe xseal --experimental --profile fast -o .\demo.t1x.aseal .\examples\sample-tree\README.txt
```

`sample.zip.aseal`、`sample-tree.aseal` 是 A1；T1X（suite 3、T64-1）只作旧实验/对照保留，目录没有提供 T1X 示例密文。A2-X（suite 5、T64-2）与 T1X（suite 3、T64-1）是两代不同的实验构造，互不混用。

## 5. 检查 Header

```powershell
.\dist\argoseal.exe inspect --json .\examples\sample.zip.a2.aseal
.\dist\argoseal.exe inspect --json .\examples\sample.zip.a2x.aseal
.\dist\argoseal.exe inspect --json .\examples\sample.zip.t1.aseal
.\dist\argoseal.exe inspect --json .\examples\sample.zip.aseal
```

`inspect` 不需要口令，返回 `"authenticated": false`；只表示 134 字节 A1/T1/T1X Header 或 48+1208N+16 字节 A2 Header 结构可解析，不代表密钥正确或密文未被篡改。

## 6. 边界提醒

- 演示口令和 `demo.avlt` 都是公开的；不要复用演示 Vault 或口令保存任何真实数据。**真实 Vault 和口令丢失且无离线备份时无法恢复归档。**
- A2 没有静态归档前向保密；新增加密/解包目标已存在会拒绝（没有 `--force`）；失败会清理 staging，但不做安全擦除。
- `--compress auto` 对可压缩数据可显著缩小体积；压缩长度会泄露与明文可压缩性相关的信息，交互式/可注入场景用 `--compress none`。
