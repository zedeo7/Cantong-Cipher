# CTZIP 外部归档互操作夹具（公开合成数据）

本目录是 CTZIP P0 的独立互操作夹具与验证脚本，**不是产品依赖**，也不含任何真实/敏感数据。
全部内容由 `prepare_fixtures.py` 合成（9 个普通文件 + 9 个目录，共 2315 字节普通文件数据）；
归档由独立工具（7-Zip 21.07、WinRAR 6.00 的 Rar.exe/WinRAR.exe）或 Python 标准库生成，
没有使用 CTZIP 生成期望值。

## 密码（公开测试值，切勿用于真实数据）

| 用途 | 值 |
|---|---|
| 类 Bridge Key（64 位小写 hex） | `0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef` |
| ZipCrypto 旧式密码（故意与 Bridge Key 不同） | `ctzip-fixture-ZipCrypto-legacy-not-for-bridges` |
| 错误密码负向测试 | `ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff` |
| 候选探针临时 Vault 口令 | `ctzip-interop-public-vault-passphrase-2026` |

候选 `ctzip export-portable` 运行时另生成随机 Bridge Key，不在上表中；只放在
`results/candidate-export/revealed-test-bridge-key.txt`（同为公开合成数据）。

## 目录

| 路径 | 内容 |
|---|---|
| `payload/` | 普通原文树：嵌套目录、Unicode 文件名/内容、空目录、零字节文件、可执行脚本 `tools/run.sh`（0755） |
| `samples/` | 11 个归档夹具（见下表） |
| `expected/manifest.json` | 机器可读的原文清单、夹具清单、公开密码、归档精确字节哈希 |
| `expected/SHA256SUMS.txt` | 原文文件 + 夹具归档的 SHA-256 清单 |
| `prepare_fixtures.py` | 用 stdlib + 已安装 7z.exe/Rar.exe/WinRAR.exe 重新生成夹具 |
| `verify_fixtures.py` | 不依赖 CTZIP 的独立校验（stdlib tar/zip、内置纯 Python WinZip AES 读取、7z/UnRAR CLI） |
| `candidate_probe.py` | 用夹具测试候选 `ctzip`（`extract`、`export-portable`、`key-unlock`）并输出 JSON |
| `results/verify-report.json` | 独立校验结果（本提交：71 项全部通过） |
| `results/candidate-probe.json` | 候选二进制探针结果（按二进制 SHA-256 记录） |
| `results/candidate-export/` | 候选导出的公开测试 `.portable.zip`/`.portable.ctkey`、临时 Vault/接收者与 key-unlock 输出 |
| `results/pyzipper-probe.txt` | pyzipper / 网络受限的记录（未安装、未测试） |
| `results/tool-versions.json` | 工具路径、版本、字节数与 SHA-256 |
| `results/prepare-log.json` | 生成命令的退出码与输出尾部（argv 中测试密码未落盘） |

## 夹具一览

| 文件 | 格式/加密 | 密码 | 用途 |
|---|---|---|---|
| `samples/plain_pax.tar` | 未压缩 POSIX PAX tar（20 KiB 记录块，尾部标准零填充） | — | 普通 tar；PAX path 承载 Unicode；含空目录与 0755 脚本 |
| `samples/plain_deflate.zip` | 普通 Deflate ZIP，UTF-8 flag，显式目录项 | — | 普通 ZIP；Unix external_attr 保留 0755 |
| `samples/plain_lzma2.7z` | 7z LZMA2 | — | 普通 7z |
| `samples/bcj_lzma2.7z` | 7z BCJ + LZMA2 | — | x86 BCJ 过滤样本（合成字节，不执行） |
| `samples/aes256_lzma2_data_only.7z` | 7z AES-256，`-mhe=off` | Bridge Key | 仅数据加密；文件名仍明文 |
| `samples/aes256_lzma2_header_encrypted.7z` | 7z AES-256 + `-mhe=on` | Bridge Key | 文件名/头加密；候选 `.portable.7z` 后备 profile |
| `samples/aes256_ae2_7zip.zip` | WinZip AES-256，**全部文件 AE-2** | Bridge Key | 首选便携桥正向夹具；9 个普通文件全部方法 99、AES extra `0200 4145 03 0800` |
| `samples/aes256_winrar.zip` | WinRAR 6.00 创建的 AES-256 ZIP，**7 个 AE-1 + 2 个 AE-2** | Bridge Key | 真实 WinRAR 写出的混合 AE 版本；非 ASCII 名使用 GBK 原始名 + 0x7075 Unicode Path（CRC 有效） |
| `samples/zipcrypto_legacy_7zip.zip` | 旧式 ZipCrypto（7z `-mem=ZipCrypto`） | ZipCrypto 旧式密码 | 负向：必须识别为非 AES，绝不作为桥接受 |
| `samples/plain_rar5.rar` | RAR5（Rar.exe 6.00，`-ma5`） | — | 普通 RAR5 只读夹具 |
| `samples/aes256_rar5_header_encrypted.rar` | RAR5 AES-256 + 加密文件名（Rar.exe `-p -hp`） | Bridge Key | 可选 RAR 密码测试；不作为导出桥候选 |

说明：

- `aes256_winrar.zip` 由安装的 WinRAR.exe 6.00 通过 CLI 生成；它把一个 55B/零字节小成员写成
  AE-2、其余写成 AE-1，属于 WinZip 规范允许的同包混合；设计稿要求读取端同时接受 AE-1/AE-2。
- 7-Zip 21.07 生成 ZIP 时若不加 `-mcu=on`，在中文 Windows 上会把非 ASCII 名写成 GBK 原始名 +
  `0x7075`（而不是 UTF-8 flag）。为让主 AE-2 夹具保持最简，本目录的 7z ZIP 生成命令加了
  `-mcu=on`；`aes256_winrar.zip` 保留了真实 WinRAR 的 `0x7075` 行为作为互操作边界。
- `.7z` 的 AES-256 没有 MAC；RAR 不作为桥；这些夹具只证明格式/工具行为，不构成安全认证。
- 夹具归档字节哈希以 `expected/manifest.json`/`SHA256SUMS.txt` 为准。重新生成时归档时间戳、
  工具线程调度等可能改变归档字节哈希；原文 payload 的哈希是确定的。

## 运行

在工作区根目录（`请假侠`）执行：

```powershell
# 独立校验当前夹具（不需要 ctzip；当前提交 71/71 通过）
python -X utf8 cantong-cipher/design/ctzip-interop-fixtures/verify_fixtures.py

# 重新生成（覆盖 samples/ 内归档与 expected 清单；需要 7z.exe、Rar.exe、WinRAR.exe）
python -X utf8 cantong-cipher/design/ctzip-interop-fixtures/prepare_fixtures.py

# 候选 ctzip 探针（运行后用 results/candidate-probe.json 查看；脚本本身 exit 0 只表示探针跑完）
python -X utf8 cantong-cipher/design/ctzip-interop-fixtures/candidate_probe.py
```

`verify_fixtures.py` 的可用参数：`--7z PATH`、`--unrar PATH`、`--skip-tools`（仅 stdlib 检查）、
`--keep-work`。它会把临时解压放在 `_work/`，默认结束即删除。

工具路径默认值（可用环境变量 `CTZIP_7Z`、`CTZIP_RAR`、`CTZIP_WINRAR`、`CTZIP_UNRAR` 或参数覆盖）：

- `C:\Program Files\7-Zip\7z.exe`（7-Zip 21.07 x64）
- `C:\Program Files\WinRAR\Rar.exe`、`WinRAR.exe`、`UnRAR.exe`（WinRAR 6.00 x64）

这些工具**不**被复制到本目录或产品仓库。pyzipper 未安装（见 `results/pyzipper-probe.txt`）；
`_pydeps/` 仅是为将来可选 `pip install --target` 准备的目录。完整结论、未做项与候选结果见
[`../CTZIP-INTEROP-NOTES.md`](../CTZIP-INTEROP-NOTES.md)。

## 许可/来源

- `payload/` 与夹具归档内容为合成的公开测试数据（CC0-1.0 / public domain），不含第三方作品、个人信息或密钥。
- 本目录的 Python 脚本可随项目复用（CC0-1.0）；它们不是经审计的库，`verify_fixtures.py` 中的
  纯 Python AES 只是独立校验辅助。
- 归档由独立工具生成/读取。7-Zip：LGPL-2.1+ 含 unRAR 限制；WinRAR/RAR/UnRAR：RARLAB 专有软件
  （本机 Rar.exe 的版本横幅显示试用版）。未再分发任何工具二进制；正式产品前请复核 RAR 许可。
