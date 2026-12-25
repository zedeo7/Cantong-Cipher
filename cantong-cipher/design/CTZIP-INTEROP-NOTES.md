# CTZIP 外部归档互操作夹具与独立验证记录

> 日期：2026-12-26（Asia/Shanghai 宿主）。作者：`ctzip-fixtures`（独立夹具/验证准备，不是 CTZIP 实现者）。
> 状态：**夹具、生成脚本、独立校验与候选二进制探测结果**。不是安全审计、不是 WinRAR 真机验收、不是 UOS 真机测试；不修改 Go 源码/设计稿/其他报告。
> 夹具目录：[`ctzip-interop-fixtures/`](ctzip-interop-fixtures/README.md)；机器可读清单：[`expected/manifest.json`](ctzip-interop-fixtures/expected/manifest.json)；原始结果：[`results/verify-report.json`](ctzip-interop-fixtures/results/verify-report.json)、[`results/candidate-probe.json`](ctzip-interop-fixtures/results/candidate-probe.json)。

## 0. 给决策者的一页摘要

1. **已交付 11 个小型公开合成夹具**（另附 `payload/` 原文树：9 个文件、9 个目录、普通文件合计 2315 B）：普通 PAX tar、普通 Deflate ZIP、普通 7z/LZMA2、BCJ+LZMA2 7z、AES-256 数据加密 7z、AES-256 加密头 7z、**纯 AE-2 的 AES-256 ZIP**、**WinRAR 写出的混合 AE-1/AE-2 AES-256 ZIP**、旧式 ZipCrypto ZIP、普通 RAR5、加密头 RAR5。全部内容可公开，不含个人数据、真实密钥或专有素材。
2. **独立校验 71/71 通过**（[`verify-report.json`](ctzip-interop-fixtures/results/verify-report.json)，脚本未导入任何 CTZIP 代码）。`aes256_ae2_7zip.zip` 的 9 个普通文件全部经独立 ZIP 结构解析认定为 WinZip AES-256 **AE-2**（方法 99、AES extra `0200 4145 03 0800`、CRC 字段 0），用 Python stdlib 实现的 PBKDF2-HMAC-SHA1/AES-CTR/HMAC-SHA1-80 读取器和 7-Zip 21.07 CLI 均解出全部文件，SHA-256 与 payload 清单逐项一致；错误口令/无口令均失败。**ZipCrypto 被正确识别为旧式加密、不被 AES 读取器接受**；7z 只能用其旧式密码解出，用 Bridge Key 或错误密码均失败。
3. **独立工具可用性**：本机已安装 **7-Zip 21.07 x64**、**WinRAR/RAR/UnRAR 6.00 x64**、Python 3.9.1（stdlib）。7-Zip 21.07 可创建/读取 AES-256 ZIP 与 7z AES，7z 产出的 ZIP 是 **AE-2**；WinRAR.exe 6.00 产出的是 **按成员混合 AE-1/AE-2** 的 AES-256 ZIP，并给中文名写合法的 Info-ZIP Unicode Path extra 0x7075（GBK 原始名 + UTF-8 名 + 正确 CRC），不是 UTF-8 flag。
4. **pyzipper 未安装、因此没有“pyzipper 可读/写 AE-2”的结果**：向工作区 `_pydeps` 的 `pip install pyzipper==0.3.6` 因出站 HTTPS 被阻断失败（`SSLEOFError`）；对 pypi/7-zip 的 HTTPS 下载均失败，HTTP 403。没有绕过策略；详见 [`results/pyzipper-probe.txt`](ctzip-interop-fixtures/results/pyzipper-probe.txt)。没有下载官方 7zr/7zz，改用已安装的 7z.exe；AES ZIP 独立性由 stdlib 自实现读取器 + 7z CLI 提供，**不得把本脚本的纯 Python AES 当生产代码**。
5. **候选 `ctzip` 实测**（`cantong-cipher/bin/ctzip-windows-amd64.exe`，`ctzip 0.1.0-p0`，SHA-256 `6cdfcb044922568f957666434ad2d9163ac0781102bda3c5e2490b8b68520555`；结果绑定该字节）：
   - 22 个 extract 检查中 **21 个通过**；`plain_pax.tar`、`plain_deflate.zip`、plain/BCJ 7z、数据/加密头 AES 7z、纯 AE-2 AES ZIP、plain/加密 RAR5 均 `extract` exit 0 且内容一致；所有无口令/错误口令负向均失败且不留输出；ZipCrypto 即使给旧式密码也 exit 4 拒绝。
   - **唯一失败**：`aes256_winrar.zip` `extract` **exit 6**：`policy: unsafe archive entry ... "docs/..." is not valid UTF-8`。根因是候选 ZIP 读取器没有消费合法的 **0x7075 Unicode Path extra**（非 ASCII 名被 WinRAR 6.00 存为 GBK 原始字节且未设 UTF-8 flag）。7z 与标准误读修复后的独立读取器均能正确读出 `docs/说明.txt`。用同一 WinRAR 生成的 ASCII-only、AE-1/AE-2 混合 ZIP 做对照，候选可 exit 0，故不是“混合 AE 版本”被拒，而是 0x7075。诊断见 [`results/candidate-diagnostics/`](ctzip-interop-fixtures/results/candidate-diagnostics/README.txt)。**需实现方处理或明确不支持。**
   - `export-portable payload/ -o ... --to ...` 成功；`key-unlock --verify-only --portable` 输出 `CTK1 OK ... (18 entries: 9 files, 9 dirs, 2315 file bytes)`。独立 stdlib AES 读取器 + 7z 21.07 用解出的 Bridge Key 均解出全部 9 个文件并 SHA-256 全对；结构为 **9 个普通文件全部 AES-256 AE-2、方法 99、CRC 字段 0，9 个目录明文**；错误口令失败。`--reveal` 得到 64 位小写 hex、与夹具 Key 不同；默认摘要和 `--verify-only` 均不含明文 Key；zip/ctkey 字节中也不含明文 Key。对输入 ZIP 的 1 bit 密文篡改，`key-unlock --verify-only` 与 `extract` 都 exit 3 且无提交。候选 `extract` 用解出的 Key 读自己的 portable.zip exit 0、内容一致。
6. **未做/必须保留的边界**：**WinRAR 真机验收未做**（本文只用当前 Windows 宿主预装的 WinRAR 6.00 CLI 做辅助生成/读取；未做 GUI 双击、未做 WinRAR ≥7.13 目标版本矩阵、未做干净接收端）；**UOS 真机未做**；**pyzipper 读写未做**；无外部审计。详细见 §5。

## 1. 工具、版本、来源与许可证

本机为 Windows（Python `platform.platform()` 记录在 verify 结果中），宿主目录 `C:\Program Files\...` 下的工具**没有被复制进仓库**；夹具里也不含工具二进制。

| 工具 | 版本/路径 | 字节数 / SHA-256 | 来源与许可（仅记录，不构成法律意见） | 本任务用途 |
|---|---|---|---|---|
| 7-Zip console | 21.07 (x64), Igor Pavlov, 2021-12-26；`C:\Program Files\7-Zip\7z.exe` | 535040；`ed24ed04b5d4a20b3f50fc088a455195c756d7b5315d1965e8c569472b43d939` | 本机预装；官方 <https://www.7-zip.org/>；LGPL-2.1+，RAR 解压部分带 unRAR 限制 | 写 plain 7z/BCJ/加密 7z、AES-256 AE-2 ZIP、ZipCrypto ZIP；交叉读取/解压全部夹具；负向口令测试 |
| RAR console | RAR 6.00 x64（版本横幅含“试用版”），`C:\Program Files\WinRAR\Rar.exe` | 618032；`3cbe0f595c83ebdca1366ef10e2df4bf0e70d7a9425aff17a8a0c9f92c85025a` | 本机预装 RARLAB 专有软件，未再分发；输出只用于合成夹具 | 写 `plain_rar5.rar`、`aes256_rar5_header_encrypted.rar` |
| WinRAR GUI/CLI | WinRAR 6.00 x64，PE ProductVersion/FileVersion 6.0.0，`C:\Program Files\WinRAR\WinRAR.exe` | 2598448；`091a6d48b04ba8321f374da3828f8b5e9aebc1832af659f7dc64f05a125d263b` | 同上（专有，未随夹具分发） | 仅作可选对照写入器，生成 `aes256_winrar.zip`；未做 GUI 交互验收 |
| UnRAR | UNRAR 6.00 x64，`C:\Program Files\WinRAR\UnRAR.exe` | 407088；`bcbcfd0855a812cfa82485d8d90d1d4bfa11e4698bdbde37c0e5781486cef518` | RARLAB 专有/unRAR 许可；未复制 | 独立读取/解压 RAR5 夹具（正确与错误口令） |
| Python | 3.9.1，`F:\Python\Python39\python.exe` | — | PSF License；只用 stdlib | 生成 tar/plain zip、校验脚本、候选探针、纯 Python AES 辅助 |
| pyzipper（未安装） | 尝试 `pyzipper==0.3.6` 到 `_pydeps/` | — | 若安装则其依赖需另记录；本机无网络未装成 | **未做任何读/写测试** |
| 官方 7zr/7zz（未下载） | 尝试官方 URL，网络失败 | — | 未取得 | 改用本机 7z.exe 21.07 |

来源说明：`https://www.7-zip.org/`、`https://pypi.org/` 的 HTTPS 请求在本机均因 TLS/网络被阻断；curl 报 `schannel ... SEC_E_NO_CREDENTIALS`，Invoke-WebRequest 报连接关闭，HTTP pypi 返回 403。详细命令与错误见 [`results/pyzipper-probe.txt`](ctzip-interop-fixtures/results/pyzipper-probe.txt)。`results/tool-versions.json` 记录工具路径、版本头、字节数与 SHA-256；`results/prepare-log.json` 记录生成命令的退出码与输出尾部。**没有把工具依赖放入产品仓库或改动产品代码。**

## 2. 夹具清单（公开合成数据）

### 2.1 公布口令（throw-away；绝不用于真实数据）

- 类 Bridge Key（64 个小写 hex）：`0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef`
- ZipCrypto 旧式密码（故意与 Bridge Key 不同）：`ctzip-fixture-ZipCrypto-legacy-not-for-bridges`
- 错误密码负向测试：`ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff`
- 候选探针临时 Vault 口令（放在 [`results/candidate-export/vault-passphrase.txt`](ctzip-interop-fixtures/results/candidate-export/vault-passphrase.txt)）：`ctzip-interop-public-vault-passphrase-2026`

### 2.2 归档夹具（精确字节哈希；最终以 manifest 为准）

| 文件（`samples/` 下） | 字节 | 格式 / 加密 | SHA-256 |
|---|---:|---|---|
| `plain_pax.tar` | 20480 | 未压缩 POSIX PAX tar；20 KiB 记录块 + 末尾标准零填充；PAX path 承载 Unicode | `fc3ff23b3545cfa43b3411d1e6241fe053d9f04223c61aa30d23bbc68210c25b` |
| `plain_deflate.zip` | 2673 | 普通 Deflate ZIP；UTF-8 flag；显式目录项；Unix external_attr 保留 0755 | `06b36aeb81b9c662ed7b3bfe0f1d1bb9828f6479071ce32cf87eba15519ee9ed` |
| `plain_lzma2.7z` | 992 | 7z，LZMA2 | `5efb4192a491b8831ea3a5a87402c7c1d60fe5300524321539b9109d52507eef` |
| `bcj_lzma2.7z` | 1067 | 7z，BCJ + LZMA2（方法字符串 `LZMA2:12 BCJ`） | `96d44ec70253381123e3e50c3222919f32030786bd128e9dec7335dfebbba07c` |
| `aes256_lzma2_data_only.7z` | 1023 | 7z LZMA2 + AES-256，`-mhe=off`；文件数据加密、名字明文 | `8252020b3c5153cf038028ad5d2c3ca5b882c86bbd26ff5cbffdb1b54e40dcf4` |
| `aes256_lzma2_header_encrypted.7z` | 1055 | 7z LZMA2 + AES-256，`-mhe=on`；头和名字加密 | `f0b05f172f4d79ab3c551535a19fe67dbb567d809cc0eb0a9229627c0b68e3bd` |
| `aes256_ae2_7zip.zip` | 3771 | Deflate ZIP + WinZip AES-256，**9 个普通文件全部 AE-2**，9 个目录明文 | `ff48bc19ca84f4b656b55455b5104ad7df9429101b481b2879eabaaeb16e4b3e` |
| `aes256_winrar.zip` | 3936 | WinRAR.exe 6.00 的 AES-256 ZIP：**7 个 AE-1 + 2 个 AE-2**；中文名 GBK 字节 + 合法 0x7075 extra | `4bdadd66f039597d0a916209f668ce096a259bc32062a3ad6c2012d5214a738a` |
| `zipcrypto_legacy_7zip.zip` | 3429 | Deflate ZIP + 旧式 ZipCrypto（7z `-mem=ZipCrypto`） | `6b83e95d6f9413b0226d88534b51ac0e654234285566d7b1dedcc6b7feccc973` |
| `plain_rar5.rar` | 1629 | RAR5（Rar.exe 6.00，`-ma5`） | `c724d4d46943fe372dcc729e2448ff806278f9c2a090bc4b8ed8d102381a5034` |
| `aes256_rar5_header_encrypted.rar` | 2734 | RAR5 AES-256 + 加密文件名（Rar.exe `-p`/`-hp`） | `8d47369a3b629359ca901d4b2fd39bab9390394de9a524e7c2c677a579727942` |

**生成方式**：`plain_pax.tar`/`plain_deflate.zip` 由 Python 标准库生成，payload mtime 固定为 2026-01-01T00:00:00Z；7z 用 `-t7z -m0=lzma2 -mx=5`、BCJ 用 `-m0=BCJ -m1=LZMA2`、AES 7z 用 `-mhe=off/on -p<head>`；AES ZIP 用 `-tzip -mm=Deflate -mem=AES256 -mcu=on`、ZipCrypto 用 `-mem=ZipCrypto -mcu=on`；RAR5 用 `Rar.exe a -ma5 -m5`，加密加 `-p<head> -hp<head>`；WinRAR ZIP 用 `WinRAR.exe a -afzip -p<head>`。完整命令参数见 `prepare_fixtures.py`，退出码/输出见 `results/prepare-log.json`。重新生成时归档字节哈希可能随工具时间戳/线程/随机盐变化；当前提交的精确哈希在 manifest 和 SHA256SUMS 中。

### 2.3 原文 payload（所有夹具共用；精确哈希在 manifest）

| 路径 | 大小 | mode | SHA-256 |
|---|---:|---|---|
| `README.txt` | 150 | 0644 | `3e8fe954e12711a7a064de434d8b1103aa27a703671dc30047b4bead72e5a9c8` |
| `code/demo_x86.bin` | 832 | 0644 | `78b1e4628473164133b9b43203722dce1434f74a2f6af39f5ddcc55b674ac37e` |
| `data/pattern.bin` | 1024 | 0644 | `785b0751fc2c53dc14a4ce3d800e69ef9ce1009eb327ccf458afe09c242c26c9` |
| `docs/notes/hello world.txt` | 55 | 0644 | `b7a768d6a64194fd7e80d98fb8f69fed2b6bcd1df92b0d6e2f54c7fc27738f7a` |
| `docs/notes/zero-byte.txt` | 0 | 0644 | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| `docs/说明.txt` | 190 | 0644 | `4697602fae594c723832a3cb486ddb4609ed0a887e26f4dc194fc9d243a33e16` |
| `nested/level1/level2/leaf.txt` | 5 | 0644 | `26d0bac9f0c7a35b2f3322a0f4ad4517265f56b2c0f4b2ed7cb5cbd30c5868e2` |
| `tools/not_executable.sh` | 30 | 0644 | `0fa0ced1c8f73bcda38c1ff95570e3250316b937fa9d1c07ca6a9d30d00b737e` |
| `tools/run.sh` | 29 | **0755** | `198b12071c767eed65185a347cf29f09fcff3aa97becabc0138b12b503dc1266` |

空目录 9 个：`code`、`data`、`docs`、`docs/notes`、`empty-dir`、`nested`、`nested/level1`、`nested/level1/level2`、`tools`。`code/demo_x86.bin` 是合成 x86 字节模式（仅供 BCJ 过滤观察，不执行）。`.tar` 与普通 `.zip` 保留 `tools/run.sh` 的 0755；7z/rar 在 Windows 源文件系统上无 Unix 执行位语义，**不要求**它们恢复该位，内容与路径仍逐项核对。

## 3. 独立验证结果（不经过 CTZIP）

运行：`python -X utf8 cantong-cipher/design/ctzip-interop-fixtures/verify_fixtures.py`。结果：**71 项检查，0 失败**，`all_checks_passed=true`；原始输出在 [`results/verify-report.json`](ctzip-interop-fixtures/results/verify-report.json)（UTC 时间见其中 `checked_at_utc`；本地 2026-12-26）。脚本使用：

- 普通 TAR：Python `tarfile`（成员类型/名称/大小/SHA-256/Unix mode）+ 7z 解压交叉核对；
- 普通 ZIP：`zipfile`（成员集合、内容、external_attr Unix mode）+ 独立 ZIP 字节解析；
- WinZip AES ZIP：脚本内置 stdlib-only 读取器（PBKDF2-HMAC-SHA1 1000 轮、16B salt、AES-256-CTR、HMAC-SHA1 截 80 bit、AE-1 CRC / AE-2 CRC=0 规则），同时核对中央目录与本地头；
- 7z/RAR：只通过外部 `7z.exe` 的 `l -slt`/`x`/`t` 与 `UnRAR.exe`（RAR）；不伪造 stdlib 7z/rar 解析器；
- 所有解压树与 `expected/manifest.json` 的路径集合、目录集合（含空目录）、逐文件大小/SHA-256 比较，并拒绝链接/非普通文件。

关键结果：

| 夹具 | 独立分类 / 行为 | 验证 |
|---|---|---|
| `plain_pax.tar` | `ustar` @257；PAX；9 个文件/9 个目录（含空目录） | tarfile 全部内容+mode 一致；7z 解出树一致 |
| `plain_deflate.zip` | 非加密，`none` | 成员集合精确；`run.sh` Unix mode 0755；内容一致；7z 一致 |
| `plain_lzma2.7z` | 7z LZMA2 | 7z 列出，解压内容一致 |
| `bcj_lzma2.7z` | 7z 方法显示 `LZMA2:12 BCJ` | 7z 解压内容一致 |
| `aes256_lzma2_data_only.7z` | 7z AES-256 数据加密，`-mhe=off` | 无口令可列出 `README.txt` 名字；有 Key 解压一致；无口令/错误口令解压失败 |
| `aes256_lzma2_header_encrypted.7z` | 7z AES-256 + 加密头 | **无口令列目录失败**；有 Key 列出并显示 `LZMA2`+`7zAES`、解压一致；错误口令失败 |
| `aes256_ae2_7zip.zip` | **`aes256_ae2`**；所有普通成员 AES-256/AE-2 | 9 个普通文件、9 个目录；独立 stdlib 读取器 HMAC 通过并解出 9 文件 SHA-256 全一致；错误口令拒绝；7z 解出一致、错误口令失败 |
| `aes256_winrar.zip` | **`aes256_ae_mixed`**（7×AE-1 + 2×AE-2，强度均 3/AES-256）；1 个非 ASCII 名靠 0x7075 解析 | stdlib 读取器能按 AE-1/AE-2 各自规则认证/解压 9 文件 SHA-256 全一致；错误口令拒绝；7z 解出一致；脚本验证 0x7075 的 CRC32 与 UTF-8 |
| `zipcrypto_legacy_7zip.zip` | **`zipcrypto_legacy`**（flag bit0 + 方法 8，无 0x9901 AE extra） | AES-only 读取器用 Bridge Key 也报 `NotWinZipAES`；7z 只有用旧式密码才能解出一致；用 Bridge Key、错误密码均失败 |
| `plain_rar5.rar` | RAR5 magic | 7z 与 UnRAR 都解压一致 |
| `aes256_rar5_header_encrypted.rar` | RAR5 AES-256 + 加密名 | 无口令列目录失败；有 Key 7z/UnRAR 解压一致；错误口令均失败 |

补充发现（对实现/文档有用）：

- **0x7075 与 UTF-8 flag 混用现实**：7-Zip 21.07 在中文 Windows 上未加 `-mcu=on` 时也把中文名写成 GBK 原始名 + `0x7075`（CRC 校验通过）；本目录主 AE-2 夹具特意用 `-mcu=on` 生成 UTF-8 flag 版本，而 WinRAR 6.00 的 `aes256_winrar.zip` 保留 `0x7075`。Python `zipfile` 默认忽略 0x7075，会把名字显示为 `docs/╦╡├≈.txt`；CTZIP 若声称支持 WinRAR 写出的带中文名 AES ZIP，需要正确解析该 extra（校验 CRC 后再采用，不能盲信），或明确拒绝并文档化。
- **AE-1/AE-2 混合是规范允许的**：WinRAR 6.00 对大文件/普通文件用 AE-1，对小/零字节文件用 AE-2；读取端不能假设一个归档内只能有一种 AE vendor version。写出端仍可固定 AE-2（本目录主夹具和候选导出均为纯 AE-2）。
- **7z 无 MAC**：本夹具只验证有 Key 可读、无/错 Key 失败；不能从测试通过推导认证强度。
- **pyzipper 不可用**：以上 AES ZIP 读取全部是 stdlib 自实现 + 7z CLI，**没有 pyzipper 实测**；pyzipper 可用时 `verify_fixtures.py` 会额外跑读+写探针并记录在 `pyzipper` 字段。

## 4. 候选 `ctzip` 结果（绑定二进制 SHA-256）

探针脚本：[`candidate_probe.py`](ctzip-interop-fixtures/candidate_probe.py)；结果：[`results/candidate-probe.json`](ctzip-interop-fixtures/results/candidate-probe.json)（UTC 2026-12-25T18:54:46Z）。被探测二进制：[`cantong-cipher/bin/ctzip-windows-amd64.exe`](../../cantong-cipher/bin/ctzip-windows-amd64.exe)，`ctzip 0.1.0-p0`，11,818,496 字节，SHA-256 **`6cdfcb044922568f957666434ad2d9163ac0781102bda3c5e2490b8b68520555`**，探测前后哈希一致。若二进制后来更新，必须重跑；结果不能外推到其他 SHA。辅助 Vault 用 `argoseal/dist/argoseal.exe` 在夹具临时目录生成（公开测试口令，fast profile）。

### 4.1 `ctzip extract` 夹具矩阵：22 项，21 通过

**通过的正向（exit 0，输出树与 manifest 逐文件 SHA-256/大小/目录一致）**：
`plain_pax.tar`、`plain_deflate.zip`、`plain_lzma2.7z`、`bcj_lzma2.7z`、`aes256_lzma2_data_only.7z`、`aes256_lzma2_header_encrypted.7z`、`aes256_ae2_7zip.zip`、`plain_rar5.rar`、`aes256_rar5_header_encrypted.rar`。

**通过的负向**：上述 AES ZIP、加密 7z（数据/头）、加密 RAR 的 `no_password` 与 `wrong_password` 全部非零（exit 3），且最终输出目录不存在；`zipcrypto_legacy_7zip.zip` 用 Bridge Key 文件 exit 4，用其旧式密码也 exit 4，输出不存在（**没有把 ZipCrypto 当 AES 接受**）。

**唯一失败（截至该二进制 SHA）**：`samples/aes256_winrar.zip` 带 Bridge Key 时 `extract` exit 6，stderr：
`ctzip: 策略拒绝: argoseal: unsafe archive entry: entry name "docs/˵\xc3\xf7.txt" is not valid UTF-8`。
不是内容/Key 问题：同文件 7z 正常解出 9 文件；`verify_fixtures.py` 的独立读取器能按 0x7075 解析出 `docs/说明.txt` 并核对全部 SHA-256。对照实验（非提交夹具，见 [`results/candidate-diagnostics/README.txt`](ctzip-interop-fixtures/results/candidate-diagnostics/README.txt)）：仅含 ASCII、同为 AE-1+AE-2 混合的 WinRAR ZIP，候选 exit 0。因此需修 0x7075 或明确记录该兼容性限制。

### 4.2 `export-portable`（目录输入）与 `key-unlock` / manifest

- 调用：`ctzip export-portable <fixtures>/payload -o _work/candidate/export/ctzip-fixture.portable.zip --to fixture-recipient.json`，exit 0，产出 `.portable.zip` 与同名 `.portable.ctkey`。提交的公开测试导出产物（每次运行会生成新的随机 Key）：
  - [`results/candidate-export/ctzip-fixture.portable.zip`](ctzip-interop-fixtures/results/candidate-export/ctzip-fixture.portable.zip)：3477 B，SHA-256 `55cc19f8bed04e2a387665486d4e02e0d84a6067024ee7fc4e5b2d743aa0f1e9`
  - [`results/candidate-export/ctzip-fixture.portable.ctkey`](ctzip-interop-fixtures/results/candidate-export/ctzip-fixture.portable.ctkey)：2603 B，SHA-256 `8d4e976d1567c588beb1befb010eb521c4948a6b9e3cb983810edda9021b7b92`
  - 临时 Vault/接收者/公开 Vault 口令也在同目录；另有 `key-unlock-*.stdout.txt` 与 `revealed-test-bridge-key.txt`。**全部是公开合成测试材料，不能复用。**
- `ctzip key-unlock -i ...ctkey --vault ... --passphrase-file ... --portable ... --verify-only` exit 0，stdout：`CTK1 OK: A2-S authenticated; portable ZIP matches manifest (18 entries: 9 files, 9 dirs, 2315 file bytes)`。
- 默认摘要 exit 0：`container=portable-zip (WinZip AES-256 AE-2)`、`export_id=01e958cae4d12ccbce56091739d049bc`、`entries=18 files=9 dirs=9 file_bytes=2315`、`portable_zip=manifest verified`、`bridge_key=HIDDEN ...`；**不含明文 Key**。
- `--reveal` exit 0，仅输出一行 64 位小写 hex：`87c7f3d45a70ae672cac0a1318641cd3ca771b55b2c614e9d7174cd58363ca08`（这是本次公开合成导出的测试 Key；重跑会换新随机 Key）。该 Key ≠ 夹具固定 Bridge Key、≠ Vault 口令；不出现在 zip 或 ctkey 的明文字节中。
- **独立验证导出 ZIP**：`verify_fixtures.py` 的独立字节分类 = `aes256_ae2`；9 个普通文件、9 个目录；`all_regular_are_aes256_ae2=true`、`all_regular_encrypted=true`；每个普通文件 extra 为 `0200 4145 03 0800`（AE-2、AE、AES-256、实际方法 Deflate=8）、CRC 字段 0；无 0x7075（UTF-8 名直接带 UTF-8 flag）。stdlib 自实现读取器在 9 个成员上 HMAC 全部通过并 SHA-256 全对；错误 Key 抛 AESAuthError。7z 21.07 `x` exit 0 解压树与 manifest 一致，`t` exit 0，用错误 Key exit 非零失败。
- **候选自身路径**：`ctzip extract` 用解出的 Key 读自己的 `.portable.zip`，exit 0，输出树与 manifest 一致。
- **篡改负向**：翻转导出 ZIP 中 `README.txt` 密文 1 bit 后，`key-unlock ... --verify-only` exit 3、不输出 `CTK1 OK`；`ctzip extract` exit 3 且最终输出目录不存在。

### 4.3 供 lead / 实现复用的路径

- 独立夹具正向：`samples/aes256_ae2_7zip.zip`（纯 AE-2 首选）、`samples/aes256_lzma2_header_encrypted.7z`（加密头 7z）、`samples/plain_deflate.zip`、`samples/plain_pax.tar`、`samples/aes256_winrar.zip`（0x7075 互操作负向/待修）。
- `ctzip extract` 密码：把 Bridge Key 写入临时文件（不含 BOM，可带一个换行）后用 `--password-file`；对应密钥文件在候选探针 `_work/candidate/bridge-key.txt`（运行中生成）或 `results/candidate-export/revealed-test-bridge-key.txt`（候选导出随机 Key）。预期清单用 `expected/manifest.json`。
- `export-portable` 输入目录：`payload/`；接收者可用 `results/candidate-export/fixture-recipient.json` 和公开 Vault。输出目录/文件名不得已存在。
- 独立校验一键：`python -X utf8 cantong-cipher/design/ctzip-interop-fixtures/verify_fixtures.py`。
- 候选回归：`python -X utf8 cantong-cipher/design/ctzip-interop-fixtures/candidate_probe.py`，看 `results/candidate-probe.json` 的 `failed_checks`/`extract[].pass`；脚本 exit 0 只表示探针完成，不表示所有子项通过。

## 5. 未做与限制（必须随引用一起保留）

- **WinRAR 真机验收：未做。** 本宿主虽有安装的 WinRAR 6.00，但只用了 `Rar.exe`/`WinRAR.exe`/`UnRAR.exe` CLI 做夹具生成/辅助读取；**没有做 WinRAR GUI 双击/输入口令人工验收，没有做 WinRAR 7.13+ 或目标正式版矩阵，没有做干净接收端或 UOS 上的任何真机测试**。WinRAR 6.00 已旧且有已知安全漏洞（可行性报告建议 ≥7.13），不能把本记录的 CLI 结果当作发布验收。
- **UOS 真机：未做**（amd64/arm64/loong64/mips64le/sw64 均未测）。**p7zip 16.02 的行为未测**。
- **pyzipper：未安装、未测读写**；本文没有 pyzipper 的读/写结论。只验证了自写 stdlib AES 读取器和 7z CLI。
- **官方 7zr/7zz 下载：未做**（网络阻断）；没有测官方最新 7-Zip 26.06，只测预装 21.07；没有测 WinRAR 解 7z `-mhe` 的行为（本机只是 7z/UnRAR 互相/自身读）。
- `aes256_winrar.zip` 在候选 `6cdfcb...` 上仍未通过（0x7075）；实现更新后需重新探测；结果绑定 SHA。
- 候选探针只覆盖夹具上的 extract/export-portable/key-unlock 主路径与少量负向；不是对 Zip Slip、符号链接、炸弹、fuzz、限额、并发、日志脱敏或密码学实现的审计。纯 Python AES 校验器不是常数时间/未经审计，只能作独立辅助。
- 归档重生成可能因 WinRAR 时间/线程等改变字节哈希；最终哈希以当前 `expected/manifest.json` 为准。
- 没有任何“WinRAR 已实测”“UOS 已通过”“便携桥与原生同等安全”的声明；本记录不改变 CTZIP 设计稿中“WinRAR/UOS 验收 OPEN、未经外部审计”的定位。

## 6. 复现清单

从工作区根目录（`请假侠`）：

```powershell
python -X utf8 cantong-cipher/design/ctzip-interop-fixtures/verify_fixtures.py
python -X utf8 cantong-cipher/design/ctzip-interop-fixtures/candidate_probe.py
# 仅在需要重建夹具/哈希时：
python -X utf8 cantong-cipher/design/ctzip-interop-fixtures/prepare_fixtures.py
```

产物集中在：`cantong-cipher/design/ctzip-interop-fixtures/{payload,samples,expected,results}`、四个脚本与 `README.md`；本报告为 `cantong-cipher/design/CTZIP-INTEROP-NOTES.md`。除该目录与本报告外未修改其他文件。
