# CTZIP P0 独立复核报告

> 复核日期：2026-12-26（Asia/Shanghai）。复核者：`ctzip-verify`；**未参与实现，不是外部安全审计**。
> 复核对象：工作区源码快照（根目录无 `.git`，不能给出 commit ID）、`cantong-cipher/bin/ctzip-windows-amd64.exe`（SHA-256 `71c1cba72161fa800ccb6c80cc2cc7514805d1ad6e1279458f7234c3643a5315`）及现有设计/实现记录。
> 只写了本报告与 `cantong-cipher/design/ctzip-review-scripts/` 下的自有探针、日志与临时产物；未改生产代码、设计、fixtures 或他人报告。

## 0. 结论与判级

**判级：1 个 High（H-1，若把“可用的 7z 提取/加密 7z 支持”作为 P0 发布范围，应对该功能记 Blocker）、3 个 Medium、2 个 Low；原生 `.ctar` 与 Portable Bridge 主路径未发现同等级问题。**

**是否可作为内部/实验原型发布：有条件可以，但不能作为已通过 P0 门槛或“支持加密 7z 读取”的版本发布。**

- 若发布目的只是内部实验结果、默认只用原生 `.ctar` 或 Portable Bridge，且明确标注未经审计、未做 WinRAR/UOS 真机验收，可以在保留下列警告的前提下交给内部研究者。
- **不应把当前含 `ctzip extract` 的二进制作为“通用/加密 7z 已正确读取”的 P0 交付**。H-1 会让 7z Copy 成员在 CRC 已损坏时仍 exit 0 并提交；对 Copy+AES 的 7z，**错误密码也 exit 0 并提交随机乱码**。在修复或禁用 7z 分支之前，不建议将该提取器暴露给不受信归档或非实验用户。
- 实现记录中“7z AES-256 数据加密…正确密码成功、错误密码 exit 3”的结论只由 LZMA2+AES 小夹具支持，不能推广到 Copy+AES；第 4 节实测反例。文档总体对“降级便携桥、80-bit MAC、明文元数据、未真机验收”等边界写得诚实，但需补入 H-1/M-1 并修正 7z 能力的表述后，才可作为 P0 证据定稿。

### 发现总览

| ID | 级别 | 问题 | 状态 |
|---|---|---|---|
| H-1 | **High / 7z 功能 Blocker** | CTZIP 未自行校验 7z 成员 CRC；损坏的 Copy 成员及 Copy+AES 错口令均 exit 0 提交 | **未关闭** |
| M-1 | Medium | `extract` 接受混合的 AES 与未加密普通文件，无口令可注入明文并提交 | **未关闭** |
| M-2 | Medium | 7z 无字典/内存/CPU 硬上限，声明参数直接决定解码器分配 | **未关闭（文档已承认）** |
| M-3 | Medium，代码确认 | AES ZIP 验证器在认证前缓冲整个成员的压缩密文；`--max-output` 不限制该内存 | **未关闭** |
| L-1 | Low | `key-unlock --portable` 称 ZIP 匹配清单，但不比较本地头与中央目录；接受 EOCD 后尾随字节 | **未关闭** |
| L-2 | Low | ZIP 错口令/HMAC 失败被显示成“Vault 口令错误”；退出码正确但诊断误导 | **未关闭** |

## 1. H-1（High）：7z 成员 CRC 错误不阻止提交；Copy+AES 错口令被当作成功

**代码位置**

- `argoseal/cmd/ctzip/extract_7z_rar.go:56-64`：仅调用 `zf.Open()`、`ex.AddFile(...)`，随后 `_ = rc.Close()`，不读取期望 CRC、不自行计算 CRC，也不处理 `Close` 错误。
- `argoseal/vendor/github.com/bodgit/sevenzip/reader.go:94-106`：`fileReader.Read` 在声明的 `fr.n <= 0` 时直接返回 `io.EOF`，不再读底层解码器以触发校验。
- 同文件 `:121-146`：`fileReader.Close` 仅关闭或把 folder reader 放回池，不比较 CRC；数据路径未见 CRC 比较。`:520-521` 的比较只用于编码头，不是成员数据。
- `argoseal/internal/cantong/api.go:238-300`：`AddFile` 读满声明长度后再读 1 字节确认 EOF；这个 EOF 来自上面的 `fileReader`，所以不能触发 7z CRC 校验。实际累计字节限制有效，但它不是内容完整性校验。

**独立复现（均只读公共测试材料、写自有 `_work`；测试口令为一次性假口令）**

1. 损坏 Copy 成员：`python -X utf8 cantong-cipher/design/ctzip-review-scripts/probe_7z_crc.py`（[脚本](design/ctzip-review-scripts/probe_7z_crc.py)、[结果](design/ctzip-review-scripts/probe_7z_crc_results.json)）。用 7-Zip 21.07 建 `-t7z -mx=0` 单文件包，翻转包内明文内容偏移 5 处 1 字节的最低位。7z `t` exit 2、`ERROR: CRC Failed`；`ctzip extract` **exit 0、out 存在、staging 清空**，输出与源不同，仅偏移 5 不同。
2. Copy+AES 错口令：`python -X utf8 cantong-cipher/design/ctzip-review-scripts/probe_7z_aes_copy.py`（[脚本](design/ctzip-review-scripts/probe_7z_aes_copy.py)、[结果](design/ctzip-review-scripts/probe_7z_aes_copy_results.json)）。用 7-Zip `a -t7z -mx=0 -mhe=off -p<throwaway>` 建数据加密包。正确口令得到原文；**错口令 `ctzip extract` 仍 exit 0、out 存在，输出是 260 B 错误明文（前缀 `7ad77cf1…`，与原文不符），无 stderr、无 staging 残留**。7z `t` 对同一错口令 exit 2，`ERROR: CRC Failed in encrypted file. Wrong password?`。

这不是 confidentiality oracle，也没有发现越界写；它是**完整性、错误口令拒绝和成功退出语义的实质性失效**。7z 的 CRC 本来也不是抗主动篡改的 MAC，但 CTZIP 连“偶然损坏/错口令应失败”都没有保证；不能将 7z 分支称为“内容校验通过”。

**建议修复**

- 在 CTZIP 侧对实际写出的字节独立计算 CRC32，与 `zf.CRC32`（`vendor/.../sevenzip/struct.go:351-357`）核对；需要明确 7z 的“无 CRC/0 值”语义，不能把缺失校验当作已通过。修复还必须保证解码器消费到底并检查 `rc.Close()` 错误，防止只校验已输出前缀。
- 加回归测试：Copy 内容位翻转、LZMA2 产出 CRC 不符、Copy+AES 无口令/错口令/密文位翻转，均非零、不提交、无 staging。
- 不能在短期修复前以“7z 库自己会校验”作为理由；应禁用 7z 分支或明确标为不正确。长期应升级/修补 pin+fork 的 sevenzip 并保留 CTZIP 外层独立校验。

## 2. M-1（Medium）：通用 `extract` 接受 AES 与未加密普通文件混合

- `argoseal/cmd/ctzip/extract_zip.go:149-155`：只要任一条目带加密标志/方法 99 就整体走 yeka。
- 同文件 `:240-244`：走 yeka 后，未加密且无 AES extra 的普通条目只要方法是 Store/Deflate 就继续进入 `AddFile`，没有拒绝混合；只有明文目录被设计性允许。设计基线的明确要求见 `cantong-cipher/design/CTZIP-FEASIBILITY.md:32`（“规范允许混合加密/明文 → 导入必须拒绝混合”）。
- 独立探针：`python -X utf8 cantong-cipher/design/ctzip-review-scripts/probe_zip_mixed.py`（[脚本](design/ctzip-review-scripts/probe_zip_mixed.py)、[结果](design/ctzip-review-scripts/probe_zip_mixed_results.json)）。用 Python `zipfile` 向本次 `export-portable` 生成的 AES-256 ZIP **追加一个未加密 Deflate 普通成员** `injected.txt`；以 Bridge Key 对混合包运行 `ctzip extract --password-file`，**exit 0，原 9 个文件与攻击者选择的 `injected.txt` 一同提交**。
- `key-unlock --portable` 有 CTK1 清单计数/内容核对，会拒绝这个多出的成员；问题在普通 `ctzip extract`（以及仅拿到 ZIP/口令、未用 `.ctkey` 的使用方式）。标准 ZIP 本来不认证成员集合，但此实现连“混合加密/明文拒绝”这一低成本策略也未执行。
- **修复**：识别出加密成员后，除目录外一律要求 AES extra、加密标志、受支持参数并认证；拒绝 ZipCrypto/混合明文。文档明确：不使用 `.ctkey` 的 `extract` 不能检测整包替换/删成员，`key-unlock --portable` 才做清单一致性核对（仍无发送者认证）。

## 3. M-2 / M-3：资源上限

### M-2（Medium）：7z 字典/内存/CPU 无硬上界

- `argoseal/cmd/ctzip/extract_7z_rar.go:26` 直接 `sevenzip.NewReaderWithPassword(f, fi.Size(), password)`，无任何限额选项；之后只做条目数和**实际写出内容**的预算（`:48-55`、`:60`）。
- `argoseal/vendor/github.com/bodgit/sevenzip/internal/lzma2/reader.go:63-70` 从归档属性直接选择 `DictCap`（属性 40 可达约 4 GiB）；解码器在 `zf.Open()`/读取时分配，早于 `AddFile` 对实际字节的计数。KDF 的循环指数在此 vendor 版本已被库限制（`internal/aes7z/key.go:26-34,69-71`），但字典/CPU/总解码工作仍没有 CTZIP 自己的硬上界。
- `CTZIP-P0-IMPLEMENTATION.md:96,110,308` 已如实承认此缺口。它是已知未关闭风险而不是隐藏缺陷；在面向不受信输入的发布前必须给出预检拒绝/限额，或把 7z 放入可限额进程并设墙钟/内存/输出隔离。未在本次实测中主动分配数 GiB，避免造成宿主 OOM。

### M-3（Medium）：AES ZIP 认证前整段密文驻留内存

- `argoseal/third_party/yeka-zip/crypto.go:223-253`：默认缓冲式认证在新解密读的第一轮 `io.Copy(a.buf, a.data)`，把该成员**整个压缩密文**复制进 `bytes.Buffer`，随后才验证 HMAC 并放出明文；`:285-316` 从它建立解密流。CTZIP 从未设置/启用 DeferAuth（这点是对的），但缓冲内存随单个成员的 CompressedSize 增长。
- CTZIP 的 `--max-output` 只约束声明/实际明文字节（`extract_zip.go:251-268`；`internal/cantong/api.go:269-271`），不约束这个密文缓冲；`verifyPortableZIP` 也没有独立上限（`portable.go:770-776`）。约 1 GiB 的随机/低可压缩内容成员即可让进程在认证前持有约 1 GiB 压缩密文；`export-portable` 自检对可信源同样复用一个成员一个缓冲峰值。
- **修复方向**：流式 HMAC→解密/解压但只写私有 staging 并在完整认证后提交；或给每成员压缩字节设严格上限/预检。对 `key-unlock --portable` 至少限制总压缩密文与单成员大小。补内存峰值探针。

## 4. L-1 / L-2：验证器元数据范围和错误诊断

### L-1（Low）：`PORTABLE ZIP matches manifest` 只核对中央目录视图

- `argoseal/cmd/ctzip/portable.go:727-745` 用 yeka 解析出的中央目录 `f.Name`、`f.Extra` 和属性计数；不读取/比较 local header 的名称、标志、方法、AES extra；`yeka` 的 `findBodyOffset` 只取本地头签名后跳过名称/extra（`third_party/yeka-zip/reader.go:230-245`）。
- 探针 `probe_zip.py`（[脚本](design/ctzip-review-scripts/probe_zip.py)、[结果](design/ctzip-review-scripts/probe_zip_results.json)）把第一个成员的本地文件名 `README.txt` 改成同长度 `EVILXX.txt`（中央目录、密文、HMAC 全不变）。`key-unlock --verify-only --portable` 仍 **exit 0** 且输出 `portable ZIP matches manifest`。同一修改包用 7z 21.07 `l -slt` / `x` 均成功并按中央目录的 `README.txt` 输出 9 个普通文件；证明的是当前 7z 行为，不证明所有读取工具。向 EOCD 后追加 17 B 也同样 verify exit 0，7z `t` exit 0。
- 当前未证明可借本地/中央名称差异让 7z 写到清单外路径，因此定 Low；但若其他兼容读取器优先本地头，CTZIP 的“匹配”结论不代表其输出路径。建议比较本地与中央的名称/flags/method/AES extra，并按明确 profile 拒绝非零尾随字节；至少把验证器文案缩窄为“中央目录成员与清单一致”。发送者仍可自行制造本地/中央不一致的包，这不是发送者认证。

### L-2（Low）：ZIP 口令/HMAC 失败被显示成 Vault 错

- `extract_zip.go:283-284` 把 `yeka.ErrPassword/ErrAuthentication` 包成 `argoseal.ErrAuthentication`；`internal/cantong/main.go:158-159` 对全部该 sentinel 统一输出 `Vault 口令错误，或归档未通过 A2 认证／与本 Vault 不匹配`。H-1 探针与 HMAC 位翻转探针中，ZIP 错口令/标签篡改 exit 3 正确、无提交，但 stderr 指向 Vault/A2，用户会排查错对象。
- 建议为标准 ZIP 口令/HMAC 失败返回明确类别的认证错误，同时保留“不区分错口令与篡改”的防 oracle 文案；不要把标准 ZIP 错归为 Vault。

## 5. 已核对且本次未发现问题的部分

### 5.1 CTK1 / `.ctkey` / Bridge Key

- 精确头 132 B、大端顺序、`manifest_len/total_file_bytes/entry_count` 交叉核对、uint64 溢出检查、保留字段零、全零 key 拒绝、未知版本/容器拒绝，代码与 `CTZIP-P0-IMPLEMENTATION.md:146-183` 吻合（`portable.go:93-319`）。条目名经共享 `ValidateEntryName`（UTF-8/NFC/长度/路径/保留名），再做 NFC+case-fold 重复及隐式父目录冲突检查。manifest 最大 128 MiB、entries 最大 1,000,000、payload 上限 132 MiB+128 MiB，解析不按攻击者未核实的长度直接扩容；内存峰值本身仍可达数百 MiB，属上界内成本。
- 解锁先 `A2Inspect` 限定 A2-S suite 4 opaque，`A2Open` 完成认证后才解析 CTK1；错 Vault/错口令/头篡改不进入 CTK1，CTK1 恶意长度/字段 exit 4，ZIP 清单差异 exit 6。结构解析和现有 `TestPortableBridgeRoundTripKeyAndManifest` 覆盖了这些类别；本次未另写全套畸形 CTK1 重封装探针，不夸大覆盖。
- `export-portable` 每次 `crypto/rand` 32 B，转 64 小写 hex 只留在内存；没有实现从 AK/Vault 派生，没有 key 文件、环境变量或 argv 入口。`--reveal` 是唯一写 key 的分支（`portable.go:878-881`），校验在 reveal 前；默认/`--verify-only` 只写摘要；`--reveal` 与 `--verify-only` 冲突拒绝。
- 独立运行 `probe_zip.py`：新导出 exit 0，工作目录只有 `.portable.zip/.portable.ctkey` 两产物；stdout/stderr 空。`--reveal` 为恰好 65 B（64 hex+LF）；默认与 verify-only stdout 均不含 key。ZIP/CTKEY 原文件均不包含 key 的 ASCII 或 32 B 原始值。第二次导出 reveal 得到不同 key。没有把 key 写入 zip 明文、ctkey 外层明文、日志或旁置普通文件。没有在代码中发现日志输出 key；Go 字符串/闭包/GC 不能可靠擦除，`keyHex` 仍属于此限制，文档已说明。
- CTK1 的 `created_unix/expires_unix` 只作提示、不执行到期/撤销；无发送者认证。任何持接收者公钥者可另封 CTK1，解锁成功不等于来源可信，文档/CLI 提示一致。
- **AES ZIP 主路径验签有效**：翻转成员 HMAC tag 最后 1 bit，`key-unlock --verify-only --portable` 与 `ctzip extract` 均 exit 3、无 stdout 成功文案、无 out/staging；翻转 ciphertext 首部 1 bit，extract exit 3、无提交。AES 成员版本/强度/profile 由 `verifyPortableZIP` 固定为 AE-2、AE、strength 3、Deflate、ReaderVersion≥51；目录未加密但逐项/顺序由 A2 认证的 CTK1 绑定。

### 5.2 本地 yeka fork 与 AE-2 参数

- 与缓存上游 `github.com/yeka/zip@v0.0.0-20231116150916-03d6312748a9` 比对：功能源码仅 `writer.go` 的 version-needed 51（AES 普通与 AES+ZIP64 两处）；`third_party/yeka-zip` 与 `vendor/github.com/yeka/zip` 实现文件一致（vendor 不含测试文件）。无算法密钥派生/CTR/HMAC 改动。
- `crypto.go:275-281` 为 PBKDF2-HMAC-SHA1 1000 轮；`:285-320` 按密码强度取 salt、派生加密/认证 key；`:323-330` WinZip 小端 CTR；`:262-268` HMAC-SHA1 截 10 B 常时间比较；writer `:427-438` 写 0x9901 AE-2 vendor `AE` strength，`:241-249` 方法 99、version 51；`:337-342` AE-2 CRC 字段保持 0。`reader.go:136-180` 认证 reader 默认缓冲；未启用 DeferAuth。ZipCrypto 在 CTZIP 层被明确拒绝（`extract_zip.go:220-225`），现有夹具测试也覆盖旧式密码仍 exit 4。
- 修补有源码注释、实现记录 `CTZIP-P0-IMPLEMENTATION.md:144`、`go.mod:replace` 与 vendor；fork 保留 MIT `LICENSE`。新读取依赖与间接依赖版本/许可已记录；本次通过 `go mod verify`、`go mod tidy -diff`，未做法务审查或 CVE 数据库核验。

### 5.3 提取分派、路径和提交

- `extract.go:119-170` 按 magic/首头识别，对已知后缀冲突拒绝，SFX/分卷/CANTONG4 拒绝、不回退。原生分支只走 `cantong.UnpackFile`；不会把 A2-S 交给第三方。`CANTONG4` 与 ARGSEAL3 在未知其他分支之前识别。
- 所有非原生分支私有 staging、完整成功后才 `RenameNoReplace`，失败 `RemoveAll`；H-1/M-1 的成功提交是逻辑校验缺失，不是写到 staging 外或绕过原子提交。
- 共享 `Extractor` 以 `O_EXCL` 新建、0600 文件/0700 目录、不恢复执行位/时间/owner；tar 仅 USTAR/PAX 普通文件和目录，拒绝链接/设备/其他 PAX。ZIP 查 Unix 类型位；7z 查 mode 类型位；RAR 查 `LinkType/LinkTarget` 与 mode。RAR 的 `MaxDictionarySize(32 MiB)` 已设。本次未做反编译级 7z/RAR 恶意链接变体审计。
- 7z/RAR 声明大小只预筛，实际累计由 `Extractor` 另行限制；RAR 读到 EOF 时库 `checksumReader.eofError` 会校验 CRC/HMAC，因此未发现与 7z 相同的提交问题。独立 tar 的 10240 B 零填充规则与多于一块/非零尾随拒绝有测试；A2 内 CTP1 仍严格 EOF。
- 测试夹具的加密 7z/RAR/ZIP 缺密码/错密码路径依赖库返回结构或解压异常；这些负向测试通过不能覆盖 H-1 的 Copy+AES 组合，应添加该组合。

### 5.4 共享核心重构

- 与工作区旧快照 `CantongCipher-repo/argoseal/cmd/cantong` 逐文件比较：多数差异仅 `package main`→`package cantong`；`main.go` 改为 `Main/ClassifyError` 导出并保原 run 逻辑；`unpack.go` 抽出 `UnpackFile`/通用 tar 模式和附加 `api.go`。CTP1 编码、xz 配置、限额、staging、错误优先级仍为原逻辑，未看到密码原语或 CTP1 字节改动。旧 `cmd/cantong/main.go` 已是调用共享 `Main` 的薄包装。
- 本次实测的 Go 结果见下表；`internal/cantong` 15 个顶层、`cmd/ctzip` 5 个顶层，共 20 个顶层 PASS，无 FAIL/SKIP。未逐一重跑“旧 109 tests”的每个历史用例或对比历史二进制输出哈希，因此结论是共享迁移代码审阅+当前回归通过，不是对旧快照每个历史行为的逐项等价证明。

## 6. 实际重跑记录（正常沙箱、工作区内 TEMP/TMP、离线 vendor）

工具链为 `_go-toolchain/go/bin/go.exe`（Go 1.27.5），从 `argoseal/` 运行，`GOPATH/GOMODCACHE/GOCACHE` 指向工作区指定缓存，`GOFLAGS=-mod=vendor`、`GOPROXY=off`、`CGO_ENABLED=0`。原始日志在 [ctzip-review-scripts](design/ctzip-review-scripts/)。

| 命令/探针 | 结果 |
|---|---|
| `go test -mod=vendor -count=1 ./...` | **exit 0**；`argoseal`、`cmd/argoseal`、`cmd/ctzip`、`internal/cantong`、`internal/privatefs` 均 ok；见 [go-test-all.log](design/ctzip-review-scripts/go-test-all.log) |
| `go vet -mod=vendor ./...` | **exit 0**；见 [go-vet.log](design/ctzip-review-scripts/go-vet.log) |
| `go test -mod=vendor -count=1 -v ./cmd/ctzip ./internal/cantong` | **exit 0**，20 个顶层 PASS、0 FAIL；见 [go-test-verbose.log](design/ctzip-review-scripts/go-test-verbose.log) |
| `go mod tidy -diff` | **exit 0**，无 diff |
| `go mod verify` | **exit 0**，`all modules verified`；见 [go-mod-verify.log](design/ctzip-review-scripts/go-mod-verify.log) |
| `python -X utf8 .../candidate_probe.py` 原脚本重跑 | **未完成有效重跑**：exit 1，在脚本启动时删除夹具既有 `_work/candidate/...ctkey` 遇 Windows `PermissionError [WinError 5]`；未执行到候选矩阵。见 [candidate-probe-rerun.log](design/ctzip-review-scripts/candidate-probe-rerun.log)。没有修改夹具 ACL 或旧结果来强跑。 |
| 既有 [candidate-probe.json](design/ctzip-interop-fixtures/results/candidate-probe.json) | 绑定二进制 SHA 与当前 Windows 产物相同，记录 22/22；属已存在证据，不是本次重跑结果。 |
| 自有 ZIP 探针 `probe_zip.py` | exit 0；导出/默认/verify-only/reveal、key 不落盘明文、fresh key、HMAC/密文篡改拒绝均如第 5 节；本地头/尾随发现见 L-1 |
| 自有 7z 探针 `probe_7z_crc.py` / `probe_7z_aes_copy.py` | exit 0（探针成功复现产品缺陷）；H-1 证据见第 1 节 |
| 自有混合 ZIP 探针 `probe_zip_mixed.py` | exit 0（产品接受并提交注入明文）；M-1 证据见第 2 节 |
| 7z 21.07 抽查 | `t` 能发现损坏 Copy 7z CRC 与 Copy+AES 错口令；`l -slt`/`x` 对本实现导出 ZIP 的本地名称变异副本 rc 0，按中央目录解出 9 个普通文件。没有把 7z CLI 当成密码学证明。 |

没有做：`go test -race`、fuzz、真实 WinRAR GUI/目标 7.13+ 验收、UOS/Linux 真机运行、干净接收端、密码学/库外部审计、实际超大内存/CPU 压测、CTK1 独立重封装全套负向探针、掉电/磁盘满/并发。Windows 下本次没有出现 privatefs 测试环境差异；该事实不推广到其他权限上下文。

## 7. 发布前 / G4 剩余项

1. **先修 H-1** 并回归 Copy、LZMA2、AES+Copy、无 CRC 语义；未修前禁用/降级 7z 分支，撤回“支持加密 7z 读取”的可用性表述。同步更新 `CTZIP-P0-IMPLEMENTATION.md:21,94-97,225-230,308`，说明 CRC 不是 MAC 且未校验会错提交。
2. 修 M-1（拒绝混合明文普通成员），修 M-2（7z 字典/CPU/内存预算或隔离），修/限制 M-3（AES ZIP 整段密文缓冲），补对应测试、内存 RSS/磁盘/超时数据。
3. Portable Bridge 的 80-bit HMAC、PBKDF2-SHA1-1000、明文文件名/中央目录/成员集合、无发送者认证、Bridge Key 可复制且不能撤销/到期、AES ZIP 失效时不可回退 ZipCrypto、CTK1 仅一致性等模型说明继续保留，不能因主路径探针通过而称“同等安全”。补标准 ZIP 错口令文案；如收紧尾随/本地头一致性，更新 profile。
4. 真实 WinRAR 目标版本（≥7.13，GUI/CLI、干净接收端、Unicode/损坏密码反馈）与 7z/WinZip 兼容矩阵；UOS amd64/arm64 真机、Linux 实机；本次及此前均未做，不能写成通过。RAR/7z 恶意样本、符号链接/重解析点变体、fuzz、库 CVE/维护状态与许可证（MPL/Apache NOTICE、商业分发）审计。
5. 继续保留“A2-S 未外部审计、原生无发送者认证/无静态前向保密、Go 内存密钥不保证擦除、staging 非掉电事务、资源 DoS 非全解”的说明。G4 是组合/生命周期与独立评审门槛，不因 P0 的 Go 测试或 7z 互操作样本通过而关闭；CTK1 精确布局与清单绑定仍需独立设计评审/更多篡改测试。

**最终意见：可交内部研究者作明确标注的实验原型；不可作为 P0 已关闭、可通用/安全读取加密 7z 的发布版。H-1 未关闭，M-1～M-3 未关闭；设计和实现记录需先纳入上述反例再定稿。**

---

## 8. 修复后复核（Addendum，2026-12-26）

> 本节记录实现方修复后的复跑，不追溯改写上文初次复核的证据。复核对象为重建的 Windows 二进制，SHA-256 **`fb83493b2f9c366c12ad35e0953d951b835278d38a36fefb89100268b89cd994`**（`ctzip 0.1.0-p0`），与当前 `cantong-cipher/bin/SHA256SUMS-ctzip.txt` 一致；五个重建产物校验和均与清单相符。Linux 产物仅核对校验和文本，未运行。探针及日志新增为 `ctzip-review-scripts/addendum-*.log`，结果 JSON 覆盖为本轮新二进制结果。

### 8.1 处置结论

| ID | 原级别 | 复核结果 | 最终状态 |
|---|---|---|---|
| H-1 | High / 7z 功能 Blocker | 已独立重跑损坏 Copy、Copy+AES 错/无口令、正例；新增位翻转与 Close 检查 | **已修复，关闭** |
| M-1 | Medium | 混合 AES/明文 ZIP 现 exit 4、无提交，正例 AES ZIP 仍可提取 | **已修复，关闭** |
| L-1 | Low | 本地头名称不符、EOCD 后尾随均 exit 4；正常导出 ZIP 布局/清单/密码仍通过 | **已修复，关闭** |
| L-2 | Low | ZIP 口令/HMAC 错误现在指出 ZIP 条目、口令或 HMAC，不再称 Vault；无提交 | **已修复，关闭** |
| M-2 | Medium | 7z 字典/CPU/内存硬上限仍未实现，保留文档限制 | **未关闭，已接受为实验原型限制** |
| M-3 | Medium | AES ZIP 认证前整段密文缓冲未改，保留文档限制 | **未关闭，已接受为实验原型限制** |

**最终判级：0 Blocker、0 High、2 Medium（M-2、M-3）、0 未关闭 Low。**

- **内部/实验原型：条件性 GO。** 未发现本次修复引入回归；H-1/M-1/L-1/L-2 已关闭，可以作为内部实验原型发布，但必须保留“未经审计、未做真实 WinRAR/UOS 验收、7z/ZIP 资源上限不足”的标签与默认偏好原生 `.ctar`/Portable Bridge。
- **面向不受信归档的通用发布/正式安全验收：仍 NO-GO。** M-2/M-3 对大输入/恶意 7z 或超大 AES ZIP 成员仍是资源风险，需要硬上限/隔离/内存优化；且真实 WinRAR、UOS/Linux、fuzz、库与许可独立审计仍未完成。此次关闭 H-1/M-1 不等于关闭这些发布前项，也不等于设计证书/G4 已过。

### 8.2 H-1 复跑：真实拒绝损坏与错口令

- 实现：`argoseal/cmd/ctzip/extract_7z_rar.go:41-94` 对普通成员用 `crc32.NewIEEE` 包裹实际读出的字节，读毕显式调用并检查 `rc.Close()`，比较 `zf.CRC32`；有密码时 CRC 不符为认证失败（exit 3），未给密码时为格式失败（exit 4）。目录 CRC 非零亦拒绝。回归测试 `argoseal/cmd/ctzip/review_fixes_test.go:17-106` 覆盖 Plain Store、损坏 Store、AES+Store 正确/错误密码、AES+Store 密文位翻转。
- 本轮 `probe_7z_crc.py`：7z `t` 仍报 `CRC Failed`；**`ctzip extract` rc 4、stderr 为 7z `important.txt CRC32 校验失败…`、`committed=false`、无 staging 残留**。
- 本轮 `probe_7z_aes_copy.py`：正确口令 **rc 0、提交内容与源逐字节一致**；错误口令 **rc 3、CRC32 校验失败提示、`committed=false`、无 staging**；7z 对错口令仍报 CRC 失败。
- 额外以同一 AES+Store 包**不给 `--password-file`** 运行新二进制：**rc 4、无输出目录**，提示 CRC 失败/归档为加密但未提供密码（`addendum-7z-no-password.log`）。位翻转情况由新增自动测试覆盖，当前 `go test` 通过。
- 复核结论：CTZIP 现在确实对写入字节独立校验 CRC，不再依赖 sevenzip 的提前 EOF/Close；损坏或错口令不会提交。7z 仍无抗主动篡改 MAC，不能据此称 7z 为密码学认证容器。

### 8.3 M-1 / L-1 / L-2 与正常路径复跑

- **M-1**：`argoseal/cmd/ctzip/extract_zip.go:204-220` 新增加密/明文普通成员计数与拒绝分支。`probe_zip_mixed.py` 向新导出的 AES ZIP 追加 `injected.txt` 后，**extract rc 4，提示 ZIP 同时包含 WinZip AES 加密普通文件与未加密普通文件，拒绝混合加密 profile；`out_exists=false`、无注入文件提交**。回归 `TestExtractRejectsMixedEncryptedPlainZIP` 通过。
- **L-1**：新增 `argoseal/cmd/ctzip/verify_zip_layout.go:57-284`，并在 `portable.go:719` 的便携验证前调用；检查各 local header 的名称/flags/method/AES extra、data descriptor、中央目录顺序与名称、EOCD/ZIP64、精确文件尾部。`probe_zip.py` 的本地名 `README.txt`→`EVILXX.txt` 变异与 EOCD 后追加 17 B 现在均 **exit 4**（分别提示本地头名称与中央目录不一致、EOCD 后尾随/注释不符），无成功文案。未被改动的正常导出 ZIP verify-only 仍 **exit 0**。回归包含布局篡改测试，当前通过。
- **L-2**：HMAC tag 翻转与密文字节翻转的 extract/verify 均 **exit 3、无 out/staging**；stderr 现为 `认证失败: ZIP 条目 README.txt：已提供密码，但口令错误或数据已被篡改（WinZip AES 口令错误或 HMAC-SHA1-80 认证失败）`，不再把标准 ZIP 错误写成 Vault 错。回归 `TestZIPWrongPasswordDiagnosticAndPortableLayoutTamper` 通过。
- **正例/密钥卫生**：`probe_zip.py` 新导出 exit 0、工作目录仍只有 `.portable.zip/.portable.ctkey`、stdout/stderr 空；verify-only 默认 exit 0 且文案更新为 local/central/EOCD layout valid 且加密成员匹配清单；默认摘要显示 `portable_zip=layout + manifest verified` 并隐藏 key；`--reveal` 为 65 B，本轮新 key 与第二次导出 key 不同；zip/ctkey 原文件仍不含 key 的 ASCII/32 B 原值。新导出 ZIP 经 7z 的布局变异副本抽查仍可按中央目录解出 9 文件，但该修改包被 CTZIP 正确拒绝。

### 8.4 修复后测试记录与剩余项

| 命令 | 结果 |
|---|---|
| `go test -mod=vendor -count=1 ./...`（新源码，工作区 TEMP） | **exit 0**；各包 ok，见 [addendum-go-test-all.log](design/ctzip-review-scripts/addendum-go-test-all.log) |
| `go test -mod=vendor -count=1 -v ./cmd/ctzip` | **exit 0**；8 个顶层 PASS，含新增 3 个回归测试；见 [addendum-go-test-ctzip.log](design/ctzip-review-scripts/addendum-go-test-ctzip.log) |
| `go vet -mod=vendor ./...` | **exit 0**；见 [addendum-go-vet.log](design/ctzip-review-scripts/addendum-go-vet.log) |
| 四组自有探针（ZIP/7z CRC/AES+Store/混合 ZIP） | 均完成；结果如 8.2、8.3；新日志 `addendum-probe_*.log` |

`CTZIP-P0-IMPLEMENTATION.md` 已新增 §4.5（当前文件 :261 起），覆盖此次 H-1/M-1/L-1/L-2 的修复与测试说明；M-2/M-3 仍应在发布说明中置于显著位置。未重跑独立 CTK1/KAT、`go mod tidy -diff`/`go mod verify` 或全套旧夹具探针；上节已有这些基线结果，本轮变更范围是 ctzip 提取适配/布局验证与测试，完整 `go test ./...` 与 `go vet` 已通过。未做真实 WinRAR/UOS、外部审计、fuzz 或资源压测，仍是后续发布门槛。

**Addendum 最终意见：H-1、M-1、L-1、L-2 已修复并关闭；无未关闭 Blocker/High，剩余 M-2、M-3 两个 Medium（文档已明示、接受于内部实验原型范围）。当前 Windows 重建二进制可作为内部/实验原型交付；不应当作生产级或对不受信归档提供硬资源保证的正式发布。**
