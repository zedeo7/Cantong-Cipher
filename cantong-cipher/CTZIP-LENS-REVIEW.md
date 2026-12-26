# CTZIP Lens（`ctzip 0.5.0-lens`）独立复核报告

> 复核日期：2026-12-26（Asia/Shanghai）。复核者：`ctzip-verify`，未参与 Lens/原生 GUI 实现；**不是外部安全审计**。
> 对象：[LENS.md](LENS.md)、[LENS-GUI.md](LENS-GUI.md)、`argoseal/cmd/ctzip/lens.go`、`lens_test.go`、`internal/cantong/lens_stream.go`、原生 Lens 改动、`SIGNING.md` 与当前签名发行物。根目录无 `.git`，结论绑定当前文件/哈希。
> 核验的二进制（0.5.0-lens 历史快照，主分支已更新为 0.6.0）：`CTZIP.exe` 15,266,336 B SHA-256 **`2a7bcd15117da32693cb9f0598b66535e136091ecbdbb71a5ad47475f2c34bdf`**；Windows CLI 10,691,104 B SHA-256 **`586c0b810bd82ad3702727089226c5b1fb7ac7d7b216d9989f5556ddaba2a98b`**；[发行 ZIP（历史 tag `ctzip-0.5.0-lens`）](https://github.com/zedeo7/Cantong-Cipher/blob/ctzip-0.5.0-lens/cantong-cipher/release/CTZIP-0.5.0-windows-x64.zip) 10,381,649 B SHA-256 **`761bfcf2b79962a1ae6c68a577342a581c6afd324b4d1b582fcd04dce2f41063`**；CLI `--version` 为 `ctzip 0.5.0-lens`。
> 仅写本报告与 [ctzip-lens-review-scripts](design/ctzip-lens-review-scripts/) 下自有探针、日志、临时测试材料；未改源码、文档、发行包或旧报告。

## 0. 结论与判级

**判级：无 Blocker、无 High、1 个 Medium（GUI 捕获上限被文档暗示为内存上限，实际只约束保留的显示字符串；Lens 核心仍会为完整结果/输出构造大内存缓冲），3 个 Low；可作为内部/实验性 `0.5.0-lens` 推送，但不能宣传为有端到端内存硬上限的检索/GUI。**

- **后端数据路径通过**：`ctzip lens` 在 tar 结束、xz SingleStream/CRC64、A2 Footer/EOF 与所有限额确认之前不写 stdout。自有探针实测正确 UTF-8 中文/GBK `.txt` 检索、列表、读取成功；翻转 Footer 最后 1 字节时 query/list/show/JSON/`--max-hits 1` 均 exit 3 且 stdout 为空；错 Vault 口令 exit 3、截短 exit 4 且 stdout 均为空、stderr 无明文。未发现数据门/认证顺序缺陷。
- **原生第 5 页签逻辑通过静态/单测**：参数只构造白名单 Lens argv，不向 list/show 发送 query/regex/max-hits，`--query=--list` 等前缀不会变成选项；`nativeCappedBuffer.Write` 总是报告完整写入，不会让 `run` 因截断误报 I/O；结果只写只读 `lensResult`，无 key/口令内容读取/记录。旧 4 页签/全仓回归通过。
- **M-1 是资源/文档问题，不是输出泄漏**：4 MiB stdout + 1 MiB stderr 只限制 GUI 保留显示的前缀，**不限制 `run()` 内 Lens 已保留的 hits 或在 `lensWriteOutput` 构造的完整输出 buffer**。默认 `max-hits=1000` × `max-line-bytes=1MiB` 最坏已有约 1 GiB 级结果/输出内存，且 GUI 的 max-hits 字段允许 `0`（不限制）或 `1,000,000`。LENS.md 本身较诚实地披露 OOM/内存边界，但 LENS-GUI.md 的“4MiB 捕获上限…不会因为命中过多而无限占用内存”等表述过强，应更正/加 GUI 侧更低硬上限。内部实验可保留已知限制；对外不应称内存有界。
- **发行/签名通过**：当前两个 Windows PE 的 Authenticode 签名者 thumbprint 均为 `EB4D106DA58F0B4B9301B584ECF2DE68BA48F110`，Signer 为项目 `CTZIP Development Code Signing`，有 DigiCert RFC3161 时间戳；证书链因自签根不受信任而 `UnknownError`（与 SIGNING.md 一致，不是无签名）。签名证书 DER 的 SHA-256 与 ZIP 内 `certs/CTZIP-Dev-CodeSigning.cer` 成员一致。ZIP/内层哈希/版本/PE 资源/签名状态见 §5。

### 发现总览

| ID | 级别 | 内容 | 建议 |
|---|---|---|---|
| M-1 | **Medium（资源/文档）** | GUI 的 4 MiB/1 MiB 捕获仅限制保留显示；完整 `hits` 与最终 stdout 仍在 Lens 核心内存中；`lensWriteOutput` 先把全部结果编码/拼进 `bytes.Buffer` 才 Write。GUI 的 max-hits=`0`/`1e6` 可放大；LENS-GUI 对内存有过度保证。 | 发布说明明确“显示截断≠内存上限”；GUI 侧限制 max-hits/行字节或核心增加端到端结果/输出总预算；保留 CLI OOM 声明。内部实验可先接受为已知限制。 |
| L-1 | Low（文档陈旧） | `LENS.md:267,276` 仍称 GUI/原生是“另一路并行实现、未修改 native GUI/只描述 CLI”，与已集成第 5 页签的 0.5.0 发行不一致。 | 后续把 LENS.md 更新为已集成，引用 LENS-GUI；安全边界正文仍正确。 |
| L-2 | Low（UX） | Lens 在 goroutine 开始前捕获 `lang`，结果字符串在完成时按该语言构造；若运行中切换语言，失败/截断占位/警告会以启动时语言留在 `lensResult`，不随当前语言重译，直到再次运行/Clear。 | 可在 finish 时按当前语言重新格式化状态，或在文档注明 Lens 结果是运行开始语言。非机密/非阻断。 |
| L-3 | Low（覆盖限制） | 新增 Lens 页签无本子会话真实窗口截图/UIA 点击验收；LENS-GUI.md 自身明确没有截图，旧四页真实窗口证据不覆盖新页签。 | root/人工在普通 Windows 真实启动并验证第 5 页签/英文/结果框/busy/关闭；本报告不把 `TestNativeLensWorkflowEndToEnd` 当真实 GUI。 |

## 1. 数据路径、认证与全档验证

### 1.1 代码核对

- `lens.go:141-187`：`A2Inspect` 先只读 Header 并限制 suite=4/kind=1/transform=0/version；随后 `OpenVaultFile` 解锁；`lensDecodeArchive` 完成扫描与验证后才调用 `lensWriteOutput`。`A2Open` 使用 `MaxOutputBytes=maxOutput+10` 饱和处理，与 unpack 一致。
- `lens.go:410-448`：A2Open 在 goroutine 经 `io.Pipe` 输出；`lensScanTar(pr,...)` 在调用线程读取。若 stream 报错，不关闭读端，而是 `io.Copy(io.Discard, pr)` 排空以让 A2 完成 Footer/认证路径；`lensCombineErrors`（`:450-472`）首选 A2 `ErrAuthentication`，policy/本地 cliError 优先于非认证解码错误，否则 A2 错误优先；只有 combine 为 nil 才返回结果。与原生 unpack 的验证顺序一致。
- `internal/cantong/lens_stream.go:30-75`：`OpenLensStream` 严格读固定 10 B CTP1、复用 `parseCTP1Header`/`newXZReader`（SingleStream、DictCap=32MiB）/budgetReader；`Finish` 把解码流剩余全部排空并要求 n==0，xz footer/CRC64/尾随（raw tar 的额外零填充也拒绝）失败即返回。
- `lens.go:474-610`：`tar.Reader` 循环，仅用 `LensTarEntryKind`（原 `tarHeaderKind`：普通文件/目录、禁止链接/设备/FIFO、xattr、除 path 的 PAX、负大小等）、`LensNameTracker`（原 tracker：UTF-8/NFC/路径/长度/Windows 保留名/NFC+case-fold 冲突/父目录冲突）、条目上限 1,000,000；所有非候选/非目标内容被流式消费（`lensDrainEntry`/tar Reader），候选读到声明大小并核对计数；tar EOF 后调用 `stream.Finish()`；show 未找到为 exit 4。未在 Lens 中调用任何写文件/目录函数。
- 全扫描/验证顺序与 `--max-hits` 独立：达到上限后 `fileMatched` 仍被置真，后续命中只设 `hitsTruncated=true` 不追加（`:570-579`）；继续读后续文件/条目。若候选后段发现二进制，命中/截断状态回滚（`:585-591`），非文本不当结果。
- 输出门：`lensWriteOutput`（`:842-912`）仅在验证全部成功后构建并一次 `stdout.Write(buf.Bytes())`；对 `show` 也只输出已完整验证并存入 `res.showContent` 的内容。错误路径从未调用它。错误写 stdout 失败则是写后 I/O 错误，不属于认证失败；一般失败 stdout 为空。

### 1.2 独立黑盒探针（本次最终 Windows CLI）

脚本 [probe_lens.py](design/ctzip-lens-review-scripts/probe_lens.py)，结果 [probe_lens_results.json](design/ctzip-lens-review-scripts/probe_lens_results.json)、[运行日志](design/ctzip-lens-review-scripts/probe_lens_run.log)。只用公共一次性 Vault/recipient/passphrase 夹具和自有 `_work`；pack 一个含 **UTF-8 中文 zh.txt、GBK 编码 gbk.txt、NUL 二进制 binary.txt、非默认扩展名 skip.bin** 的小归档，后对最终 `ctzip-windows-amd64.exe lens` 实测。

| 探针 | 实际结果 |
|---|---|
| UTF-8 中文/GBK query auto | exit 0；stdout `gbk.txt:1: 中文文献检索`、`zh.txt:1: 第一行：文献检索`；不输出 binary/skip；stderr 空 |
| `--query=文献 --json` | exit 0；可解析单 JSON：`files_scanned=3`, `text_files=2`, `files_matched=2`, `hits` 按归档序 2 条、路径/行/UTF-8 文本正确，`hits_truncated=false`, `truncated=false` |
| `--list` | exit 0；仅 `gbk.txt\t20`、`zh.txt\t62`，不列 binary.txt（内容 NUL）或 skip.bin（默认扩展名外）；未泄露文本 |
| `--show=gbk.txt`（默认 auto） | exit 0；stdout 是原 GBK 文本转成 UTF-8 的完整内容（`中文文献检索\nGBK 行\n`），逐字节等于预期，无额外标题/换行 |
| `--show=zh.txt` | exit 0；完整 UTF-8 原文，BOM/CRLF 本例无；无额外输出 |
| `--query=^second --regex` | exit 0；默认 Unicode case-insensitive 匹配 `Second Line ALPHA`；`--case-sensitive --query=second` 无命中 exit 0、stdout 空 |
| `--query=文献 --max-hits=1` | exit 0；stdout 仅首条命中；stderr 有固定中文“命中数达到 --max-hits 1，更多匹配未输出（已完整扫描并验证整个归档）”；未提前退出认证 |
| `--list --max-output=64` | exit 7、stdout 空、stderr 资源上限；没有部分列表 |
| `--show=binary.txt` | exit 4、stdout 空、stderr “未找到可读文本成员”；NUL 二进制不会因显式路径而输出 |
| **翻转 Footer 最后 1 字节**：query / list / show gbk / query JSON / query `--max-hits=1` | 全部 **exit 3**，`stdout_len=0`、stdout 空、stderr 无“文献检索”；**达到 hits 上限的路径仍验证到 Footer** |
| 截短最后 1 B 后 query | **exit 4**（truncated A2 footer）、stdout 空、无明文 stderr；未成功提交 |
| 错误 Vault 口令 query / show | 均 exit 3、stdout 空、无明文/stderr；无结果泄露 |
| 不落盘 | Lens 运行前后工作目录文件列表（排除自建变异归档）不变，仅原 `review.ctar`；原归档 SHA-256 前后相同；探针通过 `cwd=work` 无新增目录/临时结果。Lens 代码只用 `os.Open` 输入/Vault、无 Create/Write/Mkdir/Temp/exec/http。 |

独立探针没有发现 stdout 提前泄露；核心 tar 规则中的链接/PAX/冲突、短/长 CTP1、raw tar 尾部、GB18030 四字节、UTF-8 截断等由新增 10 个 `TestLens*` 与共享核心测试覆盖（本次已跑，见 §4）。未在本次重复构造每一种 tar 头/每类畸形。

## 2. 正确性细项

- 模式互斥/选项限制：`lensParseArgs` 在 `regex/case-sensitive/max-hits` 非 query、`max-show` 非 show、`--ext`/`--extensions` 同时、`--all-text` 与扩展名同时、缺/多模式、坏编码/范围/未知选项时先返回 usage（exit 2），尚未打开归档/解锁；空 query 由非空值规则拒绝。正则用 Go RE2；默认 `(?i)` 包装；普通子串默认 `cases.Fold`。
- 扩展名默认集合按最后后缀 ASCII 小写；覆盖项 trim/小写/补点、拒绝空项/通配符/路径分隔符/NUL/过长；`--show` 目标也要求候选扩展名或 `--all-text` 并通过二进制判断，不能强制输出二进制。本次探针验证默认过滤 + NUL 跳过，其他细节由单测。
- 编码 `auto` 是**逐行**启发式：合法 UTF-8 行按 UTF-8，否则 GB18030；显式 `utf-8` 不回退；GB18030 解码后要求合法 UTF-8、无 U+FFFD；拒绝 NUL、除 TAB/CR/FF/VT 外 C0、DEL、C1。它不保证区分所有“恰好合法 UTF-8 的 GBK 序列”，但 LENS.md 明说不是完整字符集识别/启发式，未过度承诺。本次 GBK 中文行及 UTF8 中文行分别正确。编码错误发现后候选整份回滚。
- 行：LF 行号从 1；CRLF 的 CR 从文本与输出去掉；单 CR 不是分隔符；query 命中前删除文本内 CR 防伪造物理行；空行正则可匹配。`--max-line-bytes` 只保留前缀匹配且按字节截断；auto/utf-8 截断若落在 UTF-8 尾字节会裁掉不完整尾部（最多 3 B）；GB18030 截断切开多子节可能导致该候选跳过，文档明确。`--show` 不受 max-line 截断，完整内容受 raw size+解码后字节双上限；本次 show GBK 完整。JSON `line_truncated/truncated/hits_truncated/files_*` 字段在代码/单测/本次 JSON 中一致；空 hits/files 构造为非 nil 数组。
- `--max-hits` 的截断只在有额外匹配时标真，`files_matched` 仍计完整；本次 `--max-hits=1` 人读提示准确；Footer 篡改下仍 exit3 验证了“继续扫描”不是只停在 cap。0 表示不限；最大 1,000,000。内存后果见 M-1。
- `--show` 路径仅归档内 namespace：`\`→`/`、NFC、`path.Clean`，不传文件系统；绝对/`..`保留后不会匹配合法成员（成员规则更严格），精确匹配规范化路径；单测覆盖 `./`/`//`/NFD/`..`/absolute/missing。无 host 文件读取。

## 3. 原生 GUI 第 5 页签审阅

- `native_logic.go:115-193`：`nativeLensArgs` 只允许 mode 0/1/2；所有共同参数 `lens --vault=<path> --passphrase-file=<path>`，search 才加 `--query=<原文>`/`--regex`/`--case-sensitive`/`--max-hits`，list 只加 `--list`，read 只加 `--show=<path>`；archive 总在 `--` 后位置参数。query/show 值均 `=` 附着，前导 `--list` 等不会变 mode；不发送 extensions/encoding/json/all-text/max-output。空 archive/非 `.ctar`/空 vault/空口令/空 query/空 show/非法 max-hits/mode 非法返回 i18n key 并不调用 run（`native_windows.go:762-781`）。`nativeLensMaxHitsValid` 允许空白由调用方 trim；范围 0..1,000,000、前导零如 0001 合法，超长拒绝。
- 模式启用：`syncLensMode` 根据 ComboBox 索引启用 search 的 query/两个 checkbox/max-hits 或 read 的 path；list 全禁；切换模式不清空字段/结果。语言刷新 ComboBox 模型时保留当前索引，更新标签/按钮/Tab 标题；`applyLanguage` 已含 `tab.lens`。旧 tabs 回归测试通过。
- 结果：`startLens` 在 goroutine 调用 `run(args, cappedStdout, cappedStderr)`，完成 `mw.Synchronize` → `finishAction(nativeActionLens)` 只写只读 `lensResult`（`native_windows.go:699-712,762-806`）；成功底栏只“完成退出码0”，大输出不重复进共享摘要；失败底栏显示失败码与结果。busy 时 Run/Clear/浏览与其它按钮禁用（Lens 的 Clear 在 busyButtons 内），字段可编辑但提交用运行开始捕获 argv；关闭保护沿用。
- 输出捕获：`nativeCappedBuffer`（`native_logic.go:394-431`）保留前 N 字节、丢弃计数、`Write` 总返回 `len(p), nil`；因此 `fmt.Fprint`/Write 不会因 GUI 截断误报 short write/IO（满足此项）。`nativeLensBuildResult`（`:456-505` 左右）成功拼接 stdout+stderr 截断提示，失败带固定“失败退出码N”+stderr，stdout 不伪装成功；空结果有本地化占位。`lensResult.SetMaxLength(4MiB+1MiB+64KiB)`，提示有丢弃字节数/上限。**但核心先构建完整输出/hits**，见 M-1。
- 口令/key：GUI 只传路径，不读口令文件内容；Lens 没有 reveal/key 字段，不触碰 `nativeKeyState`/只读 key 控件/剪贴板。结果可能含用户查询的归档文本本身（那是功能输出），但无凭据。未新增日志/文件/配置/网络。原生其他页的 reveal 保护未被本改动替换。
- L-2：`startLens` 捕获当前 `lang` 后 goroutine 构造结果，busy 中切语言只改变底栏状态/Tab 文案；失败/截断占位按启动时语言固定。LENS-GUI 说语言切换时 `lensResult` 内容保持，用户主动切换时已完成的检索结果本来也不应翻译；但运行中切语言的系统生成文案会出现混合语言，属 UX 边界，无数据/权限影响。

## 4. 实际命令与结果

环境：Go 1.27.5 `_go-toolchain/go/bin/go.exe`，从 `argoseal/` 运行；`_gopath-lens`/`_gomodcache-lens`/`_gocache-lens`，`GOFLAGS=-mod=vendor`、`GOPROXY=off`、`CGO_ENABLED=0`，TEMP/TMP 在自有 scripts/tmp。日志在 [ctzip-lens-review-scripts](design/ctzip-lens-review-scripts/)。

| 命令 | 结果 |
|---|---|
| `go test -mod=vendor -count=1 ./...` | **exit 0**；argoseal、cmd/argoseal、cmd/ctzip、internal/cantong、internal/privatefs 全 ok；[go-test-all.log](design/ctzip-lens-review-scripts/go-test-all.log) |
| `go vet -mod=vendor ./...` | **exit 0** 无诊断；[go-vet.log](design/ctzip-lens-review-scripts/go-vet.log) |
| `go test -mod=vendor -tags ctzip_desktop -count=1 ./cmd/ctzip` | **exit 0**；含全部旧 P0/GUI/原生及 Lens/新页签测试；[go-test-tagged.log](design/ctzip-lens-review-scripts/go-test-tagged.log) |
| tagged `-run 'TestLens|TestNativeLens' -count=1 -v ./cmd/ctzip` | **exit 0**：10 个 `TestLens*` + 4 个 `TestNativeLens*` 顶层 PASS；[go-test-lens-focused.log](design/ctzip-lens-review-scripts/go-test-lens-focused.log)（`TestNativeCappedBufferBounds` 在 tagged 全套内通过） |
| 独立 `probe_lens.py` | exit 0（探针成功）；pack、UTF8/GBK query/list/show、JSON、regex/case、max-hits、max-output、二进制 show、错误口令、Footer 翻转/截断等见 §1.2 和结果 JSON |
| `Get-AuthenticodeSignature` | 两个 Windows exe 均有项目自签 signer/正确 thumbprint/时间戳，链不受信而 Status UnknownError（不是未签名）；详细信息 §5.1 |
| `probe_pe_release.py` | 成功；PE/签名包/哈希结果 §5 |

未重跑全部既有 109/旧测试的每个历史计数、未做实际大内存/OOM 压测（防止影响宿主）、未实开新第 5 页签窗口、未运行 Linux 二进制/未做 fuzz/外部审计。源测试新建的临时 Vault/归档/自有 _work 只位于 review-scripts（未污染 release/fixtures/bin）。

## 5. 签名、PE 与发行核验

### 5.1 Authenticode / PE

- 两个 Windows exe 的 `Get-AuthenticodeSignature`：Status 均 `UnknownError`，消息 “A certificate chain processed, but terminated in a root certificate which is not trusted by the trust provider”；Signer `CN=CTZIP Development Code Signing, O=Cantong Cipher Project, C=CN`，Thumbprint **EB4D106DA58F0B4B9301B584ECF2DE68BA48F110**，TimeStamper `CN=DigiCert SHA256 RSA4096 Timestamp Responder 2026 1`。与 SIGNING.md 的自签开发证书/非公开信任说明一致；不能写成受系统信任的生产签名。
- Signer 证书 DER 的 SHA-256 **`203e959a6792cccf9409c82b43223484c2963f82782ec27ad5cd12ff9c200e36`**，与 ZIP 内 `certs/CTZIP-Dev-CodeSigning.cer` 的字节哈希一致。私钥不在 ZIP 成员中（只应有公钥证书；未发现其他敏感成员）。
- [probe_pe_release.py](design/ctzip-lens-review-scripts/probe_pe_release.py)/[结果](design/ctzip-lens-review-scripts/probe_pe_release_results.json)：`CTZIP.exe` 15,266,336 B、SHA `2a7bcd15…4bdf`、machine AMD64、PE32+、**Subsystem 2 GUI**；`ctzip-windows-amd64.exe` 10,691,104 B、SHA `586c0b81…a98b`、**Subsystem 3 CUI**。两者 .rsrc 非空、RT_ICON/RT_GROUP_ICON/RT_MANIFEST 存在；manifest 含 PerMonitorV2/asInvoker/longPathAware/Common Controls 6.0.0.0。签名会改变 PE 字节，因此未以未签名重建哈希判定不匹配；当前哈希与 SIGNING/清单/包内字节一致。

### 5.2 发行 ZIP

- `release/CTZIP-0.5.0-windows-x64.zip` 10,381,649 B，SHA-256 **`761bfcf2b79962a1ae6c68a577342a581c6afd324b4d1b582fcd04dce2f41063`** 与 SIGNING.md 一致；`testzip()` 无坏成员、无重复/绝对/遍历成员。成员恰 6 个：`CTZIP.exe`、`cli/ctzip.exe`、`QUICKSTART.txt`、`LICENSE`、`certs/CTZIP-Dev-CodeSigning.cer`、`SHA256SUMS.txt`。
- 包内两个 exe 与 `bin` 当前签名文件逐字节一致；内层 `SHA256SUMS.txt` 五条（两 exe + QUICKSTART + LICENSE + 证书）逐项与成员字节一致；`bin/SHA256SUMS-ctzip.txt` 当前六项全部匹配（两个签名 Windows + 四个 Linux；Linux 仅核哈希未运行）。`release/` 仅 0.5.0 ZIP；旧 0.4/0.3 包不在发行目录。无旧覆盖文件；当前 QUICKSTART SHA `18117af3…` 与包内文件一致。
- QUICKSTART 当前明确写 Lens“在内存中读取 .ctar 文本，不把成员解压到磁盘/内存中认证解压”、自签证书未受公开信任、实验原型非审计；与 LENS.md 的“仍完整解密解压、明文驻留内存/整档扫描”不冲突。README 索引已列 0.5.0/Lens/SIGNING；LENS 主体边界诚实，仅并行实现/未改 GUI 的陈旧句见 L-1。
- 发行包未发现 key/私钥/临时文件；SIGNING 指定私钥只在签名机证书存储、仓库仅公钥。包内证书是预期公钥。未做法务/证书私钥保管审计。

## 6. 发布意见 / 仍需做

1. **内部/实验性 `0.5.0-lens`：可推送。** 核心安全门与全档验证、口令/输出门、utf8/GBK 基本正确性、签名/包校验及回归测试通过；无 Blocker/High。M-1 是已知资源限制被 GUI 文档过度表述，建议随下轮打包修正，不应宣称“GUI 有 4MiB 内存上限”。
2. **修 M-1**：LENS-GUI 说明 4MiB/1MiB 只是显示捕获；加 GUI Lens 最大结果/行/命中总内存预算或降低暴露的上限；若需真正有界，Lens 核心应在保留阶段/生成阶段有可中断 aggregate cap，而非仅截 Writer。补“大量 hits/长行/0 不限”内存测试/RSS 观测，避免 OOM。
3. **L-1/L-2** 文档同步与运行中语言重译；**L-3** 真实第 5 页签必须由 root 可审批会话/人工在普通 Windows 上启动并验证（英文/中文、切换模式、结果显示、busy、关闭）；本次子会话没有新窗口证据（沿用前轮 CUA 审批限制，不把静态/逻辑测试冒称 GUI 验收）。旧四页的真实窗口证据仍有效但不等同新页签人工验收。
4. 保留资源/安全限制：整档扫描/无索引、内存明文、OOM 未映射退出码、旧 Walk 依赖未 CVE 审计、自签证书不受公开信任、UOS/Linux 真机未测、未外部密码/实现审计、Portable Bridge 降级性质与 M-2/M-3 资源边界仍存在。内部原型不写成生产级安全 GUI。

**最终：Lens 后端可通过内部实验复核；总体 0 Blocker、0 High、1 Medium（GUI/文档内存边界）、3 Low；可内部推送，需优先纠正 GUI 内存保证并完成新页签真实窗口验收，不能称生产级或已审计。**
