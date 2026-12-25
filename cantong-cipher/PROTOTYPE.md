# cantong 0.1.0-prototype — 加密高压缩归档原型实现与验证

> 日期：2026-12-26（含 F-01 错误层级复核修复）。状态：**可端到端运行的低风险原型**，15 个 Go 顶层测试（129 个 PASS 事件含子测试）全部通过；未做外部安全审计，不是产品发布或「已证明安全」的声明。
>
> 本文只描述本次实现的纯 Go、CGO-free `cantong` CLI。长期 7z 设计研究见 [design/CANTONG-7Z-DESIGN.md](design/CANTONG-7Z-DESIGN.md)，与本文的原型实现不是同一个东西；ROADMAP、README、预印本均未改动。

## 0. 一页摘要

- 新命令 **`cantong`**（源码 `argoseal/cmd/cantong/`，module 仍为 `argoseal`，二进制 `cantong`，`cantong 0.1.0-prototype`）。
- 归档扩展名 **`.ctar`**（Cantong tar）。它不是新 A2 版本：外层仍是 **未改动的 A2-S（suite=4、`ARGSEAL3`、`payload_kind=1` opaque、transform=0）**，单接收者时 Header 仍为 1,272 B。
- 加密后的 opaque 载荷内依次为：**固定 10 字节 CTP1 头** → **单个 xz 流（xz 容器、LZMA2、单 block、CRC64）**。CTP1 位于 A2 加密之内；本原型只接受 CTP1，**不嗅探裸 xz、不回退**（无头 xz 的临时原型产物与当前格式不兼容）。
- `pack`：`INPUT_DIR` → 确定性 tar → xz（整个 tar 一个 solid 流）→ 经 `io.Pipe` 作为 A2-S opaque 载荷，以 `A2SealOptions{Codec: T1CodecRaw}`（即 T1 不再压缩）流式加密。发送者只需接收者公钥包。
- `unpack`：`ParseVault` 解锁 → `A2Open` **逐记录先验证 tag，再把该记录的已认证明文字节交给解码器** → 解析 CTP1 并按其中显式声明的 codec 解码（0=raw tar，1=xz-LZMA2）→ 安全 tar 解包到私有 staging → **完整的 A2 Footer/EOF、无尾随、xz 结束与独立限额全部通过后**才 `RenameNoReplace` 提交 `OUT_DIR`。不是「全部明文先认证再解压」。
- 默认 `--level 5`：LZMA2 字典 **16 MiB**、`HashTable4` 匹配器；`--level 1..9` 字典/前瞻缓冲见 §4。解码器显式 `ReaderConfig{DictCap: 32 MiB, SingleStream: true}`。
- 独立解压上限：`--max-output SIZE`，默认 **8 GiB**，限制的是**解压后的 tar 字节流**（tar 头、文件数据、填充都计入）；与 `A2Open.MaxOutputBytes`（限制 opaque 载荷，本实现设为 `max-output + 10` 字节 CTP1 头余量）是两个独立限制。
- 现有 A2/A2-X 代码、格式、CLI 命令行为未改；`go test -mod=vendor -count=1 ./...`、`go vet ./...`、`argoseal selftest` 均通过（§6）。

## 1. 新增/修改文件

新增源码（均在 `argoseal/cmd/cantong/`）：

| 文件 | 作用 |
|---|---|
| `main.go` | `cantong` 入口、子命令/选项解析、help/version、退出码与错误分类 |
| `ctp1.go` | CTP1 10 字节头的编码、严格解析 |
| `pack.go` | 确定性 tar 写出；tar→xz→`A2Seal` 的 `io.Pipe` 流式编排与错误归属；staging 文件 |
| `unpack.go` | staging 目录、`A2Open`→CTP1→xz/raw→tar 的反向流水线、`budgetReader`、安全解包、提交/清理 |
| `xz.go` | `--level` 表；`xz.WriterConfig` / `xz.ReaderConfig` 的显式配置 |
| `tarutil.go` | tar 名称校验、NFC/大小写折叠冲突与文件/目录冲突追踪、tar 类型/PAX 检查 |
| `paths.go` | 输出不存在/父目录/源目录预检、canonical 路径、输出不得在源树内、口令文件/ Vault 读取 |
| `platform_windows.go`, `platform_other.go` | 符号链接/Windows reparse point 检测 |
| `term_windows.go`, `term_linux.go`, `term_other.go` | 终端无回显口令读取（沿用 argoseal CLI 实现；非 Linux/Windows 平台要求 `--passphrase-file`） |
| `cantong_test.go`, `error_precedence_test.go`, `malicious_test.go`, `levels_test.go`, `helpers_test.go` | 测试与测试辅助（不进入二进制） |

修改：

- `argoseal/go.mod`：新增直接依赖 `github.com/ulikunitz/xz v0.5.18`；Go 指令仍为 `go 1.25.0`，**其他依赖版本不变**。
- `argoseal/go.sum`：加入 xz v0.5.18 两条校验和；`go mod tidy` 同时移除了 5 条未使用的 `go.mod` 校验和（x/mod、x/net、x/sync、x/term、x/tools），没有版本升级。
- `argoseal/vendor/`：新增 `github.com/ulikunitz/xz`（含 `lzma`、`internal/hash`、`internal/xlog` 和 LICENSE）并更新 `vendor/modules.txt`。
- 交付二进制：`cantong-cipher/bin/cantong-{windows-amd64.exe,linux-amd64,linux-arm64,linux-loong64,linux-mips64le}` 与 `cantong-cipher/bin/SHA256SUMS-cantong.txt`。
- 本文档：`cantong-cipher/PROTOTYPE.md`。

没有修改 `a2_*.go`、现有 `cmd/argoseal/`、既有格式或现有命令行为；`cantong-cipher/design/CANTONG-7Z-DESIGN.md`、`ROADMAP.md`、`README.md` 未动。

## 2. 用法

Vault 与接收者公钥包继续由现有 `argoseal` 生成（`cantong` 不提供 `vault-init`/`vault-pub`，这是可选项，本次未做）：

```powershell
argoseal vault-init -o me.avlt --profile balanced
argoseal vault-pub -i me.avlt -o me.recipient.json

# 发送者只需要接收者公钥包，不需要 Vault/口令
cantong pack --to me.recipient.json -o docs.ctar --level 5 DIR

# 接收者用 Vault 口令解锁
cantong unpack -i docs.ctar -o DIR.restored --vault me.avlt --passphrase-file pass.txt
cantong unpack -i docs.ctar -o DIR.restored --vault me.avlt --max-output 2GiB   # 交互终端口令

cantong version | --version          # cantong 0.1.0-prototype
cantong --help                       # 总帮助
cantong pack --help | cantong unpack --help
```

- `pack --to RECIPIENT` 可重复 1..256 次；公钥包按 `argoseal.ParseRecipientPublic` 严格解析（≤16 KiB、普通文件）。
- `unpack -i ARCHIVE -o NEWDIR --vault VAULT [--passphrase-file FILE] [--max-output SIZE]`。未给 `--passphrase-file` 时从终端无回显读取一次口令；重定向的 stdin 不会被当作口令。口令文件大小上限为 1 MiB + 2 字节，末尾恰好一个 CRLF / LF / CR 被去掉（与 argoseal CLI 一致）。
- `--max-output`：正整数字节数，可带二进制后缀 `K/KB/KiB/M/MB/MiB/G/GB/GiB/T/TB/TiB`（所有后缀都按 1024 进制；`1K`=`1KiB`=1024）。默认 `8GiB` = `8<<30` 字节。它限制的是**解压后的 tar 字节流总量**，tar 头、文件数据与填充都计数；上限精确相等允许，超过一字节即拒绝。
- 选项可出现在位置参数前后；支持 `--flag value`、`--flag=value`、`-o value`、`-o=value`、`-i value`、`-i=value`（另有 `--output`、`--input` 长别名）。`--` 之后全部按位置参数。不支持 `-` 作为 stdin/stdout。
- 输出目标必须不存在（文件、目录、符号链接都算已存在）；无 `--force`。`pack` 输出及 staging 不得位于源目录树内。
- 退出码沿用 argoseal 分类：`0` 成功；`2` 用法/参数错误；`3` 认证失败（口令/Vault/归档不匹配）；`4` 格式/结构/解压错误；`5` I/O/系统错误；`6` 策略拒绝（目标已存在、tar 不安全、名称冲突等）；`7` 资源上限；`8` 内部错误。

## 3. 归档格式

```text
.ctar
└─ ArgoSeal A2-S（ARGSEAL3；version=3, suite_id=4, transform_id=0, payload_kind=1 opaque）
   ├─ 48 B 前缀 + N×(1208 B 接收者槽) + 16 B header_tag     （N=1..256，未改动的 A2 Header）
   ├─ 1 MiB XChaCha20-Poly1305 记录流，每记录含 8 B 记录头；载荷只放一个 opaque 字节流
   └─ Footer / EOF（A2 原有格式）
      └─ opaque payload 的明文（A2 记录解密后的字节）
         ├─ 偏移 0..9：CTP1 头（10 B）
         └─ 偏移 10..：xz 流（codec=1） 或 raw tar（codec=0）
```

### 3.1 CTP1 头（固定 10 字节，大端/无整数多字节字段）

| 偏移 | 长度 | 字段 | 取值/规则 |
|---:|---:|---|---|
| 0 | 4 | magic | ASCII `CTP1`（`43 54 50 31`） |
| 4 | 1 | version | `1` |
| 5 | 1 | codec | `0` = raw tar 流；`1` = xz 容器中的 LZMA2 |
| 6 | 1 | flags | `0`（非零拒绝） |
| 7 | 3 | reserved | 全 `0`（任一字节非零拒绝） |

- `pack` **只写** codec=1 的规范头：`43 54 50 31 01 01 00 00 00 00`，紧跟 xz 流。
- `unpack` 从 CTP1 头**显式**选择解码器：codec 0 直接把后续字节当 tar 流；codec 1 才调用 xz 解码。未知 version/codec、错误 magic、非零 flags/reserved、缺少/截断头都报错（exit 4），**不嗅探 xz 魔数，不尝试另一种 codec 作为回退**。codec 0 是格式中定义并已被测试的合法编码，但当前 `pack` 不会产出它；用 codec 1 头包裹 raw tar 或用 codec 0 头包裹 xz 都会失败。
- 无头（headerless）xz 旧原型载荷不被接受：本交付是 CTP1 从第一版起，之前开发过程中的临时无头载荷与当前版本不兼容。外层 A2-S opaque 载荷若不是本格式，会在 CTP1 头处明确报格式错误。

### 3.2 xz 流（codec=1）

- 使用 `github.com/ulikunitz/xz v0.5.18` 的纯 Go writer：`xz.WriterConfig{DictCap: <level>, BufSize: <level>, Matcher: lzma.HashTable4}`；其余字段零值 → LZMA 属性 `lc=3, lp=0, pb=2`、**CRC64**、`BlockSize=MaxInt64`（整个 tar 一个 block）。整个 tar 是**一个 xz stream、一个 solid block**，窗口跨越整个 tar，不受 T1 的 1 MiB 帧限制。
- 读取时显式 `xz.ReaderConfig{DictCap: 32<<20, SingleStream: true}`。`DictCap` 是每个 block 头声明字典的上限（32 MiB 覆盖全部 writer 级别）；`SingleStream` 使读取器在流 footer 后额外读 1 字节确认结束，从而拒绝第二个 xz 流/尾随 padding。未使用 xz 的零值默认（零值 `DictCap` 是 128 MiB，且默认允许多流）。
- **不声称与原生 `xz -6`（或任何 xz(1) preset）的字节数/速度/内存等同**：这是 ulikunitz/xz 纯 Go 编码器加本原型自己的级别表，不是 xz(1) 的 preset 实现。如提取 CTP1 后的 xz 流，它是标准 xz 单流容器，但本环境没有用 xz(1) 做交叉解码验证。
- 实现时发现：v0.5.18 的 `lzma.BinaryTree` 匹配器在本项目的真实 tar 数据上会生成自身解码器报 `writeMatch: distance out of range` 的流；因此**本原型全部级别只使用 `lzma.HashTable4`**，不提供 BinaryTree/更高压缩匹配器选项。这是一个有意保留的已知限制。

### 3.3 确定性 tar 流

`pack` 用 Go `archive/tar.Writer`（`FormatPAX`；短 ASCII 名称实际按 USTAR 头写出，长/非 ASCII 名称由 PAX `path` 记录承载）流式写出：

- **顺序**：`filepath.WalkDir` 的字典序先序遍历（目录先于其子项）；同一源码树跨次运行、跨平台同一文件系统命名下顺序确定。
- **只收录**普通文件和目录；根目录本身不产生条目（其内容直接位于顶层）。空目录、空文件都收录。
- **名称**：相对、`/` 分隔的 UTF-8 路径，必须 NFC；规则与 A1/A2 tar 校验一致（见 §5.2）。NFC+Unicode 大小写折叠后相同、或文件/目录互相冲突的名称会被拒绝（pack 报策略错误），不静默改名或覆盖。
- **规范化元数据**：`Uid=0, Gid=0, Uname="", Gname=""`；`ModTime` 为零时间，`AccessTime`/`ChangeTime` 未设置；`Devmajor/Devminor=0`；`Xattrs` 为空；PAX 记录只有长路径所需的 `path`。
- **mode**：目录 `0755`；普通文件 `0644`，若源权限含任一执行位则 `0755`（Windows 没有 Unix 执行位，其文件始终写 `0644`）。
- **类型**：只写 `TypeReg` / `TypeDir`，从不写 `TypeLink` / `TypeSymlink`。**源中的硬链接文件**（同一 inode 的多个名称）会各自作为完整普通文件写入，tar 中不产生链接类型；符号链接/Windows reparse point/设备/FIFO/socket 则使 `pack` 失败（`ErrUnsafeArchive`，exit 6）。
- 文件内容用 `io.CopyN` 流式写入，不载入全部文件；tar 与 xz 的写入端都在同一个生产 goroutine 中，通过 `io.Pipe` 与 `A2Seal` 相连（§5.1）。

## 4. 压缩级别表

所有级别均为：一个 xz stream、一个 LZMA2 block、CRC64、`HashTable4`、LZMA 默认属性 `lc=3,lp=0,pb=2`。

| `--level` | DictCap | BufSize（前瞻缓冲） | 备注 |
|---:|---:|---:|---|
| 1 | 1 MiB | 4 KiB | 最低内存 |
| 2 | 2 MiB | 4 KiB | |
| 3 | 4 MiB | 4 KiB | |
| 4 | 8 MiB | 4 KiB | |
| **5** | **16 MiB** | **4 KiB** | **默认** |
| 6 | 24 MiB | 4 KiB | LZMA2 允许的非 2 次幂字典 |
| 7 | 32 MiB | 4 KiB | |
| 8 | 32 MiB | 32 KiB | 更大前瞻缓冲 |
| 9 | 32 MiB | 64 KiB | 最大前瞻缓冲/32 MiB 字典 |

- 写入字典上限与读取 `DictCap` 上限一致（32 MiB）；默认 16 MiB。`TestAllCompressionLevelsRoundTrip` 对 1..9 每一级都用「读取 `DictCap` 等于该级 writer 字典」的 `xz.Reader` 解码，确认写出的 block 字典声明不超过该级值。
- 级别只控制字典/前瞻缓冲，不含 xz(1) 的其他 preset 机制；更高字典并不保证在所有语料上更小（见 §7.2 基准中 L3 与 L5 在本语料上大小相同）。
- 用字典换压缩率/内存：设定更大的 `--level` 会增加编码端内存和时间；解码端内存上限由 32 MiB 字典封顶，不随 `--level` 增大。

## 5. 安全模型、边界与限额

### 5.1 认证/解压顺序与原子提交

1. `unpack` 先用 **未认证的** `A2Inspect` 只解析外层 Header，检查 `version=3 / suite=4 / transform=0 / payload_kind=1`；不是则直接 exit 4（A2-X suite 5、payload_kind=2、非 A2 文件在解锁之前就被拒绝）。`A2Inspect` 不认证任何内容，也不读取正文。
2. `ParseVault` 解锁 Vault（Argon2id 参数先校验再分配）；只有 Header 检查通过后才进行 KDF/解锁。
3. `A2Open` 在 goroutine 中读 A2 记录：每个数据记录先验证 XChaCha20-Poly1305 tag，验证成功后才把该记录的已认证明文字节写给 `io.Pipe`。下游 CTP1 解析、xz 解码和 tar 解包可能在后续 A2 记录与 Footer 尚未验证时已开始；**此时只能写入目标父目录下的私有 staging 目录**（不是最终 `OUT_DIR`）。
4. 处理流程：`A2Open → io.Pipe → 读取 10 B CTP1 头 → codec 选择 → xz.Reader 或 raw → budgetReader → tar.Reader → staging`。`A2Open` 的 `MaxOutputBytes` 设为 `max-output + 10`（只是 opaque 载荷字节的护栏，包含 CTP1 头）；`budgetReader` 另外对**解码后的 tar 字节流**施加 `--max-output` 的独立累计限制。
5. 只有以下条件**全部**满足才返回成功：tar.Reader 读到结束标记；所选解码器被读到 EOF 且没有额外 tar 字节（codec 1 时这会校验 xz block CRC64/footer，并由 `SingleStream` 确认已认证明文恰好在 xz 流结束处结束）；A2Open goroutine 也返回 nil（即 A2 Footer/EOF 已认证、无尾随 A2 记录/字节）；所有限额未超。随后 `cmdUnpack` 才调用 `argoseal.RenameNoReplace(staging, absOut)` 提交最终目录。
6. 任意一步失败/错误/限额命中：**不立即关闭管道读端**；解包器停止后，把 `A2Open` 余下的已认证明文排空并丢弃（`io.Copy(io.Discard, pr)`），使 `A2Open` 走到正常的 `r.Close()`/Footer 验证路径（`a2OpenWithSuite` 在 `io.Copy` 写失败分支虽调用 `r.Close()`，但会丢弃其错误），随后等待 goroutine 并 `defer` 删除 staging；最终 `OUT_DIR` 不会出现或不会被修改。成功时也不覆盖任何已存在目标（`RenameNoReplace`）。排空只读不写，最多消耗 `A2Open.MaxOutputBytes = max-output + 10` 字节的 opaque 载荷。
7. 上面的顺序是**逐记录先认证、再把已认证字节交给解压器**，不是「全部明文先认证完再解压」。因此不能从本设计推出「解压器只处理整档已认证数据」；安全性依赖 A2 逐记录 AEAD、只写 staging、以及 Footer 完整验证后的提交。
8. 直接证明：`TestUnpackRejections/footer-tag-tamper-does-not-commit` 只翻转归档最后 16 字节 A2 Footer tag 中的一个字节（xz 流和 tar 内容完全不变、可完整解码并在 tar 结束处停下），`unpack` 仍返回 exit 3，最终 `OUT_DIR` 不存在且无 staging 残留；同一归档在 tag 未改动时（测试内先做的 baseline unpack）成功还原。本机二进制的冒烟测试也复现了 `TAMPER exit=3 outExists=False`。
9. **F-01 错误层级（2026-12-26 独立复核后修复）**：`combineUnpackErrors` 的优先级是：① `A2Open` 报告的 `ErrAuthentication` 永远最高（exit 3，即使解包器已经因不安全 tar、坏 CTP1 头、坏 xz 流或 `--max-output` 提前停止）；② 否则解包器的策略拒绝（`ErrUnsafeArchive`/`ErrArchiveCollision`/`ErrDestinationExists`）或本地 `cliError`（如 staging 写失败）保持首要；③ 否则 `A2Open` 的非认证错误（例如排空时触发其自身的 `MaxOutputBytes` 限制、A2 截断）优先于下游 xz/tar 症状；④ 否则返回解包器错误。若排空在 Footer 到达前被 `A2Open.MaxOutputBytes` 截断，Footer 无法被认证，此时只能返回资源上限（或在已确定策略/本地错误时保留该错误），不会谎报 exit 3。回归测试 `TestEarlyExtractorFailuresSurfaceFooterAuthentication` 与 `TestCombineUnpackErrors` 固定这些分支（§6.1）。
10. 提交不是掉电事务（没有 fsync 整个树/父目录）；不承诺崩溃后一定无 staging 残留，承诺的是正常错误路径清理以及成功前绝不出现最终 `OUT_DIR`。

### 5.2 tar 解包安全规则（与 A1/A2 的校验规则对齐，代码在 `tarutil.go` 独立实现）

- 接受且仅接受 `TypeReg`/`TypeRegA`（普通文件）与 `TypeDir`（目录）；`TypeSymlink`、`TypeLink`、FIFO、字符/块设备等一律 `ErrUnsafeArchive`（exit 6）。`Linkname` 必须为空。
- 名称规则：非空；合法 UTF-8；NFC；长度 ≤1024 字节；≤64 个路径段、每段 ≤255 字节；不得以 `/` 开头；不得含空段、`.`、`..`、`\`、`:`、NUL、控制字符（含 C1）、`< > " | ? *`；段不得以空格或 `.` 结尾；不得使用 Windows 保留设备名（CON/PRN/AUX/NUL/COM1..9/LPT1..9 等，含带扩展名形式）。目录条目允许一个尾部 `/`。使用 `filepath.FromSlash` 后在新的私有 staging 目录下用 `O_CREATE|O_EXCL|O_WRONLY` 创建，并再做一次 `pathWithin` 兜底检查。
- 冲突检测（`nameTracker`）：精确重复、NFC+Unicode 大小写折叠后相同的名称、同一路径先文件后目录或先目录后文件、把已有文件当父目录、隐式父目录后来又被显式列为目录/文件等，一律 `ErrArchiveCollision`（exit 6）。预算：最多 1,000,000 个条目、最多 1,000,000 个跟踪键、键字节总量 ≤64 MiB，超限 exit 7。
- tar 头：只接受 `tar.FormatUSTAR` 或 `tar.FormatPAX`；`Dir` 的 `Size` 必须为 0；`Size` 不得为负；`Xattrs` 必须为空；`PAXRecords` 只允许 `path` 键（其它 PAX 扩展/ xattr 拒绝）；不支持稀疏格式或 GNU 扩展（由 Format/类型规则拒绝）。非期望类型/链接 → exit 6；结构损坏/截断 → exit 4。
- 每个文件按 tar 声明的 `Size` 精确复制（32 KiB 缓冲，不预分配整个文件、不把文件内容整体载入内存）。tar 提前结束/短读 → `ErrFormat`（exit 4）；文件读到声明大小后 tar 结束标记后多出的任何数据 → `ErrTrailingData`（exit 4）。
- 权限：解包出的目录和可执行文件设为 `0700`，其余普通文件保持 `0600`；**不恢复** 时间、owner/group、setuid/setgid/sticky、ACL/xattr；Windows 上无 Unix 执行位语义。tar 头里的 0755/0644 是规范化记录值。
- 限额：`--max-output`（默认 8 GiB，独立于 A2Open 的限制，tar 头/数据/填充都计入）；xz block 字典 ≤32 MiB；`SingleStream:true`；tar 条目/名称预算如上述。

### 5.3 pack 端保护

- 源根用 `Lstat` 检查：必须是真实目录，根是 symlink/Windows reparse point 时拒绝；后续 `WalkDir` 不跟随链接，任一源条目为 symlink/reparse point、设备、FIFO、socket、非普通文件/目录即失败。源码内不能有输出或 staging（用绝对路径 canonicalize、大小写折叠的路径包含判断，以及输出父目录现存祖先与源根的 `os.SameFile` 比较）。
- 输出用 `privatefs.CreateTempFile(parent, base+".cantong-partial-")` 创建私有 staging 文件（POSIX 0600；Windows 创建时受保护的 DACL），`A2Seal` 直接写该文件；全部成功并 `Sync`/`Close` 后 `RenameNoReplace` 到最终名。最终目标已存在则 exit 6；失败删除 staging 且不留下最终输出。源树内的名称不符合可移植规则（如非 NFC、带 `:`、Windows 保留名、大小写折叠冲突）会在 pack 阶段 exit 6，而不是生成一个无法安全解包的归档。
- 发送者路径不需要 Vault 或口令；`--to` 的接收者公钥包用 `argoseal.ParseRecipientPublic` 严格校验。

### 5.4 明确不在本原型的范围

- 不处理 A2-X（suite 5）或 `payload_kind=2`（A2Pack 格式）；只接受 suite=4、kind=1、且 opaque 载荷含本 CTP1 头的归档。不会修改/写 A2/A2-X 头，也不会把 cantong 归档伪装成其他 A2 payload kind。
- 压缩会泄露与明文可压缩性相关的长度信息（CRIME/BREACH 类），静态归档侧信道未处理；`cantong` 没有加密文件名与内容长度之外的元数据保护（tar 内的路径名、模式、文件大小在解密后可见，但在归档中是加密的）。
- 没有发送者认证/匿名接收者/前向保密/抗回滚等扩展；这些仍沿用 A2-S 的边界（见主 README）。整个实现与 A2-S 均未经外部正式密码学审计；不要宣传为「不可破解」「军用级」「抗量子」「已证明安全」。

## 6. 测试与验证记录（2026-12-26，Windows/amd64，Go 1.27.5）

环境：`GOPATH=_gopath-prototype`、`GOMODCACHE=_gomodcache-prototype`、`GOCACHE=_gocache-prototype`（工作区下，未删除）；离线命令均设置 `GOFLAGS=-mod=vendor GOPROXY=off`。

| 验证 | 结果 |
|---|---|
| `go test -mod=vendor -count=1 ./...`（完整仓库，F-01 修复后最终状态） | **exit 0**：`argoseal` ok 14.812s；`argoseal/cmd/argoseal` ok 3.232s；`argoseal/cmd/cantong` ok 9.997s；`internal/privatefs` ok 0.026s；其余无测试包 `?`。0 FAIL。 |
| `go vet -mod=vendor ./...` | exit 0 |
| `go test -mod=vendor -count=1 -v ./cmd/cantong`（F-01 修复后最终状态） | **exit 0；15 个顶层 PASS，129 个 PASS 行（含子测试），0 SKIP，0 FAIL**；full run 中 9.997s（时间随机器负载波动） |
| 用 vendor 重新构建 `argoseal.exe selftest` | **exit 0**：`argoseal selftest: 通过（A1；T1/T1X；A2 Vault/KEM 槽、A2-S/A2-X 往返与篡改）` |
| F-01 修复后发布二进制冒烟（`bin/cantong-windows-amd64.exe`，2 MiB 噪音夹具） | `VALID exit=0 manifestMatch=True`；有效+Footer 篡改 3；`unsafe-intact exit=6` / `unsafe-tampered exit=3`；`bad-ctp1-intact exit=4` / `bad-ctp1-tampered exit=3`；`bad-xz-intact exit=4` / `bad-xz-tampered exit=3`；`limit-intact exit=7` / `limit-tampered exit=3`；全部失败路径 `outExists=False`；`PACK exit=0 bytes=1762`；`PACKED-UNPACK exit=0 manifestMatch=True`；`LEFTOVERS=0`；失败数 0 |
| 发布二进制可复现性 | 用同一工具链/标志重新构建 5 个目标，SHA-256 全部与 `bin/` 中产物一致（见 §8） |

### 6.1 cantong 测试覆盖（`cmd/cantong/*_test.go`）

- `TestPackUnpackRoundTripAndDeterminism`：嵌套目录、Unicode 文件/目录名（`données`、`résumé`、`αβ`、`数据-α.txt`）、带空格名称、空目录、空文件、较大重复文本（约 600 KB 源文件）、可执行位（非 Windows 上断言 0700 与 tar 头 0755）；两次 `pack` 的 A2 归档字节不同（随机 nonce/KEM 槽）但解密后的 CTP1+xz 载荷逐字节相同；解包树的文件内容/存在性与源快照一致；空源目录往返为空输出目录；无 staging 残留。同时检查 tar 条目的顺序（字典序先序）、类型、Uid/Gid/Uname/Gname、零时间、xattr、PAX 键与 mode。
- `TestMultiRecipient`：一个归档 2 个接收者槽（A2Inspect 确认 `slot_count=2`）；Alice/Bob 两个 Vault 都能解包；第三个错误 Vault exit 3 且不产出；`-i=`/`-o=`/`--vault=`/`--passphrase-file=` 形式。
- `TestPackRejections`：目标已存在（exit 6，原内容未被改）；输出位于源目录/源子目录（exit 6，不产出、不残留）；非法/重复/缺失的 `--to`、坏 JSON、缺失接收者文件、非目录源、缺失源、非法/越界 `--level`（2/5/7 分类）；符号链接源条目（主机构建失败时跳过）；硬链接文件被写成两份普通文件且没有 tar link 类型并能还原。
- `TestUnpackRejections`：baseline 成功；仅翻转 Footer tag 最后字节 → exit 3、没有最终目录（证明 Footer 失败不提交，见 §5.1）；数据记录密文、wrapped AK、Header flags、尾部截断、Header 截断、附加多余字节、垃圾文件等分别得到 3/4 并清理 staging；错误 Vault、错误口令 exit 3；已存在目标 exit 6 且原目录内容不变；`payload_kind=2`（由 `argoseal.A2Pack` 生成）与 A2-X suite 5（`A2XSeal`）exit 4 且消息含 `payload_kind`/`suite=5`；空口令文件、缺失口令文件、目录作输入、Vault 超过 1 MiB、非法 `--max-output` 等参数/错误分类。
- `TestMaxOutputBudget`：取某归档解密后的 tar 字节长度 `tarLen` 与 xz 载荷长度；`--max-output tarLen` 成功（inclusive）；`tarLen-1` exit 7；小于 xz/opaque 载荷的限额 exit 7（A2Open 限制同样生效）；`1K`/`1KiB` 后缀解析并触发 exit 7；`1MiB` 成功；失败均无目录/无 staging。
- `TestXZAndTarTrailingDataRejected`：tar 结束标记后追加字节（在 xz 流内）exit 4；两个 xz 流拼接（`SingleStream` 拒绝 padding/多流）exit 4；CTP1/xz 头有效但 xz 体是垃圾 exit 4。
- `TestCTP1HeaderContract`：codec 0（raw tar）显式头可正常还原；codec 0 后尾随字节 exit 4；空载荷、截断头、无头 xz、坏 magic、不支持的 version、未知 codec、非零 flags、三个 reserved 字节分别非零、codec 1 配 raw tar 体、codec 0 配 xz 体、codec 1 配垃圾体全部 exit 4、无最终输出、无 staging（不嗅探/不回退）。
- `TestEarlyExtractorFailuresSurfaceFooterAuthentication`（**F-01 回归**）：用 `../escape.txt` 开头、随后 2 MiB 伪随机 `noise.bin` 的 tar（opaque xz 载荷 > 1 MiB，跨多个 A2 1 MiB 记录，确保解包器早退时 A2Open 仍有明文待写）。同一畸形载荷各跑两次：完好 Footer 保持原分类；**仅翻转最后 16 B Footer tag 的一个字节时 exit 3，无 OUT、无 staging**。覆盖：不安全 tar（6→3）、坏 CTP1 magic（4→3）、坏 xz 流头（4→3）、`--max-output` 提前命中（7→3）；另有有效噪音归档控制组（成功还原 + Footer 篡改 3）。
- `TestCombineUnpackErrors`：直接固定错误优先级表：认证错误高于策略/格式/限额/本地 CLI 错误；完好 Footer 时策略和格式错误保持原分类；本地 `cliError` 对非认证 A2 错误保持首要；A2 截断/限额优先于下游格式症状。
- `TestAllCompressionLevelsRoundTrip`：`--level 1..9` 逐级 pack/unpack 往返；每级用 `xz.ReaderConfig{DictCap: 该级字典, SingleStream:true}` 独立解码成功，且与生产解码的 tar 字节一致（核对 writer 字典声明不超过该级值）。
- `TestMaliciousAndNonConformingTarEntries`（26 个恶意 tar 子用例）：`../escape.txt`、`a/../../b.txt`、`/abs.txt`、`a/./b.txt`、`a//b.txt`、反斜杠、`C:evil.txt`、`CON.txt`、`sub/nul`、段尾空格/点、raw 头中普通文件尾随 `/`、symlink、hardlink、FIFO、字符设备、块设备、精确重复、大小写折叠冲突、文件/目录先后来回冲突、隐式父目录是文件、重复目录、父目录在子项之后、非 NFC 名称、raw USTAR 空名头等；拒绝且不产出、无 staging。
- 纯单元测试：`TestValidationAndLevelUnits`（CTP1 头字节/解析、`canonicalFileMode`、`validateArchiveName` 正反例、`nameTracker` 冲突）、`TestParseByteSizeUnits`、`TestLevelTable`、`TestVersionHelpAndUsage`（version/help/未知选项/重复 flag/缺值/非法 max-output 等参数错误）。

未在自动化测试中覆盖：真实终端交互提示（`readTerminalPassphrase`，无伪终端环境；非交互 `--passphrase-file` 已覆盖）；Linux 二进制运行（仅交叉编译，见 §8）；极端并发源文件变更的竞态；掉电/崩溃一致性。

## 7. 压缩基准（实际数字）

### 7.1 方法

- 机器：同一台 Windows/amd64；Go 1.27.5；`cantong.exe` 与 `argoseal.exe` 均由当前 vendor 源码 `-trimpath` 构建（同一 argoseal 库与同一 Go 版本），A2 均为 fast Vault 创建的 **1 个接收者**。归档大小是磁盘文件字节数，包含 A2 外层开销与 CTP1 头；每个归档用对应工具解开并按 SHA-256 清单逐文件验证（`VERIFY ... match=True`）。
- **语料 A（重复源码语料）**：6 份 `argoseal/` 的 Go 源文件（含 `_test.go`）、`README.md`、`docs/*.md`、`review/*.md` 文本及每份一个很小的 `part-marker.txt`；共 **570 个文件、9,133,302 B**（原始文件字节之和，不含 tar 头/填充）。这是有意的「重复文本/源码」语料，**会对 solid xz 有利**；比值不能外推到一般数据。
- 计时为单次墙钟时间（PowerShell `Stopwatch`，5 ms 轮询），内存为该次采样的 `PeakWorkingSet64` 峰值（MB，1 MB=2^20 B，**近似值**）；`k` 为千字节（1024）。
- 同一语料，除输出路径外只改变压缩级别/工具；`a2pack --compress deflate` 是旧路径逐帧 DEFLATE；`a2pack --compress zstd` 与默认 `auto` 也列出作参考（`auto` 会逐帧在 raw/deflate/zstd 中取最小，本语料上等于 zstd）。

| 工具 / 选项 | 归档字节 | 占源字节 | pack 墙钟 | pack 峰值工作集 | unpack 墙钟 | unpack 峰值 |
|---|---:|---:|---:|---:|---:|---:|
| `cantong --level 1` | 2,812,162 | 30.8% | 0.88 s | 38.2 MB | — | — |
| `cantong --level 3` | 705,454 | 7.7% | 0.47 s | 61.0 MB | — | — |
| **`cantong --level 5`（默认）** | **705,454** | **7.7%** | **0.64 s** | **97.9 MB** | **1.28 s** | **119.5 MB** |
| `cantong --level 7` | 705,454 | 7.7% | 0.59 s | 97.8 MB | — | — |
| `cantong --level 9` | 705,454 | 7.7% | 0.50 s | 97.9 MB | — | — |
| `a2pack --compress deflate` | 3,382,523 | 37.0% | 0.39 s | 17.7 MB | 1.00 s | 108.9 MB |
| `a2pack --compress zstd` | 2,874,763 | 31.5% | 0.57 s | 122.2 MB | — | — |
| `a2pack --compress auto` | 2,874,763 | 31.5% | 0.84 s | 123.7 MB | 0.92 s | 118.0 MB |

结果：在语料 A 上，默认 `cantong` 归档 **705,454 B**，是旧 `a2pack --compress deflate`（3,382,523 B）的约 **0.209 倍（约小 4.79 倍）**，也是 `a2pack auto/zstd`（2,874,763 B）的约 **0.245 倍（约小 4.08 倍）**。`cantong` 解码约 1.28 s（比 a2pack 路径的 0.92–1.00 s 慢约 28%，仅本机这一次）；编码峰值内存约 98 MB，与 `a2pack auto` 的约 124 MB 同量级。L3–L9 在本语料上大小相同，说明 4 MiB 以上的字典已覆盖其 9.1 MB 源文本在 tar 布局中的主要重复；L1 的 1 MiB 字典则接近 a2pack zstd 的大小。

### 7.2 单份未重复的源码树（语料 A 的 `part-1`）

共 **95 个文件、1,522,217 B**（单个普通源码/文档树，没有 6 份复制）：

| 工具 / 选项 | 归档字节 | 占源字节 | pack 墙钟（单次，近似） |
|---|---:|---:|---:|
| `cantong --level 5`（默认） | 476,434 | 31.3% | ~0.18 s |
| `a2pack --compress deflate` | 564,135 | 37.1% | ~0.08 s |
| `a2pack --compress auto` | 490,241 | 32.2% | ~0.17 s |

在这份无重复复制的小树上，`cantong` 比仅 DEFLATE 小约 **15.5%**（564,135→476,434），比 `a2pack auto/zstd` 小约 **2.8%**（490,241→476,434）；优势主要来自跨 1 MiB 帧边界的 solid 窗口，而非神奇的压缩器差距。`a2pack auto` 在较小/难压缩树上可能因 zstd 占优而反超或接近，未做统计性重复测量；这里只报告实际数字。

> 说明：基准的包络、时间和内存是这一台机器一次运行的观测；归档大小可复现（同一输入/级别得到相同 xz 载荷），时间与峰值工作集不保证可复现。没有宣称相对原生 `xz -6` 的压缩率、速度或内存优势。

## 8. 交叉编译矩阵与产物

工具链：`_go-toolchain/go/bin/go.exe` 为 **go1.27.5 windows/amd64**。所有目标使用 `CGO_ENABLED=0`、`GOFLAGS=-mod=vendor`、`GOPROXY=off`、`-trimpath -ldflags "-s -w"`，在 `argoseal/` 执行 `go build -o .../cantong-cipher/bin/<name> ./cmd/cantong`。五个目标全部构建成功（无架构被跳过）：

| GOOS/GOARCH | 产物（`cantong-cipher/bin/`） | 大小（B） | SHA-256 |
|---|---|---:|---|
| windows/amd64 | `cantong-windows-amd64.exe` | 5,233,152 | `c0efe0ac97acd0d74529093ff7450656bdcef91c112a715ef9b98427461bc1d3` |
| linux/amd64 | `cantong-linux-amd64` | 4,976,800 | `c3b227e7b7d3c24a14d18f2691a97c54aabff0c54545cd053b5c45499a4e97f3` |
| linux/arm64 | `cantong-linux-arm64` | 4,653,216 | `3f2d106ca8f9fcf6467be198e9001bb616da110f08fdd0b9e4974de54f828ec5` |
| linux/loong64 | `cantong-linux-loong64` | 4,849,824 | `efae12d738755bcbd2dbd435c778f240e42fac30fb768744512e258224051f5b` |
| linux/mips64le | `cantong-linux-mips64le` | 5,505,184 | `73a132ea0b3ecf8ffb893f4281b41078181c9fb0be636d8847c12207cf3f4369` |

- 同目录 `SHA256SUMS-cantong.txt` 记录上述校验和（`sha256  filename` 格式）。
- 已用 `go version -m` 检查 5 个产物：均为 `go1.27.5`、`path argoseal/cmd/cantong`（module `argoseal (devel)`）、依赖 `filippo.io/mlkem768 v0.0.0-20260214141301-2e7bebc7d88d`、`github.com/klauspost/compress v1.17.9`、`github.com/ulikunitz/xz v0.5.18`、`golang.org/x/crypto v0.32.0`、`golang.org/x/sys v0.29.0`、`golang.org/x/text v0.21.0`；并带 `-trimpath=true`、`CGO_ENABLED=0`。
- 文件头：Windows 产物为 PE（`MZ`），4 个 Linux 产物均为 ELF（`7F 45 4C 46`）。用同一工具链/标志重新构建这 5 个目标，SHA-256 与 `bin/` 中文件逐一相同。
- **仅 Windows 产物在本机实际运行过**（冒烟见 §6）。Linux 产物是交叉编译并做字节/构建信息检查，本环境没有在 Linux 上执行它们；loong64 与 mips64le 仅验证到编译成功与二进制格式，不声称实机运行验证。

## 9. 依赖、许可证与可复现构建

- **新增依赖**：`github.com/ulikunitz/xz v0.5.18`（固定版本，非 `@latest`），BSD 3-Clause 风格许可，版权行为 `Copyright (c) 2014-2022 Ulrich Kunitz`；许可证全文随 vendor 在 `argoseal/vendor/github.com/ulikunitz/xz/LICENSE`。vendor 包：`github.com/ulikunitz/xz`、`.../lzma`、`.../internal/hash`、`.../internal/xlog`。没有新增的第三方运行时服务、C 库或 build tag 依赖；全部为纯 Go。
- **未升级**：`go 1.25.0` 指令、`filippo.io/mlkem768`、`klauspost/compress`、`x/crypto`、`x/sys`、`x/text` 的版本均保持不变。`go mod tidy` 只新增 xz require/sum，并移除 5 条未用模块的 `go.mod` 校验和（见 §1）。
- 离线验证命令（工具链/缓存沿用给的工具链路径与 `_gopath-prototype`、`_gomodcache-prototype`、`_gocache-prototype`；未删除）：

```powershell
cd argoseal
$env:GOFLAGS='-mod=vendor'; $env:GOPROXY='off'
go test -count=1 ./...
go vet ./...
go test -count=1 -v ./cmd/cantong
go build -trimpath -o ..\cantong-cipher\bin\cantong-windows-amd64.exe .\cmd\cantong

# Linux 目标示例
$env:CGO_ENABLED='0'; $env:GOOS='linux'; $env:GOARCH='arm64'
go build -trimpath -ldflags '-s -w' -o ..\cantong-cipher\bin\cantong-linux-arm64 .\cmd\cantong
```

## 10. 已知限制、未完成项与后续工作

- **状态**：原型；没有外部安全审计，不能宣传为生产安全产品；A2-S 的边界（无静态前向保密、无发送者认证、压缩长度侧信道、Vault 单点等）原样继承。
- **格式兼容**：只写/读 CTP1（pack 写 codec 1）；无头 xz 原型载荷被拒绝（exit 4），没有「嗅探后回退」。不读 A2-X suite=5、不读 payload_kind=2、不读 A1/T1/T1X。`.ctar` 只是约定的扩展名，格式识别看内容。
- **xz 实现**：仅 HashTable4；v0.5.18 的 BinaryTree 在本项目数据上出现解码失败（`writeMatch: distance out of range`），未使用。字典最大 32 MiB，默认 16 MiB；不是 xz(1) preset，不保证与原生 xz -6 等效；没有用外部 xz(1) 交叉验证。更高字典/其他 LZMA 属性（lc/lp/pb 等）没有暴露为 flag。
- **功能面**：只做目录树 pack/unpack；没有单文件/标准流管道、没有追加/更新/随机访问/断点续传/多卷、没有去重或跨归档字典；`cantong` 没有自己的 `vault-init`/`vault-pub`（用 argoseal，属可选未做）；没有 `inspect` 子命令（可用 argoseal inspect 看外层，或解密后检查 CTP1）。
- **元数据**：只恢复可执行位并采用私有权限（目录/可执行文件 0700、普通文件 0600）；不保留时间戳、owner/group、setuid/setgid/sticky、ACL、xattr；源硬链接变成独立普通文件；Windows 没有 Unix 执行位，写出的文件头恒为 0644。tar 里目录/文件的标准 mode 是 0755/0644。
- **名称限制**：为了跨平台安全，pack 拒绝非 NFC、含 `: \ < > " | ? *` 控制字符、Windows 保留名、尾随空格/点、大小写折叠碰撞等合法但不可移植的 Unix 名称（exit 6）；不自动改名。解包同样拒绝这些名称。
- **资源限制**：`--max-output` 是 tar 字节流总量（含头/填充），不是「文件内容之和」；默认 8 GiB。tar 条目/名称预算（1,000,000 项、≤64 MiB 键、每名 ≤1024 B/64 段/255 B 段）为编译期常量，未做成 flag。没有内存硬上限（Go GC/运行时、xz 编码器字典/缓冲、A2 处理按 1 MiB 帧）；只限制了 xz 解码字典、tar 流输出和名称预算。没有对 1,000,000 个极小文件/超深树的性能优化或压力测试。
- **原子性/持久性**：成功前不出现最终目录，失败清理 staging，提交用 `RenameNoReplace`；不做 fsync 整棵树或父目录，不保证掉电/系统崩溃后的持久性或 staging 自动清理（下次可手动清理 `.cantong-partial-*` 残留）。没有处理多个并发 unpack 到同一目标以外的竞争细节（`RenameNoReplace` 会拒绝已存在目标）。
- **错误层级边界（F-01 修复后）**：认证错误要等 Footer 真正被阅读并验证后才能判定。若 `A2Open.MaxOutputBytes`（`--max-output + 10`）在 Footer 之前截断排空，或归档本身在 Footer 前截断/损坏，则只能报告该资源/结构错误（或已确定的 tar 策略/本地错误），不保证 exit 3。早期解包失败后会额外排空余下的 A2 明文以争取 Footer 认证，因此错误路径可能比成功解压同一归档读取更多字节（受同一 A2 限额约束）。
- **测试缺口**：交互终端口令提示未自动化；Linux 二进制未在实机运行；性能/内存只做单次基准，没有统计重复；没有 fuzz harness；没有外部独立协议/安全评审。CTP1 codec 0 仅用于显式头与安全性测试，不是 pack 路径。
- **后续建议**（不在本次范围）：实现可选 `cantong vault-init/vault-pub`、单文件/管道入口、可调 LZMA 属性、可配置限额、超时/并发压力与 fuzz、在真实 Linux/UOS 主机上运行交叉编译产物，以及在设计评审中比较更大字典/不同匹配器（需先解决/核实纯 Go xz 的 BinaryTree 行为）。

---

**一句话结论**：`cantong` 0.1.0-prototype 已把「确定性 tar → 单一 solid LZMA2 xz → A2-S opaque 载荷」端到端跑通，并用 CTP1 显式头、独立解压限额、私有 staging、Footer 完成后提交和严格 tar 校验把第一版的风险压在可审计、可测试的小范围内；实测在重复源码语料上 9.13 MB 源文本压到 705,454 B，明显好于旧 `a2pack` 的逐帧 deflate/zstd，同时在单份源码树上的优势较小且如实记录。
