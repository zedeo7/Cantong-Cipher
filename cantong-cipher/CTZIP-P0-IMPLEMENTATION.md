# CTZIP P0 实现记录（原生存档、显式跨格式解压、Portable Bridge）

> 日期：2026-12-26。状态：**P0 可运行参考实现**，不是通过外部安全审计的产品声明。
> 本文只记录本次 P0 实现、格式与证据；不修改双轨架构决定：`.ctar` 是唯一原生存档，`.portable.zip` + `.portable.ctkey` 是**显式降级的兼容副本**。WinRAR 不能解开原生 `.ctar`。
> 本机没有用 WinRAR 实际验收本实现生成的便携副本；文档中的 AES ZIP 独立结论来自 7-Zip 21.07 与夹具仓库内置的纯 Python WinZip AES 校验器。Linux 产物只交叉编译，未在 UOS 真机运行。

## 0. 交付摘要

| 项目 | 结果 |
|---|---|
| 共享核心 | 原 `cmd/cantong` 的 pack/unpack/CTP1/xz/tar/path/限额实现与测试移入 `argoseal/internal/cantong`；`cmd/cantong` 仅保留一个调用共享入口的 `main.go`；`cmd/ctzip` 复用同一核心 |
| `ctzip pack` / `unpack` | 已实现；参数经映射交给共享 `cantong` 命令处理器；原生 `.ctar` 仍是 A2-S suite=4 opaque + CTP1 v1 + 单 xz/LZMA2 solid tar；`fast/balanced/max` = level 1/5/9 |
| `ctzip extract` | 已实现原生 `.ctar`、tar、zip、7z、rar 的结构化识别与 staging 解包；扩展名冲突拒绝、不递归解压嵌套归档 |
| `ctzip export-portable` | 已实现目录输入与 `-i IN.ctar` 输入；写 WinZip AES-256 AE-2 `.portable.zip` 和 A2-S/CTK1 `.portable.ctkey`；两份产物同成同败 |
| `ctzip key-unlock` | 已实现 A2-S 解锁 CTK1、`--portable` 逐成员一致性核对、`--verify-only`、仅 `--reveal` 输出 64 位 hex Bridge Key |
| `ctzip inspect` | **未实现**（P0 非必需）；文档与 CLI 不声称支持 |
| 自动测试 | `go test -mod=vendor -count=1 ./...` 通过；`go vet` 通过；旧原型测试 15 个顶层 / 129 个 PASS 事件不变；ctzip 测试 8 个顶层 / 18 个 PASS 事件（含复核回归） |
| 发布产物 | `ctzip-windows-amd64.exe` 与 4 个 Linux 目标全部交叉编译成功；`SHA256SUMS-ctzip.txt`；既有 `cantong-*` 二进制及校验和未变 |
| 依赖 | 新增纯 Go 第三方读取库与 AES ZIP 库；全部 pin+vendor；详见 §5 |

**不夸大的范围**：本实现能读普通 ZIP 与 WinZip AES ZIP（AE-1/AE-2）、多种 7z 方法和 RAR4/RAR5（含密码/加密头）；不能创建 7z 或 RAR，不提供 `.portable.7z`，不读 ZipCrypto，不自动处理分卷/SFX/嵌套归档，未在 WinRAR 真机或 UOS 真机验收，未经外部审计。

## 1. 架构与兼容

### 1.1 共享核心

`argoseal/internal/cantong/` 现在包含原 `cmd/cantong` 的 17 个 `.go`（12 个实现文件 + 5 个测试文件）并新增 `api.go`。`cmd/cantong/main.go` 只剩：

```go
func main() { os.Exit(cantong.Main(os.Args[1:], os.Stdout, os.Stderr)) }
```

因此 `cantong 0.1.0-prototype` 的用法、帮助文本、错误类别、`pack/unpack` 行为、A2-S/A2/A2-X 格式及 CTP1 字节都没有改变。`internal/cantong` 的 `cmdPack`/`cmdUnpack` 仍是原实现；ctzip 通过导出的小接口调用它们，没有复制一套 CTP1/xz/A2-S 加密逻辑。

测试文件随实现一起移动到 `internal/cantong`。`go test -v ./internal/cantong` 仍是 **15 个顶层 PASS、129 个 PASS 事件、0 FAIL**；`cmd/cantong` 自身无测试文件。这样做的原因是原测试直接访问包内安全不变量（nameTracker、combineUnpackErrors、CTP1 解析等），放在共享实现包才能确保同一套逻辑被两个 CLI 测试。

`api.go` 增加的最小导出面：`Main`、`RunPackCLI`、`RunUnpackCLI`、`UnpackFile`（完整原生认证/解包/原子提交）、`ExtractTarStream` / `ExtractTarStreamGeneric`、`OpenVaultFile`、`LoadPassphraseFile`、文件预检与输出外部性包装、`ValidateEntryName`、`WriteTar`，以及格式无关的 `Extractor`（AddDir/AddFile）。`Extractor` 复用原 `nameTracker`、路径规则、`maxTarEntries` 和 staging containment 检查。

### 1.2 ctzip 命令面

```text
ctzip version | --version | --help
ctzip pack   --to RECIPIENT [--to ...] -o OUT.ctar [--profile fast|balanced|max | --level 1..9] INPUT_DIR
ctzip unpack ARCHIVE.ctar -o NEWDIR --vault VAULT [--passphrase-file FILE] [--max-output SIZE]
ctzip extract ARCHIVE -o NEWDIR [--vault VAULT --passphrase-file FILE] [--password-file FILE] [--max-output SIZE]
ctzip export-portable INPUT_DIR -o OUT.portable.zip --to RECIPIENT [--to ...] [--max-output SIZE]
ctzip export-portable -i IN.ctar -o OUT.portable.zip --to RECIPIENT [--to ...] --vault VAULT [--passphrase-file FILE]
ctzip key-unlock -i OUT.portable.ctkey --vault VAULT [--portable OUT.portable.zip] [--passphrase-file FILE] [--reveal | --verify-only]
```

- `unpack` 接受位置参数归档或 `-i`；`extract` 同理。`--profile` 与 `--level` 互斥；本 P0 **不实现** `--store`/codec 0 写入口。
- `--passphrase-file` 是 Vault 口令；`--password-file` 是标准加密 zip/7z/rar 的口令。两者语义分开。密码/口令文件沿用最多 1 MiB+2 B、去掉末尾恰好一个 CRLF/LF/CR、空文件拒绝的规则。
- 继承退出码：**0** 成功；**2** 用法/参数；**3** 认证、Vault/口令、Bridge Key 或 AES 认证失败；**4** 格式/解码/不支持；**5** I/O；**6** 策略拒绝（路径/类型/冲突/输出已存在/CTK1 清单不符）；**7** 限额；**8** 内部错误。
- `pack`/`unpack` 仍由原命令处理器做参数和预检；`ctzip` 不覆盖已存在目标，不提供 `--force`。

### 1.3 原生格式（未变）

```text
.ctar = ARGSEAL3 / A2-S suite=4, version=3, transform=0, payload_kind=1 opaque
        └─ opaque 明文 = "CTP1" | version=1 | codec=1 | flags=0 | reserved=0 || 单 xz/LZMA2 solid tar
```

- pack 只写 CTP1 codec=1；`fast`/`balanced`/`max` 映射旧 `--level` 1/5/9；默认 5。`--store` 与 CTP1 codec=0 写入仍不在 P0。
- 解端显式按 CTP1 codec 0/1 选择；仍要求 A2-S suite=4、payload_kind=1、transform=0、完整 Footer/EOF、单 xz stream、32 MiB DictCap，无嗅探/无回退。
- `unpack` 与 `extract` 的原生分支最终都调用 `cantong.UnpackFile`，A2-S 原生链不能被外部 7z/RAR/ZIP 后端替代。
- 旧 `cantong 0.1.0-prototype` 能读 ctzip pack 出的 `.ctar`；ctzip 能读旧 cantong pack 的 `.ctar`（测试覆盖）。

## 2. `ctzip extract`：识别、后端与安全行为

### 2.1 结构化识别与后缀

`sniffFormat` 先读字节：

| 前缀/结构 | 分派 |
|---|---|
| `ARGSEAL3` | 原生 A2-S 路径；随后必须 Vault/A2Open/CTP1 |
| `CANTONG4` | 明确报 v4 不支持（exit 4），不猜其他格式 |
| `37 7A BC AF 27 1C` | 7z |
| `PK\x03\x04`、空包 `PK\x05\x06` | zip |
| `PK\x07\x08` | 明确拒绝分卷/跨卷 |
| `Rar!\x1a\x07\x01\x00` / `Rar!\x1a\x07\x00` | RAR5 / RAR4 |
| `archive/tar` 能解析首个头（含校验和），或全零 512 B 空包 | tar |
| 其他 | exit 4 不支持；不向后搜索 SFX、不按扩展名试后端 |

已知后缀 `.ctar/.tar/.zip/.7z/.rar` 与结构不一致时，直接 exit 4；不会因后缀选一个更弱的解析器。`.ctkey` 不是档案，应使用 `key-unlock`；若把它交给 `extract`，原生分支解锁后不会通过 CTP1 头。无后缀或未知后缀则按结构分派。

### 2.2 支持矩阵（P0）

| 输入 | 实现 | 已支持/限制 |
|---|---|---|
| 原生 `.ctar` | 共享 A2-S → CTP1 → xz/raw → 严格 tar | 需要 `--vault`；认证/格式/限额按旧原型；tar 尾随必须是原型的严格 EOF |
| 独立 tar | `archive/tar` + 共享 `Extractor`/nameTracker 等价路径 | USTAR/PAX、普通文件/目录；拒绝链接、设备、FIFO、xattr、PAX 扩展。允许结束标记后**补到下一个 10240 B 记录边界的全零填充**（仍计入 `--max-output`），多一整块零、非零尾随、异常填充全部 exit 4 |
| 普通 ZIP | Go `archive/zip` | Store/Deflate、ZIP64 由标准库支持；无密码；不支持 ZipCrypto；加密条目存在则转到 AES 分支。全明文普通 ZIP 仍可读 |
| WinZip AES ZIP | 本地修补并 vendor 的 `github.com/yeka/zip` | AES-128/192/256、AE-1/AE-2；文件内容逐条 HMAC-SHA1-80 校验；**写路径只用 AES-256 AE-2**。延迟认证 `DeferAuth` 永不启用。ZipCrypto/传统加密检测到即 exit 4。**AES 与明文普通文件混合的 ZIP 整包 exit 4；明文目录不受影响**；全加密 ZIP 仍可读（复核 M-1） |
| ZIP 名称 0x7075 | 自实现 Info-ZIP Unicode Path Extra 解析 | 必须 version=1、raw filename CRC32 相符、替换名为非空有效 UTF-8，才使用替换名；字段存在但损坏即 exit 4；没有该 extra 的非法 UTF-8 raw name 仍被 tracker 拒绝（exit 6），不做系统代码页猜测。fixture `aes256_winrar.zip`（WinRAR 6.00 CLI 产生，GBK raw + 0x7075）因此可读 |
| 7z | `github.com/bodgit/sevenzip v1.6.5` + 自实现 CRC32 复核 | 明文方法、BCJ+LZMA2、LZMA2+AES-256 数据加密、LZMA2+AES-256 + 加密头均通过 fixture；由库覆盖的方法包括 Copy/Deflate/LZMA/LZMA2/PPMd/BZip2/BCJ/BCJ2/Brotli/Delta/LZ4/Zstd 等。**每个文件的实际读出字节独立计算 IEEE CRC32 并与 `zf.CRC32` 比较；目录的 CRC 字段必须为 0；Read 与 Close 错误均不丢弃**。`NumCyclesPower`/字典/内存**没有**在适配层或库 API 设置上限；不声称覆盖所有 7z 方法/所有加密头，也不承诺抗恶意 7z 资源消耗（M-2） |
| RAR4/RAR5 | `github.com/nwaples/rardecode/v2 v2.4.6` | 只读；RAR5 明文与 AES 加密头通过 fixture；传 `MaxDictionarySize(32<<20)`；最多 127 字符的密码由库截断，Bridge Key 为 64 ASCII 字符；不创建 RAR |
| 分卷、SFX、ZipCrypto、安装包/嵌套归档 | 不支持/拒绝 | 7z/RAR 只接受 offset 0 magic；RAR 用 `NewReader` 单卷；提取出的 `.zip/.7z/.rar` 只作为普通文件，不自动递归解密/解包 |
| `.portable.7z`、加密 7z 导出 | 未实现 | 没有 7z 写入器；便携桥只支持 AES ZIP |

### 2.3 统一解包策略

**所有**格式都先在目标父目录下的私有随机 staging（`privatefs.CreateTempDir`）写普通文件/目录，成功后才用 `RenameNoReplace` 提交；目标已存在 exit 6，不覆盖。任何错误（含密码错、CRC/HMAC 错、限额、路径冲突、写入失败）都删除 staging，不出现最终目标。

- 路径：`cantong.ValidateEntryName` 的完整规则（NFC、合法 UTF-8、≤1024 B、≤64 段、段 ≤255 B、禁绝对/`.`/`..`/空段/反斜杠/冒号/NUL/控制字符/`<>"|?*`/Windows 保留名/段尾空格或点）。
- 链接/特殊文件：tar 仅 TypeReg/TypeRegA/TypeDir；ZIP 拒绝 symlink/设备/管道/socket 类型模式；7z 检查 `ModeSymlink`/特殊 mode；RAR 检查 `LinkType`/`LinkTarget`/symlink 模式；均整包失败而非跳过。7z/RAR 的 reparse/复杂链接变体以库暴露字段为准，未做反编译级审计。
- 冲突：同一归档中精确重复文件、大小写/Unicode 折叠别名、文件作为父目录、文件/目录同路径一律 exit 6。**外部 RAR/7z 常见顺序**是文件先出现、显式目录条目在后：由文件隐式创建的精确父目录允许随后**一次**显式目录条目；重复的显式目录、不同拼写的折叠别名、实际文件/目录冲突仍拒绝（回归覆盖 fixture 与恶意路径）。
- 完整性：7z 库的成员读取器在声明长度处直接 EOF、Close 不校验 CRC；适配层现在对实际写入的每个普通文件独立计算 CRC32（`io.TeeReader`）并与 7z 头中的 `zf.CRC32` 比较，同时检查 `Read`/`Close` 错误，失败即删除 staging、不提交。带密码的 CRC 失败按 exit 3（无法区分错口令与数据被改）；无密码的 CRC 失败按 exit 4。ZIP 的普通/AES 成员仍由标准库 CRC32 或 WinZip AES HMAC-SHA1-80 校验；RAR 由 `rardecode` 校验。
- 不恢复归档中的 owner/group/mtime/setuid/sticky/ACL/xattr/执行位；目录 0700、普通文件 0600。
- `--max-output` 默认 8 GiB（8<<30），可带 K/T 等 1024 进制后缀。原生路径限制**解码后的 tar 流**（头、数据、填充都计入，与旧原型一致）；独立 tar 同样数 tar 流字节（含合法零填充）；zip/7z/rar 路径限制**实际写入的普通文件内容字节总和**。声明大小只做预筛，实际计数独立；等于上限允许，超过即 exit 7。条目数沿用最多 1,000,000，名称跟踪键预算沿用 ≤1,000,000 keys / 64 MiB。
- 7z 的 solid 流可能在到达目标成员前解码前面的数据；输出计数只限制写入 staging 的字节，不能给 7z 解码器提供硬内存/CPU 上界。RAR 字典上限 32 MiB；没有对全部后端的内存、时间、CPU、压缩比另设硬上限。

## 3. Portable Bridge

### 3.1 导出流程

`ctzip export-portable` 的两个输入：

1. **目录**：先走 `PrecheckPackSource`（根必须真实目录、不能经链接/重解析点）、输出不得在源树内；再用共享 `WriteTar`（原 `writeTarStream`）做确定性遍历/普通文件与目录检查/名称校验，再转换成 ZIP。源里的链接、设备、FIFO/socket、不可移植名称在导出前失败。
2. **`-i IN.ctar`**：必须识别为原生 ARGSEAL3/CTP1 且给 Vault；先用 `cantong.UnpackFile` 完整 A2-S 认证、解码到**输出父目录下的私有 staging**；只有整条链成功后才从该 staging 目录导出。不能把未认证 `.ctar` 或外部解包器产物直接当源。

导出每次从 `crypto/rand.Reader` 新取 **32 字节 Bridge Key**，内部用 64 个小写 hex ASCII；不派生自 AK/Vault、不跨导出复用。不写 argv、环境、日志、普通旁置文件、ZIP 注释或明文成员；只存在于进程内存和 A2-S 加密的 CTK1 内。输出成功默认不保留任何明文 key 文件。

产物：

- `OUT.portable.zip`：标准 WinZip AES-256 **AE-2** ZIP，原有普通文件内容以 Deflate 压缩后用 WinZip AES 加密；目录不加密；文件名、目录、大小等元数据明文。
- 同 basename 的 `OUT.portable.ctkey`：外层是现有 `A2Seal` 的 A2-S suite=4 opaque（`Codec=T1CodecRaw`，不经 T1 压缩），接收者槽与发送者 `--to` 一致（1..256 槽，多槽共享同一 Bridge Key）；内层是下述 `CTK1`。

两个产出先分别写私有 staging 文件并 Sync/Close；ZIP 写完后用与 `key-unlock --portable` **相同**的验证器读取并核对每个成员（同时校验 HMAC 与清单），再生成并写入 `.ctkey`。两份文件依次 `RenameNoReplace`；若第二个提交失败，删除刚提交的第一个 ZIP，绝不留半套。正常错误路径清理 staging；不是掉电事务。

### 3.2 便携 ZIP 的精确 profile

| 项目 | 写出的值 |
|---|---|
| 容器 | ZIP；仅普通文件内容加密，中央目录/文件名/目录结构明文 |
| 加密方案 | WinZip AES（0x9901 额外字段），**AE-2**，vendor `AE`，strength=3（AES-256） |
| 每个普通文件 | 原始压缩方法 Deflate（ZIP method 8），本地/中央 `method=99`（AES 标记）；AES extra 内记录实际方法 8；每文件 fresh 16 B salt；PBKDF2-HMAC-SHA1 1000 轮；加密钥/认证钥各 256 bit + 2 B 校验；AES-CTR（WinZip 小端计数器，初值 1）；Encrypt-then-MAC HMAC-SHA1 截断 80 bit；加密体布局 salt16 ‖ pwv2 ‖ ciphertext ‖ tag10 |
| AE-2 CRC | 文件头的 CRC32 与数据描述符 CRC32 写 0；AE-1 的 CRC 保存行为不用于写出 |
| 空文件 | 仍走 Deflate + AES-256（不是明文 Store）；写出空 deflate 流、salt、验证值和 HMAC |
| 普通文件 flags | `0x0809`（bit0 encrypted + bit3 data descriptor + bit11 UTF-8）；`version-needed-to-extract` = **51 (5.1)**；CreatorVersion 高字节 Unix、低字节 20（0x0314） |
| 目录 | 未加密的 Store（method 0）、名称带尾 `/`、大小 0；flags 为 `0x0808`（无 encrypted 位）；`version-needed`=20 |
| 名称/时间 | UTF-8 文件名；无 Unicode Path 额外字段；mtime 固定 1980-01-01 UTC（确定性头）；外部属性只记录普通/目录及 0644/0755 模式提示，提取方不恢复执行位 |
| 禁止 | ZipCrypto、明文普通文件 fallback、AES-128/192 导出、明文目录内放密钥、注释/旁置明文 key |

**本地 fork 修补**：上游 `github.com/yeka/zip@v0.0.0-20231116150916-03d6312748a9` 的 AES 写路径把 `ReaderVersion` 留在 20；`third_party/yeka-zip` 的修补在 AES 加密条目及 AES+ZIP64 情况下将其设为 51。该 fork 通过 `replace github.com/yeka/zip => ./third_party/yeka-zip` 使用，`go mod vendor` 的 `vendor/github.com/yeka/zip/writer.go` 含同一修补。许可证与上游 LICENSE 保留在该目录。未改动算法的密钥派生、CTR/HMAC 实现。

### 3.3 CTK1 精确字节布局

CTK1 是 `.ctkey` 外层 A2-S opaque 被认证解密后的**明文内层**；不是 CTP1，不是新 A2 suite，不是 tar，不应交给 `unpack`。所有整数字段为无符号**大端**。固定头 **132 字节**：

| 偏移 | 长度 | 字段 | 规则 |
|---:|---:|---|---|
| 0 | 4 | magic | ASCII `CTK1`（`43 54 4b 31`） |
| 4 | 1 | version | `1`；其他拒绝 |
| 5 | 1 | container_type | `1` = portable ZIP (WinZip AES-256 AE-2)；其他拒绝 |
| 6 | 1 | flags | 必须 `0`；预留给未来，当前无定义位 |
| 7 | 1 | bridge_key_len | 必须 `32` |
| 8 | 4 | reserved | 必须全 `0` |
| 12 | 16 | export_id | 每次导出 CSPRNG 随机 16 B；仅标识，不是认证 |
| 28 | 8 | created_unix | 导出时 Unix 秒；仅提示，不用于认证/过期 |
| 36 | 8 | expires_unix | 写 `0`（无到期提示）；非零也只作提示，P0 **不执行**到期拒绝 |
| 44 | 8 | entry_count | 清单条目总数（文件 + 目录）；≤1,000,000 |
| 52 | 8 | total_file_bytes | 所有普通文件 `size` 的 uint64 和；不含目录；不得溢出，并与清单逐项和一致 |
| 60 | 4 | manifest_len | 清单字节数，必须等于 payload 长度−132；≤128 MiB |
| 64 | 4 | reserved2 | 必须全 `0` |
| 68 | 32 | bridge_key | 随机 32 字节；解析拒绝全零字段 |
| 100 | 32 | manifest_sha256 | `SHA-256(manifest_len 字节的清单)`；仅做 CTK1 内部一致性检错，安全绑定来自 A2-S AEAD |
| 132 | manifest_len | manifest | 以下逐项编码，按 ZIP 中央目录次序排列 |

每个清单条目有 48 B 前缀，后跟 `name_len` 字节名称：

| 条目偏移 | 长度 | 字段 | 规则 |
|---:|---:|---|---|
| 0 | 1 | kind | `1`=普通文件，`2`=目录；其他拒绝 |
| 1 | 2 | name_len | 1..1024；uint16 |
| 3 | 5 | reserved | 必须全 `0` |
| 8 | 8 | size | 文件未压缩内容字节数；目录必须 `0`；文件必须 ≤MaxInt64 |
| 16 | 32 | sha256 | 文件明文内容 SHA-256；目录必须全 `0` |
| 48 | name_len | name | 规范 UTF-8、NFC、`/` 相对路径；通过 `cantong.ValidateEntryName` 同一规则；目录名不带尾 `/`；无重复/折叠别名，文件不得作为父目录 |

- 写端清单来自实际写入 ZIP 的 tar 成员（目录先/后按遍历顺序），每个文件边写边算 SHA-256；清单与 ZIP 中央目录顺序在 `.ctkey` 中绑定。读端严格解析：固定字段、保留零、长度、manifest SHA、逐项长度/名称/目录零字段、计数、总字节、重复/折叠与父路径冲突，任一不符 exit 4；未知 version/container/flags exit 4（不猜其他格式）。
- CTK1 payload 上限 132 + 128 MiB。`key-unlock` 的 A2Open `MaxOutputBytes` 设上限+1，超过即失败，不先按攻击者声明分配无界内存。
- `A2Seal` 的 Header/slots/records/Footer 原样未改；CTK1 的接收者槽组与 `--to` 相同，多槽共享一个 Bridge Key。
- **没有发送者认证**：任何拿到接收者公钥的人都能封装一个 CTK1；解锁成功只表示“能给这个 Vault 解开并通过结构/清单验证”，不证明发件人。到期、一次性、不可复制都不是离线密码学事实；P0 不执行时间策略，不提供撤销/一次性销毁。CTK1 清单只供 CTZIP 核对一致，WinRAR 不会验证它。

### 3.4 `key-unlock` 行为

1. 检查 `--reveal` 与 `--verify-only` 互斥、`-i`/`--vault` 必填；检查文件是普通文件并对密文长度做上限预筛。
2. `A2Inspect` 必须先确认 version=3、suite=4、transform=0、payload_kind=1；否则 exit 4，不进入 CTK1 解析。
3. `OpenVaultFile` 用与原生相同的口令文件/终端规则解锁 Vault；错口令/错 Vault exit 3（`ErrAuthentication`）。
4. `A2Open` 解开并验证 A2-S Footer/EOF；然后严格解析 CTK1。错误/恶意 CTK1 为 exit 4；不打印 raw payload 或 key。
5. 若提供 `--portable`：先做 `validatePortableZIPLayout` 的字节级布局复核（本地头名称/flags/method/AES extra 对中央目录、data descriptor 的 CRC/大小、中央目录连续且无间隙、EOCD/ZIP64 EOCD/locator 偏移与计数、EOCD 后无尾随字节）；再只读打开 ZIP，核对中央目录成员数/顺序、规范化名称/类型，每项大小/内容 SHA-256；普通文件还必须满足 AES-256 AE-2 + AE vendor + deflate + version-needed≥51，目录必须未加密 Store。错误密码/HMAC 校验失败 exit 3；清单不一致（改名、增删、声明大小不符、文件哈希不符等）exit 6；布局不一致/不支持/混合/降级 profile exit 4。**不落盘、不解压到目标、不执行内容**。这是 CTZIP 自身的布局一致性检查，不是签名或 WinRAR 侧验证。
6. `--verify-only` 仅打印验证摘要；默认不打印 key，只打印 export_id/创建时间/entries/total；只有显式 `--reveal` 才在 **stdout** 输出恰好 64 位小写 hex key + 换行（若同时给 `--portable`，先完成清单核对再输出）。不自动写剪贴板、不写日志/旁置文件。

## 4. 验证与互操作证据

环境：Windows/amd64，Go 1.27.5（`..\_go-toolchain\go\bin\go.exe`），离线命令 `GOFLAGS=-mod=vendor GOPROXY=off`；缓存使用 `_gopath-ctzip` / `_gomodcache-ctzip` / `_gocache-ctzip`（未删除）。

### 4.1 Go 测试 / vet

| 命令 | 结果 |
|---|---|
| `go test -mod=vendor -count=1 ./...` | **exit 0**（复核修复后最终运行）；`argoseal` 15.039s、`cmd/argoseal` 3.519s、`cmd/ctzip` 2.876s、`internal/cantong` 10.346s、`internal/privatefs` 0.028s 均 ok；其余无测试包 |
| `go test -mod=vendor -count=1 -v ./internal/cantong` | **exit 0；15 个顶层 PASS，129 个 PASS 事件（含子测试），0 `--- FAIL:`**；与旧原型计数一致 |
| `go test -mod=vendor -count=1 -v ./cmd/ctzip` | **exit 0；8 个顶层 PASS，18 个 PASS 事件，0 FAIL** |
| `go vet -mod=vendor ./...` | **exit 0** |

新增 `cmd/ctzip` 顶层测试：

- `TestNativePackUnpackExtractCompatibility`：ctzip pack → 旧 `cantong` CLI unpack、ctzip unpack、ctzip native extract 均还原；旧 cantong pack → ctzip extract 还原；错 Vault 口令 exit 3；无 staging。
- `TestPortableBridgeRoundTripKeyAndManifest`：目录导出、`key-unlock` 默认/`--verify-only`/`--reveal`、错 Vault 3、reveal 与 verify-only 冲突失败、密文/CTK1 篡改、改名导致清单 exit 6、加密 ZIP 无密码/错密码 exit 3、用 ZIP 独立标准库核对 method 99/AES extra AE-2/strength3/version-needed≥51、直接 A2Open 检查 CTK1 固定偏移/manifest SHA/key；`-i .ctar` 导出及再次核对；两次导出 Bridge Key 不同；无 staging 残留。
- `TestExtractFormatDetectionSafetyAndNoCommit`：自建 tar/zip 往返；恶意 `../` tar 与 zip 均 exit 6 且不写出 staging 外；已存在目标 exit 6 且内容不变；原生 `.ctar` 改名 `.zip` 被后缀/结构冲突拒绝（exit 4）。
- `TestExtractPublicInteropFixtures`：下述夹具矩阵 + 缺失/错误密码、ZipCrypto。
- `TestGenericTarPaddingAndZipUnicodePathExtra`：合法 10240 记录边界零填充成功，多一整块零或非零垃圾 exit 4；有效 CRC 的 0x7075 使用替换 UTF-8 名，CRC 错 exit 4；无 extra 的非 UTF-8 raw name 仍拒绝。
- `TestSevenZipCRCAndWrongPasswordRejected`：plain Store 7z 正例；Store 内容位翻转但长度/解压均正常（仅 CRC 能发现）必须 exit 4；AES-256+Store 错密码产生等长乱码必须 exit 3；同归档正确密码成功；再对 AES+Store 密文做位翻转，非零失败、全部无目标/staging。使用独立复核生成的 `testdata/review/*.7z`。
- `TestExtractRejectsMixedEncryptedPlainZIP`：用 yeka 写一个含 1 个 AES 普通文件 + 1 个明文普通文件的混合 ZIP，带正确密码仍 exit 4，且不创建目标/staging。
- `TestZIPWrongPasswordDiagnosticAndPortableLayoutTamper`：AES ZIP 错密码 exit 3 且文本明确为 ZIP/WinZip AES，不再出现 Vault 文案；仅改本地头名（中央目录与密文不动）与 EOCD 后追加字节，`key-unlock --portable --reveal` 均 exit 4、无关 key 输出/泄露。

`cmd/ctzip/testdata/interop/` 保存了 fixture agent 提供的公共小夹具副本（公开、一次性密码；只用于测试，不能复用）。预期文件 SHA 清单来自 `cantong-cipher/design/ctzip-interop-fixtures/expected/manifest.json`。`cmd/ctzip/testdata/review/` 额外保存独立复核 probe 用 7-Zip 21.07 生成的 5 个公共小文件（`stored.7z`、`crc-invalid.7z`、`aes-copy.7z` 及两个期望明文），用于 H-1 固定回归。

### 4.2 夹具互操作（均通过当前 `go test`）

| 夹具 | 加密 | 结果 |
|---|---|---|
| `plain_pax.tar` | 无 | exit 0；9 文件、9 目录；含合法 10240 记录块尾零 |
| `plain_deflate.zip` | 无 | exit 0；9 文件、9 目录 |
| `plain_lzma2.7z` | 无 | exit 0；9 文件、9 目录 |
| `bcj_lzma2.7z` | 无（BCJ+LZMA2） | exit 0；9 文件、9 目录 |
| `aes256_lzma2_data_only.7z` | 7z AES-256 数据，头明文 | 正确密码 exit 0；缺/错密码 exit 3，无目标 |
| `aes256_lzma2_header_encrypted.7z` | 7z AES-256，加密头 | 正确密码 exit 0；缺/错密码 exit 3，无目标 |
| `aes256_ae2_7zip.zip` | WinZip AES-256（7zip 生成） | 正确密码 exit 0；缺/错密码 exit 3，无目标 |
| `aes256_winrar.zip` | WinRAR 6.00 CLI 生成；GBK raw + 0x7075 | 正确密码 exit 0；9 文件、9 目录，`docs/说明.txt` 正确；缺/错密码 exit 3 |
| `plain_rar5.rar` | 无 | exit 0；9 文件、9 目录；文件先于显式目录的条目顺序被正确处理 |
| `aes256_rar5_header_encrypted.rar` | RAR5 AES-256，加密头 | 正确密码 exit 0；缺/错密码 exit 3，无目标 |
| `zipcrypto_legacy_7zip.zip` | ZipCrypto | 明确 exit 4（不支持），不产出 |

对所有成功夹具逐文件核对上述 9 个 SHA-256 及目录集合，并确认父目录无 `ctzip-partial`/`ctzip-source` 残留。`aes256_winrar.zip` 是夹具 agent 用 WinRAR 6.00 CLI 生成的输入样本，**不等于**用 WinRAR 打开本实现的输出。

### 4.3 独立工具验证本实现写出的 AES ZIP

用最终 Windows 二进制、fixture 的公共 payload（9 文件/9 目录/2315 B）和一次性 Vault 导出 `bridge.portable.zip`：

- **7-Zip 21.07** `7z x -p<fixture Bridge Key> ...`：exit 0，`Everything is Ok`；Folders 9、Files 9、Size 2315；解出树逐文件 SHA-256 与源一致。
- **纯 Python WinZip AES 校验器**（夹具仓库 `verify_fixtures.py` 的 stdlib-only PBKDF2/HMAC/CTR/deflate 实现；**本机未安装 pyzipper，未把 pyzipper 写成已测**）：`zip_classify` = `aes256_ae2`；9 个成员 AE 版本均为 2、strength 均为 3、实际方法均为 8；每个成员密码验证、HMAC-SHA1-80、大小/SHA-256 均匹配。
- 没有执行 WinRAR 打开本实现的输出；未声称 WinRAR 实测通过。`7zz` 也未使用，使用的是 `C:\Program Files\7-Zip\7z.exe`（21.07）。

### 4.4 单次计时（不是性能承诺）

同一最终 Windows 二进制，fixture payload（9 文件/9 目录/2315 B），`fast` Vault，单次墙钟：

| 操作 | 退出 | 墙钟 | 产物大小 |
|---|---:|---:|---:|
| `ctzip pack --profile fast` | 0 | 24 ms | `native.ctar` 2582 B |
| `ctzip unpack` | 0 | 100 ms | — |
| `ctzip export-portable`（目录） | 0 | 37 ms | ZIP 3477 B；CTK1 2603 B |
| `ctzip key-unlock --verify-only --portable` | 0 | 96 ms | — |
| `ctzip extract` 便携 AES ZIP（有密码） | 0 | 21 ms | 9 文件/9 目录 |

语料很小，计时受进程启动与实时负载影响；不是吞吐、内存或跨机基准。未测大文件、海量小文件、RSS/临时磁盘峰值。

### 4.5 独立复核问题修复回归（2026-12-26 补丁）

复核方针对旧二进制提出的问题及当前结果（均用最终 Windows 二进制复核，并已加入自动测试）：

| 编号 | 复核发现 | 修复/当前行为 | 回归证据 |
|---|---|---|---|
| **H-1** | 7z 库不验 CRC、Close 错误被丢：Store 位翻转与 AES+Copy 错口令可 exit 0 提交乱码 | 每个普通 7z 成员实际读出字节独立 CRC32 对比 `zf.CRC32`；目录 CRC 必须 0；Read/Close 错误都检查；失败无目标/staging | 复核 `_work/sevenz-crc/crc-invalid.7z` → exit **4**、无目标；`_work/sevenz-aes-copy/aes-copy.7z` + wrong.txt → exit **3**、无目标；correct.txt → exit 0 内容正确；AES+Copy 密文位翻转非零、无目标。`TestSevenZipCRCAndWrongPasswordRejected` |
| **M-1** | 通用 extract 接受 AES 与明文普通文件混合 ZIP，注入明文被一并提交 | yeka 分支写 staging 之前计数：加密普通文件 >0 且明文普通文件 >0 → exit 4；目录不计入普通文件；全明文/全加密分别仍成功 | 复核 `_work/zip/mixed-injected.portable.zip`（9 加密 + 1 注入明文）→ exit **4**、无目标；`TestExtractRejectsMixedEncryptedPlainZIP`；原有全明文/全加密/便携 ZIP 正例仍通过 |
| **L-2** | ZIP 错口令/HMAC 失败被映射为“Vault 口令错误…” | `zipReadError` 的认证分支直接返回 ctzip `cliError`（exit 3），文本为 `ZIP 条目 …（WinZip AES 口令错误或 HMAC-SHA1-80 认证失败）` | `TestZIPWrongPasswordDiagnosticAndPortableLayoutTamper` 断言包含 ZIP/WinZip AES 且不含 Vault 文案；复核错误口令路径 exit 3 |
| **L-1** | `verify-only --portable` 只看中央目录；仅本地头改名/尾随字节仍 exit 0 | 新增 `validatePortableZIPLayout`：本地/中央名称/flags/method/AES extra 对比、data descriptor CRC/大小、中央目录连续性、EOCD/ZIP64 计数与偏移、精确文件结尾（拒绝尾随）；通过后才验密码/成员哈希；`--verify-only` 文案改为明确列出 layout valid | 复核 `local-name-mismatch.portable.zip` → exit **4**；`trailing.portable.zip` → exit **4**；正常 bridge ZIP → exit 0 且文案为 `local/central/EOCD layout valid and encrypted members match manifest`；`TestZIPWrongPasswordDiagnosticAndPortableLayoutTamper` |
| **M-2** | 7z 无字典/内存/CPU 上限 | `bodgit/sevenzip v1.6.5` 未提供 DictCap/MaxDictionarySize/NumCycles 配置；未新增伪造开关或保守超时；文档明确“不承诺抗恶意 7z”，仅 `--max-output` 限制实际写入并防提交 | 见 §2.2/§2.3/§7；没有把 7z 描述成资源隔离后端 |
| **M-3** | yeka 在默认 `DeferAuth=false` 下先整成员缓冲再验 HMAC，内存占用高 | 保持先验签后释放（不打开 DeferAuth），未加独立的成员缓冲硬上限；文档明确缓冲与 `CompressedSize64` 同阶、不是内存安全的解压沙箱；`--max-output` 不等同于该缓冲上限 | 见 §7 第 6 条；可读取性/回归不因此改变 |

复核用的原始 `review-scripts/_work` 未被修改；上表只运行最终二进制读取这些工件，结果输出到临时目录。`testdata/review` 是复盘时复制的公共副本。`go test -mod=vendor -count=1 ./...`（exit 0）与 `go vet`（exit 0）在补丁后重新执行。布局校验的 ZIP64 EOCD 分支已实现，但本次没有用 >65,535 个成员或 >4 GiB 成员实际触发该分支。

## 5. 依赖、版本与许可

`go.mod` 的 `go 1.25.0` 指令不变；工具链是 Go 1.27.5。`go mod tidy` / `go mod vendor` 后新增/更新的模块都固定在 `go.mod`/`go.sum`，`vendor/` 包含对应源码和 LICENSE 文件。

| 模块 | 版本 | 许可 | 用途/备注 |
|---|---|---|---|
| `github.com/yeka/zip` | `v0.0.0-20231116150916-03d6312748a9` + 本地 fork | MIT（Copyright Alex Mullins；yeka fork） | AES ZIP 读写；`third_party/yeka-zip` 同时保留 LICENSE；修补 AES 条目的 version-needed=51（含 AES+ZIP64） |
| `github.com/bodgit/sevenzip` | 1.6.5 | BSD-3-Clause | 只读 7z，密码/加密头/多方法 |
| `github.com/nwaples/rardecode/v2` | 2.4.6 | BSD-2-Clause | 只读 RAR4/RAR5，密码/加密头；`MaxDictionarySize(32 MiB)` |
| `github.com/ulikunitz/xz` | 0.5.18（原有） | BSD-3-Clause 风格 | 原 CTP1 xz/LZMA2，不变 |
| `github.com/klauspost/compress` | 1.17.9 → **1.19.0** | BSD-3-Clause | 由 sevenzip 依赖的版本约束上调；原测试通过 |
| `golang.org/x/crypto` | 0.32.0 → **0.46.0** | BSD-3-Clause | 同上 |
| `golang.org/x/sys` / `golang.org/x/text` | 0.29.0/0.21.0 → **0.40.0/0.40.0** | BSD-3-Clause | 同上；text 的 NFC/case folding 继续用于名称规则 |
| `filippo.io/mlkem768` | 原固定版本（`v0.0.0-20260214141301-2e7bebc7d88d`） | 沿用仓库现有许可 | A2-S X-Wing；未改代码 |

sevenzip 的间接依赖（均已在 vendor，许可文本随包）：`andybalholm/brotli v1.2.2`（MIT 风格）、`bodgit/plumbing v1.3.0`（BSD-3）、`bodgit/windows v1.0.1`（BSD-3）、`hashicorp/golang-lru/v2 v2.0.7`（MPL-2.0，文件级 copyleft 需保留 LICENSE/源代码）、`pierrec/lz4/v4 v4.1.27`（BSD-3）、`spf13/afero v1.15.0`（Apache-2.0）、`stangelandcl/ppmd v0.1.1`（MIT）、`go4.org`（Apache-2.0，pseudo-version `v0.0.0-20260112195520-a5071408f32f`）。这些是纯 Go 解析器/压缩库，不引入 CGO 或外部进程。许可证合规（尤其 MPL/Apache NOTICE 与商业分发）仍需发布前复核。

## 6. 二进制、校验和与构建矩阵

全部由 `go1.27.5`、`CGO_ENABLED=0`、`GOFLAGS=-mod=vendor`、`GOPROXY=off`、`-trimpath -ldflags "-s -w"` 在 `argoseal/` 构建。Windows 目标实际运行了测试/冒烟；四个 Linux 目标仅交叉编译并检查 ELF/`go version -m`，未在 Linux/UOS 上执行。

| GOOS/GOARCH | 文件名（`cantong-cipher/bin/`） | 字节数 | SHA-256 |
|---|---|---:|---|
| windows/amd64 | `ctzip-windows-amd64.exe` | 8,110,080 | `fb83493b2f9c366c12ad35e0953d951b835278d38a36fefb89100268b89cd994` |
| linux/amd64 | `ctzip-linux-amd64` | 7,848,096 | `a6aa23482ef27bc37ca7ffc3ab97f5db3ee2efb29b2d89efc36fe0f8512a6de3` |
| linux/arm64 | `ctzip-linux-arm64` | 7,209,120 | `ee71e8d2c77366014048b4f03e31050c8c4ce8cd60d567e4c7890caf57605474` |
| linux/loong64 | `ctzip-linux-loong64` | 7,733,408 | `46f8e4be49ea0c295f25e333b413ea31c5fe3c1f3d73589900939ee2aa0526a7` |
| linux/mips64le | `ctzip-linux-mips64le` | 8,716,448 | `51b06ac01c094ef12edb8279ecaae7ddd59867eb9b8d32c62adffa5ecda8f9c4` |

- `cantong-cipher/bin/SHA256SUMS-ctzip.txt` 记录上述五行（`sha256  lowercase-filename`）。
- Windows 产物头为 `4d 5a`（PE），四个 Linux 产物为 `7f 45 4c 46`（ELF）；`go version -m` 显示 `go1.27.5`、`path argoseal/cmd/ctzip`、`-trimpath=true`、`CGO_ENABLED=0`，以及 sevenzip v1.6.5、rardecode/v2 v2.4.6、yeka/zip 伪版本。
- 用旧 `SHA256SUMS-cantong.txt` 重新核对既有 5 个 `cantong-*` 文件，全部未变；旧 `bin/SHA256SUMS-cantong.txt` 未修改。
- UOS 声明边界：amd64/arm64 是首选目标，loong64/mips64le 是条件目标；本次只有交叉编译成功，**不能**把交叉编译写成真机通过。SW64 无上游 Go 目标，未构建。

构建命令示例：

```powershell
$env:GOFLAGS='-mod=vendor'; $env:GOPROXY='off'; $env:CGO_ENABLED='0'
go build -trimpath -ldflags '-s -w' -o ..\cantong-cipher\bin\ctzip-windows-amd64.exe .\cmd\ctzip
$env:GOOS='linux'; $env:GOARCH='arm64'
go build -trimpath -ldflags '-s -w' -o ..\cantong-cipher\bin\ctzip-linux-arm64 .\cmd\ctzip
```

## 7. 安全边界、已知限制与未完成项

1. **便携桥是降级**：Bridge Key 到手后，内容只由标准 WinZip AES-256 AE-2 + 口令保护；不是 A2-S/X-Wing 保护。AE-2 每文件 HMAC-SHA1-80、PBKDF2-HMAC-SHA1-1000；文件名/目录/大小/成员集合/中央目录不加密、不被 HMAC 完整绑定。80-bit 认证标签、密钥搜索上界等风险继续引用可行性报告。CTK1 只让 CTZIP 核对清单一致性，不使 WinRAR 验证清单，不证明发送者。
2. **没有发送者认证/撤销/到期强制执行**：CTK1 的 `created_unix`、`expires_unix` 仅提示；`expires_unix` 现总是 0。Bridge Key 可复制，离线无法“一次性”或回收；重新导出必须生成新 key，旧副本仍可解旧内容。
3. **明文元数据**：`.portable.zip` 的文件名/目录/大小可见；`.ctkey` 的 A2-S Header/槽/加密记录长度可见。不要把便携副本宣传为文件名保密或与原生同等安全。
4. **原生 `.ctar` 与 WinRAR**：WinRAR 不能解密原生 `.ctar`；本项目没有 WinRAR 插件、不把 `.ctar` 冒充 ZIP。未用 WinRAR 验收本实现生成的 portable ZIP；需在发布前以目标版本（建议 7.13+）真机验证，并保留本记录“未测”的诚实标签。
5. **未实现的功能**：`inspect`；`--store`/代码 0 写入；`.portable.7z` 导出与任何加密 7z 写入；RAR 创建；外部 `7zz`/`unrar` 后端（本 P0 全部为纯 Go 后端）；递归解包；多卷/SFX；修复/恢复记录；部分加密 ZIP 模式。
6. **AES ZIP 读取范围与内存**：通用 `extract` 的 yeka fork 支持 WinZip AES strength 1/2/3 和 AE-1/AE-2 读取，但写路径固定 AES-256 AE-2；ZipCrypto 明确拒绝。0x7075 只校验它自身的 raw name CRC/UTF-8。`key-unlock --portable` 已额外校验本地/中央/EOCD/trailing/layout（见 §4.5 L-1），但普通 `extract` 仍以中央目录为目录来源、不做同等布局交叉校验；写入路径仍由 CTZIP 的 tracker 校验。非 UTF-8 且没有有效 0x7075 的 ZIP 名整包拒绝，不做不可靠代码页猜测。**M-3**：在默认 `DeferAuth=false` 下，yeka 的 `bufferedAuthReader` 会先将整个成员的解密后压缩数据缓存在内存，验证 HMAC 后才释放；内存占用与单成员 `CompressedSize64`（含 AES salt/pwv/tag）同阶，受输入归档大小影响，**没有独立的成员缓冲硬上限**；`--max-output` 限制的是最终内容总量，不等价于此缓冲上限。P0 为保持先验签后释放而不启用 DeferAuth；不要把 AES ZIP 解压当作抗大成员内存 DoS 的沙箱。
7. **7z/RAR 解析面（M-2）**：`bodgit/sevenzip v1.6.5` 未暴露字典、内存、KDF iterations 或 CPU 上限配置，CTZIP P0 也没有另设保守 CPU/墙钟超时；`NumCyclesPower`、大字典与 solid 流可导致 KDF/解码消耗不受本适配层硬限制。CRC32 复核修复了“无错口令下损坏内容被提交”，但 7z 没有 MAC，CRC 失败无法可靠区分错口令与损坏（带密码时统一 exit 3、无密码时 exit 4）；`--max-output` 只限制实际写入内容并防提交，不防 7z 解码器分配/CPU 消耗，因此**不承诺抗恶意 7z**。RAR 字典上限 32 MiB，但 CPU/KDF 仍受库实现约束且未单独设总超时；RAR 非法名/链接/重解析/加密变体没有做过独立模糊测试。纯 Go 不等于不存在 CVE；发布前需 CVE 跟踪/fuzz/许可复核。
8. **tar/ZIP/7z/RAR 的限额语义不同**：tar 数 tar 流字节，zip/7z/rar 数实际写入内容字节；`--max-output` 不限制压缩包自身字节数/CPU/内存。RAR 的 `UnKnownSize` 读至 EOF，仍受总输出计数。tar 的 10240 记录尾零容差只用于独立 tar，不用于 A2-S 内 CTP1 的严格尾部。
9. **staging 非掉电事务**：正常错误路径清理、成功前绝不提交；不保证断电/强制终止后无 staging 残留，不 fsync 整棵输出树/父目录。两个便携产物的回滚也不是掉电持久事务。
10. **凭证/内存**：Bridge Key 只在内存与 `.ctkey` 密文；但 Go 的字符串/切片复制、GC、OS 交换/转储不保证可靠擦除；`--reveal` 写 stdout 后仍可能被终端/重定向持久化。默认不写剪贴板/旁置文件。A2-S 自身“未外部审计、Vault 单点、无静态前向保密、长度侧信道”等边界不变。
11. **测试缺口**：Linux/UOS 实机、WinRAR 真机、真实终端交互口令提示（新增路径未测伪终端）、并发攻击/磁盘满、掉电、超大/海量文件、7z/RAR 恶意构造与 fuzz、性能/RSS 统计、独立安全审计均未完成。**不得把本 P0 记录写成“全格式全加密兼容”“WinRAR 已实测”“已审计”。**
