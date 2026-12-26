# CTZIP 文献透镜（CTZIP Lens）

状态：已实现，CLI 版本 `ctzip 0.5.0-lens`（2026-12-26）。仅本地原型；未经外部安全审计，未在 UOS 真机验证。

## 1. 动机与准确边界

`.ctar` 中常常只有一批纯文本文档（论文、笔记、说明、清单）。用户希望“输入密钥读文本”，而不是先把整个归档解压到磁盘再检索。`ctzip lens` 因此提供只读的文本检索/列举/查看模式：

```text
archive -> A2-S 解密（A2Open）-> CTP1 -> xz（SingleStream）-> tar（内存）
        -> 文本识别/解码/匹配 -> 结果先保存在内存 -> 全档验证成功后写 stdout
```

必须准确理解“不落盘”：

- **ctzip lens 不把归档成员、解压结果或临时副本写入磁盘**：没有提取目录、没有 staging/临时文件、没有 `-o` 参数，不调用外部 `tar`/`xz`/shell。
- **但解密与解压仍然完整发生**：A2-S 的每个记录都要做 AEAD 认证后才会把明文交给下游；xz/LZMA2 解压和 tar 解析都在内存中进行。它不是“不解密即可搜索”，也没有任何加密降级。
- 全档验证之前不输出任何命中或原文：tar 结束标记、xz 流结束（CRC64 + SingleStream）以及 A2 Footer/计数/长度/EOF、全部限额都要验证成功。
- 明文会存在于进程内存（命中行、`--list` 名称、`--show` 整份所选文本）；操作系统换页、休眠、内存转储、调试器等不在本程序控制之内。若用户把 stdout 重定向到文件，那是调用者的行为。
- 每次调用都读取并验证整个归档；没有索引，也没有随机访问。

## 2. 用法

```text
ctzip lens ARCHIVE --vault VAULT --passphrase-file FILE [MODE] [OPTIONS]
ctzip lens -i ARCHIVE --vault VAULT [--passphrase-file FILE] [MODE] [OPTIONS]
```

- `ARCHIVE` 用位置参数或 `-i ARCHIVE` 指定，二者不能同时用；`--` 之后只解析位置参数（例如 GUI 使用 `lens --vault=… --passphrase-file=… --query=… -- ARCHIVE`）。
- `--vault` 必填。`--passphrase-file FILE` 给出 Vault 口令文件；省略时沿用现有 helper 的终端无回显交互口令，重定向的 stdin 不会当作口令。非交互路径必须给文件。
- 不使用 `-o`。成功结果只写 stdout，诊断/截断提示只写 stderr；不输出 ANSI 颜色。
- 模式必须且只能选一个，缺失或冲突是用法错误（exit 2）：

| 模式 | 行为 |
|---|---|
| `--query TEXT` | 全文检索。默认 Unicode 大小写不敏感普通子串；同一行匹配多次只输出一次。每条命中一行：`path:line: text`。 |
| `--list` | 列出文本普通文件，每行 `path<TAB>size`，`size` 是成员原始字节数；不输出原文。 |
| `--show PATH` | 只输出该文本成员解码后的完整 UTF-8 内容（成功时 stdout 只有该成员）。未找到、目标不是文本或二进制：exit 4，stdout 为空。 |

模式选项：

| 选项 | 默认 | 说明 |
|---|---|---|
| `--regex` | 关 | 仅 `--query`。按 Go RE2 解释 `TEXT`（不支持回溯引用、look-around 等 PCRE 扩展）。编译失败 exit 2。 |
| `--case-sensitive` | 关 | 仅 `--query`。普通子串和 `--regex` 都区分大小写。 |
| `--json` | 关 | 只输出一个 JSON 对象（字段见下）；不输出 ANSI，不发截断提示到 stderr。 |
| `--extensions LIST` / `--ext LIST` | 见下 | 覆盖默认文本扩展名集合，逗号分隔，如 `.txt,.md` 或 `txt,md`。两个拼写是同一选项，不能同时给；不能与 `--all-text` 同用。 |
| `--all-text` | 关 | 取消扩展名过滤，尝试所有普通文件；仍执行解码/二进制判断。 |
| `--encoding auto\|utf-8\|gb18030` | `auto` | 见“编码”。 |
| `--max-hits N` | `1000` | 仅 `--query`。`0` 表示不限制，最大 `1000000`；其他值/负数 exit 2。 |
| `--max-line-bytes SIZE` | `1MiB` | 默认/最大 `1MiB`/`64MiB`。query/list 的逐行缓冲限额，见“超长行”。 |
| `--max-show-bytes SIZE` | `8MiB` | 仅 `--show`。默认/最大 `8MiB`/`1GiB`；同时限制所选成员原始大小与解码后 UTF-8 字节数。 |
| `--max-output SIZE` | `8GiB` | 与 `extract` 相同的大小语法和 `parseMaxOutput`；限 xz 解出的 **tar 字节流总量**（头、内容、填充都计入）。 |

`SIZE` 为正的字节数，可带 `K/M/G/T`（或 `KiB/MiB/...`）后缀，由现有 `cantong.ParseByteSize` 解析。选项可出现在位置参数前后；值为空的选项、重复的非重复选项、未知选项均为 exit 2。

示例（输出为示意）：

```sh
ctzip lens papers.ctar --vault me.avlt --passphrase-file pass.txt \
  --query "文献检索" --extensions .txt,.md
# docs/guide.txt:12: 文献检索是研究的基础
# notes/中文.md:3: 中文文献检索实践

ctzip lens papers.ctar --vault me.avlt --passphrase-file pass.txt --list
# docs/guide.txt	24810

ctzip lens papers.ctar --vault me.avlt --passphrase-file pass.txt \
  --show docs/guide.txt --max-show-bytes 32MiB > guide.txt

ctzip lens papers.ctar --vault me.avlt --passphrase-file pass.txt \
  --query '第[0-9]+章' --regex --case-sensitive --json
```

## 3. 文本成员、扩展名与编码

### 3.1 文本扩展名

默认集合（对归档内路径的最后后缀做 ASCII 大小写不敏感匹配）：

```text
.txt .text .md .markdown .rst .adoc .org .tex .bib .ris .nbib
.csv .tsv .json .jsonl .yaml .yml .xml .html .htm .log .ini .toml
```

- 只考虑 tar 中被现有规则接受的普通文件；目录跳过。
- `--extensions` / `--ext` 完全覆盖上述集合；每项可有可无前导点，统一转小写；拒绝空项、通配符、路径分隔符和超长项。`--all-text` 与扩展名覆盖不能同时使用。
- `--show PATH` 的目标也必须是文本候选（默认扩展名或 `--all-text`）且通过解码/二进制判断，否则一律按“未找到可读文本成员” exit 4。不会因为显式给了路径就输出二进制。
- `--list` 和 `--query` 会实际读取并检查候选成员的内容；扩展名正确但内容含二进制特征的文件静默跳过，不计入 `files`/`text_files`（query 的 `files_scanned` 仍计入这个被检查的候选）。
- 非候选成员只被流式消费以维持 tar 结构，不解码、不输出。

### 3.2 二进制判断

文本判断是扩展名 + 内容启发式，不是 MIME 嗅探或完整字符集识别。下列情况把该候选成员视为非文本并整份跳过（对 `--show` 是 exit 4）：

- 所选编码下某一行无法解码（UTF-8 非法；GB18030 解码报错、输出不是合法 UTF-8，或输出含 U+FFFD 替换符）。
- 解码后的文本含 NUL、除 TAB/CR/FF/VT 之外的 C0 控制字符、DEL（0x7F）或 C1 控制字符（U+0080–U+009F）。因此二进制中的 `\x1b` 等不会进入输出。
- 一旦文件后面才发现二进制/非法编码，该文件先前暂存的命中、截断状态和列表项全部回滚（不会留下“半个文件”的结果）。

这是尽力而为的启发式：被判定为文本不等于对它作任何真实性/恶意内容担保；`--all-text` 也不会把含 NUL 的二进制当文本。

### 3.3 编码（`--encoding`）

- `auto`（默认）：**逐行**判断。该行字节是合法 UTF-8 就按 UTF-8；否则尝试 GB18030。GB18030 的 4 字节序列也支持。UTF-8 BOM（EF BB BF）只在 UTF-8/auto 下、仅文件第一行开头去除。
- `utf-8`：整个文件必须严格是 UTF-8（允许首行 BOM）；不合法就跳过该文件，不回退 GB18030。
- `gb18030`：整个文件按 GB18030 解码；UTF-8 文件可能解成乱码或被二进制规则跳过，这是用户显式选择的结果。`auto` 下 GBK 文件按 GB18030 解码（GBK 是 GB18030 的子集）。
- 不支持任意编码：未提供 UTF-16/UTF-32、Big5、Shift_JIS、Latin-1 等的自动识别或专属模式；也不检测“实际编码”并展示。UTF-8 严格模式下 U+FFFD 是合法内容，不会被特殊拒绝。
- `auto` 的逐行回退适合以 UTF-8 为主、局部夹 GBK 的文本；同一文件若整份强制 `gb18030`，其中 UTF-8 行可能成为乱码/控制字符并导致整份被跳过。需要确定性时请显式选择与文件一致的编码。
- `--show` 与 query 使用同一逐行解码规则；输出总是合法 UTF-8，并保留原始 LF/CRLF（BOM 去除，GBK/GB18030 转为 UTF-8）。

### 3.4 行号、CR 与超长行

- 行号从 1 开始，按 **LF（0x0A）** 分隔。支持 CRLF：CRLF 行尾的 CR 不计入命中文本。单独 CR 不是行分隔符；命中输出会去掉文本中所有 CR，保证 `path:line: text` 是一条物理行。
- 空行也参与正则匹配（例如 `--regex --query '^$'`），命中输出末尾是冒号+空格后换行；普通非空子串不会命中空行。
- `--max-line-bytes` 是对 query/list 每行保留内容的字节上限。处理顺序：读取整行到 LF/EOF（超出部分照常消费但不保留）→ 去 BOM → 仅保留最多 `limit` 字节。**匹配只在这段保留前缀上进行**；超长行后部的内容既不参与匹配也不进入输出。保留前缀被截断时：
  - JSON 命中带 `"line_truncated": true`；
  - 人读输出在该行文本后追加固定标记 ` …[line truncated]`（一个空格、U+2026、`[line truncated]`）；
  - 若匹配只出现在被截掉的尾部，则没有命中；没有存储的命中时，`truncated` 不会仅因扫描过超长行而变真。
- 截断按字节发生。对于 auto/utf-8，如果截断恰好切在多字节 UTF-8 字符中间，会从尾部丢弃至多一个不完整 UTF-8 字符（最多 3 字节），避免把原本合法的 UTF-8 行误判为非法或误走 GB18030。GB18030 的多字节序列在截断边界被切开时，该行可能无法解码，从而使该候选文件按非文本整体跳过；这是已知边界行为。
- `--max-line-bytes` 对 `--show` 不生效：show 的完整内容由 `--max-show-bytes` 限制，绝不截断后冒充完整原文。
- `--max-hits` 的“截断”指命中列表截断，与上面的单行截断独立：
  - 达到上限后**继续读取、解码、扫描并验证整个归档**，只是不再保留更多命中；这样可以继续得到准确的 `files_matched`，也不会漏掉尾部 Footer 篡改。
  - 后续仍有匹配时 JSON `hits_truncated=true`、`truncated=true`；人读 query 输出在 stderr 追加一行 `ctzip: 提示: 命中数达到 --max-hits N，更多匹配未输出（已完整扫描并验证整个归档）`，stdout 仍是纯命中行。
  - `--max-hits 0` 不限制条数（仍受内存约束）；JSON 模式的截断只由字段表达，不写该 stderr 提示。
- 保留结果的驻留内存上界约为 `max-hits × (max-line-bytes + path + 固定开销)`；`--list` 需要保留每个文本成员的路径（最多 1,000,000 个 tar 条目），`--show` 最多缓冲 `max-show-bytes` 的解码内容（构造最终 stdout 缓冲时还会有同量级的内存占用）。调大这些显式上限会相应放大内存需求。逐行缓冲本身不会随行长度无限增长。

## 4. JSON 输出（`--json`）

stdout 恰好一个紧凑 JSON 对象（UTF-8，末尾换行，关闭 HTML 转义）；成功时为下列对应模式的结构之一。没有命中时 `hits` 是 `[]`，没有文本成员时 `files` 是 `[]`，不是 `null`。`archive` 是命令行传入的归档路径原文。

### `--query --json`

```json
{
  "archive": "papers.ctar",
  "mode": "query",
  "query": "文献",
  "regex": false,
  "case_sensitive": false,
  "encoding": "auto",
  "files_scanned": 120,
  "text_files": 117,
  "files_matched": 8,
  "hits": [
    {"path": "docs/guide.txt", "line": 12, "text": "文献检索是研究的基础", "line_truncated": false}
  ],
  "hits_truncated": false,
  "truncated": false
}
```

- `regex` / `case_sensitive` 是本次实际选项；`encoding` 是请求值（`auto`/`utf-8`/`gb18030`，不是检测出的编码）。
- `files_scanned`：检查过的候选普通文件数（默认扩展名或 `--all-text`），包含随后被判为二进制而跳过的候选。
- `text_files`：通过文本判断的成员数；`files_matched`：至少有一条匹配行的文本成员数（即使这些行因 `--max-hits` 未保留也计数）。
- `hits` 按归档成员顺序、再按行号顺序；每项 `path` 为校验后的归档内路径，`line` 为 LF 行号，`text` 为去 CR 后的解码文本，`line_truncated` 表示该行文本被 `--max-line-bytes` 截断。
- `truncated` = `hits_truncated` 或任意**已保留**命中 `line_truncated` 为真。

### `--list --json`

```json
{
  "archive": "papers.ctar",
  "mode": "list",
  "encoding": "auto",
  "files_scanned": 120,
  "text_files": 117,
  "files": [
    {"path": "docs/guide.txt", "size": 24810}
  ]
}
```

`files` 按归档顺序；`size` 是成员在 tar 中的原始字节数（不是压缩后大小，也不是转码后的长度）。不含原文。

### `--show --json`

```json
{
  "archive": "papers.ctar",
  "mode": "show",
  "path": "docs/guide.txt",
  "size": 24810,
  "encoding": "auto",
  "content": "……完整文本……"
}
```

`path` 是规范化后实际匹配到的归档内路径（见下）；`size` 解码后 UTF-8 字节数；`content` 是完整解码文本（去 BOM，保留原始换行风格）。空文件是合法的 `content:""`、`size:0`。

### 人读输出

- query：每条命中一行 `path:line: text`，超长行追加上述固定标记；上限截断时 stderr 有提示。
- list：每行 `path<TAB>size`。
- show：原样输出所选文本的 UTF-8 解码结果，无额外标题/换行/JSON 包装。
- 成功且未发生命中上限截断时 stderr 为空（`--help` 和交互口令提示除外）。

## 5. `--show` 的路径规范化

`PATH` 只按归档内路径处理，绝不当成宿主机文件系统路径传给 `os.Open`/`filepath`：

1. `\` 转成 `/`；
2. 做 Unicode NFC 规范化；
3. 做词法 `path.Clean`（合并 `//`、去除 `./`、尾部 `/`，并折叠词法 `..`）。

然后与通过校验的归档成员名（已是 NFC）逐字节精确匹配。因此 `./docs//guide.txt`、`docs\guide.txt`、非 NFC 的同一路径、`docs/guide.txt/` 都能匹配到 `docs/guide.txt`；`../docs/guide.txt`、`/docs/guide.txt`、`docs/missing.txt` 匹配不到（exit 4）。归档成员名本身仍必须通过下面更严格的 NFC/禁用字符/无 `..` 规则；`--show` 的规范化不会放宽成员名校验。

## 6. 安全语义与验证顺序

1. **格式限定**：先 `argoseal.A2Inspect` 只解析未认证的 A2 头；必须是 A2-S `suite=4`、`payload_kind=1`、`transform=0`、当前 A2 版本，否则 exit 4。`A2-X`、CANTONG4、普通 tar/zip/7z/RAR、随机字节都不会被回退解析。格式按结构识别而不是按后缀：真正有效的原生 `.ctar` 改名后仍能用；非原生结构即使叫 `.ctar` 也被拒绝。
2. **Vault**：`cantong.OpenVaultFile` 按现有规则读取（普通文件、≤1 MiB、口令文件 ≤1 MiB+2 字节并去掉一个行尾）；Vault/口令错误或解封失败为 exit 3。错误信息不包含归档明文；不会把口令/内容写到 stdout。
3. **A2-S**：`argoseal.A2Open` 用 Vault 解封并逐记录 AEAD 认证（每个记录的标签通过后才向 `io.Pipe` 写该记录明文），然后验证记录计数/总长度/Footer 标签/EOF 标签及 Footer 后无数据。`A2OpenOptions.MaxOutputBytes = --max-output + 10`（10 是固定 CTP1 头；饱和处理），与现有 `unpackStream` 的 opaque 上限一致；它不是解压大小限制。
4. **CTP1/解码限额**：`cantong.OpenLensStream` 复用现有 `parseCTP1Header`（固定 10 字节、魔数/版本/codec/flags/reserved 严格检查；未知 codec 不嗅探、不回退）与 `newXZReader`。xz 解码固定 `DictCap=32MiB, SingleStream=true`，所以 `--max-output` 统计的是解压后的 tar 字节；`budgetReader` 在恰好用尽后可再探测 1 字节，多出即 `ErrResourceLimit`（exit 7）。当前 `pack` 只写 codec=1（xz）；读取侧与原生 unpack 一致地支持已定义的 codec=0（raw tar）。
5. **tar 与名称**：复用原生提取器的类型规则与名称跟踪器（`LensTarEntryKind`、`LensNameTracker`）。仅普通文件（`TypeReg`/`TypeRegA`）和目录；链接、设备、FIFO、非空 Linkname、xattr、除长 `path` 外的 PAX 扩展均拒绝。名称必须 UTF-8/NFC、相对、无 `.`/`..`/空段、无反斜杠/冒号/控制字符/Windows 保留设备名、段数/长度合规；NFC 与大小写折叠后重复/冲突、隐式目录冲突按原生策略拒绝。tar 条目上限 `1,000,000`。这里不创建目录，但仍拒绝不安全的成员名，因为“不写盘”不是放宽归档策略的理由。
6. **全消费与结束验证**：非目标内容用限额内的 `io.CopyN` 消费；文本文件按声明大小读完并核对字节数，短于声明为格式错误。`tar.Reader` 到达结束标记后调用 `stream.Finish()`：xz 必须正常到达流尾（CRC64）且 SingleStream 下认证明文恰好在 xz 流尾结束；raw tar 必须无任何尾随字节（连额外零填充也拒绝，和原生 unpack 一致）。最后等待 `A2Open` goroutine 返回 nil，才认为 Footer/EOF 全部通过。
7. **统一输出门**：命中/列表/文本全部先保存在内存；只有上述全部成功且所有限额通过后，`lensWriteOutput` 才构造并一次写入 stdout。任何失败（含末尾字节被翻转的 Footer tag、中间记录 tag、xz/tar 错误、限额、策略拒绝）stdout 必为空，错误只走 stderr。错误优先级沿用原生 unpack：A2 认证失败优先于内层 xz/tar 症状；tar 名称/类型策略拒绝与本地 CLI 错误优先于非认证的解码器错误；否则 `A2Open` 错误优先。早期失败时**不关闭管道读端**，而是排空必要数据让 `A2Open` 走正常 Footer 校验路径，以便正确报告认证失败。
8. **上限与结果**：`--max-hits` 截断只影响结果保留，不提前结束读取；`--max-output` 超限、`--max-show-bytes` 超限等返回 exit 7 且无 stdout；`--show` 目标不存在/非文本/二进制返回 exit 4 且无 stdout。所有结果缓冲均在内存；没有临时结果文件。

本实现没有对时序/内存侧信道、进程内存转储、管理员级恶意软件、交换分区/休眠文件做安全声明；也没有改变 A2/CTP1/xz/tar 的加密或压缩格式。

## 7. 退出码

| 退出码 | 情形（lens） |
|---|---|
| 0 | 成功；query 没有命中、list 为空、show 输出空文本文件也是成功 |
| 2 | 用法：缺模式/多模式、坏正则、非法选项值/组合、缺 `--vault`、空值、少/多 ARCHIVE 等 |
| 3 | 认证：Vault 口令错误、A2 记录/Footer tag 被篡改、解封失败 |
| 4 | 格式/不支持/找不到：非原生 `.ctar`、A2-X、CTP1/xz/tar 结构损坏或尾随数据、`--show` 未找到或目标非文本/二进制 |
| 5 | I/O：归档/Vault/口令文件不存在或不可读、stdout 写失败 |
| 6 | 策略：不安全 tar 名称/类型、重复/大小写折叠冲突等（即使没有写盘） |
| 7 | 限额：`--max-output`、`--max-show-bytes`、条目数、名称/行限制等超过上限 |
| 8 | 内部错误 |

## 8. 测试与结果（2026-12-26）

环境：Windows amd64，Go `1.27.5`；`GOPATH/GOMODCACHE/GOCACHE` 使用工作区下的 `_gopath-lens`/`_gomodcache-lens`/`_gocache-lens`，`GOFLAGS=-mod=vendor`。运行：

```text
go test ./cmd/ctzip -run '^TestLens' -count=1 -v   -> PASS（10 个 TestLens*；约 8 秒）
go test ./cmd/ctzip ./internal/cantong -count=1    -> ok（包含既有 ctzip/GUI 逻辑测试与 cantong 测试）
go test ./... -count=1                             -> ok（argoseal、cmd/argoseal、cmd/ctzip、internal/cantong、internal/privatefs）
go vet ./cmd/ctzip                                 -> 通过
```

`cmd/ctzip/lens_test.go` 覆盖：

- `TestLensListEncodingsExtensionsAndJSON`：多文件临时 Vault/recipient/`pack` 归档；默认 `--list` 与 JSON 的路径/大小/计数；UTF-8 严格模式；GB18030 模式；`--all-text`；`--extensions`/`--ext` 覆盖与大小写；`--` 位置参数分隔；二进制 `fake.txt`/`binary.dat` 被跳过且列表不泄露原文。
- `TestLensQueryModesFiltersAndEncodings`：默认忽略大小写、`--case-sensitive`、`--regex`、坏正则、同一行多次匹配只输出一次、空行 `^$`、无命中、JSON 空 `hits:[]`、中文 UTF-8、GBK/GB18030、逐行 auto 混合编码、UTF-8 BOM、CRLF 去 CR。
- `TestLensMaxHitsStillValidatesWholeArchive`：`--max-hits` 1/2/3/0；截断后仍扫描全档（`files_scanned/text_files/files_matched` 保持完整计数）；人读 stderr 截断提示；JSON `hits_truncated`/`truncated`。
- `TestLensGB18030FourByteAndInvalidSequences`：GB18030 四字节序列；非法序列按非文本跳过；显式 `utf-8` 不回退 GB18030。
- `TestLensLongLineLimitAndOutputBudget`：`--max-line-bytes 16` 的命中/截断标记/JSON 字段；只匹配保留前缀（超出前缀的 TAIL 不命中）；`--max-hits` 与行截断组合；多个模式在 `--max-output 4K` 下 exit 7 且 stdout 为空、错误不改变工作目录中任何文件；`--max-output 1M` 成功。
- `TestLensUTF8TruncationKeepsRuneBoundary`：长 UTF-8 行在汉字中间被截断时丢弃不完整尾字节、auto/utf-8 仍可匹配并报 `line_truncated`。
- `TestLensShowTargetsEncodingsAndJSON`：英文/中文 UTF-8、GBK、混合、带 BOM、空文件的 `--show` 输出；CRLF 保留；JSON 字段；路径规范化（`./`、`//`、反斜杠、尾部 `/`、NFD→NFC）；未找到/非文本/二进制/绝对路径/`..` 的 exit 4；`--all-text`；`--max-show-bytes` 的原始与解码上限；运行前后工作目录路径和文件哈希完全一致（无提取目录、归档/源文件未变）。
- `TestLensAuthenticationFailuresProduceNoStdout`：翻转 Footer 最后一个字节、Footer tag 区、中间记录、Footer 前记录，各跑 query / `--max-hits 1` / query JSON / list / show / show JSON，全部 exit 3 且 stdout 为空、stderr 无明文；各自截短归档也失败且 stdout 为空；A2 后面追加字节被拒绝；原归档字节不变。
- `TestLensErrorsUsageCredentialsAndFormats`：缺模式/模式冲突/空 query/仅 query 选项误用/非法编码/越界 max-hits/max-line/max-show/max-output/坏扩展名/未知选项/多次指定归档等 exit 2 且 stdout 为空；`lens --help`、`help lens`、`--version`=`ctzip 0.5.0-lens`；缺归档/缺 Vault exit 5；错口令与另一 Vault exit 3；非 ctar 随机字节/普通 tar exit 4；将有效 ctar 改名 `.zip` 仍按结构识别成功。
- `TestLensTarRulesRejectUnsafeNamesAndTrailingData`：直接构造 CTP1 raw-tar 流，验证 codec=0 正常读取、`../`/嵌套 `../`/绝对路径/反斜杠/冒号/符号链接/硬链接/重复名/大小写折叠冲突/文件当目录/PAX xattr 被拒绝（策略或格式分类）、tar 尾随零被拒绝、raw-tar 的 `--max-output` 限额、短 CTP1 头与截断 tar 为格式错误。

说明：`go mod vendor` 为 `golang.org/x/text/encoding/simplifiedchinese` 及其 `language`/`runes`/`transform`/`internal/utf8internal` 等依赖新增了 vendor 文件；没有改变既有包的 API 或 A2/CTP1/格式行为。

## 9. 限制与非目标

- 仅原生 A2-S（suite=4）+ CTP1 的 `.ctar`；不支持 A2-X、旧 CANTONG4、标准 ZIP/7z/RAR、`--password-file` 类非 Vault 口令，也不降级加密。
- 每次全档流式解密/解 xz/tar；大归档速度由 Argon2id 解封与 xz 解压决定（固实流，不可只解某个块）。没有持久索引、没有随机访问、没有增量缓存；每次 query/list/show 都会扫描整份归档。
- 没有上下文行、文件内排名、模糊匹配、布尔查询或结果摘要；`--regex` 是单条 Go RE2；大小写不敏感用 Unicode case folding（不是特定语言区域的排序/大小写规则）。
- 文本支持面仅 `auto`/`utf-8`/`gb18030`（含 GBK）；没有任意编码识别；二进制判断是启发式；行按 LF 计；GB18030 多字节在截断边界可能使该文件被视为非文本。
- 结果驻留内存：命中数量×行上限、全部文本路径、show 全文都占内存；极端参数可能耗尽内存（OOM 不在退出码表内）。`--max-line-bytes` 上限 64MiB、`--max-show-bytes` 上限 1GiB、`--max-hits` 上限 1,000,000；`--max-output` 沿用 extract 语法/上限。
- `--show` 完整文本缓冲在内存后才输出，但受 `--max-show-bytes` 限制；它不是大文件阅读器。`--list` 需要检查每个候选内容以判断文本，不是只看目录。
- 仅 Windows/Go 测试环境验证；未在 UOS 真机验证；未经独立安全审计。原生桌面已提供“文献检索 / Literature Lens”第 5 页签，字段与限制见 [LENS-GUI.md](LENS-GUI.md)。本文档描述 CLI 与后端语义。GUI 只保留前 4 MiB 显示文本，CLI/后端仍会先在内存中形成完整结果；GUI 不提供完整结果的聚合内存硬上限。

## 10. 实现位置

- `argoseal/cmd/ctzip/lens.go`：lens 参数/模式/限额解析、A2Open 内存管道、tar 扫描、文本解码与匹配、JSON/人读输出。
- `argoseal/cmd/ctzip/lens_test.go`：上述 10 个测试。
- `argoseal/internal/cantong/lens_stream.go`：只读辅助导出（复用 CTP1/xz/budget/tar 类型/名称跟踪器的实现）。
- `argoseal/cmd/ctzip/main.go`：版本常量 `0.5.0-lens`、`lens` 分派与帮助文本；没有改 A2/format/既有解包行为。
- `argoseal/vendor/golang.org/x/text/...`：`go mod vendor` 增加的 GB18030 包及其依赖。
- 本文档 `cantong-cipher/LENS.md`。原生 GUI 改动见 `argoseal/cmd/ctzip/native_*.go` 与 [LENS-GUI.md](LENS-GUI.md)。
