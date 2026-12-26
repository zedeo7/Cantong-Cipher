# CTZIP Lens 性能实测（0.6.0-lens）

状态：已实现并实测（2026-12-26）。设计与语义见 [LENS.md](LENS.md)；本文只记录优化设计、正确性论证、可复现基准与限制。未做外部安全审计。

## 1. 结论摘要

- 新增 `--queries-file FILE`：N 个查询词在**一次** Vault/Argon2id 解封、A2-S 解密、xz 解压、tar 解析中全部匹配（普通子串用 Aho–Corasick）。归档只解一次，固定成本不随 N 重复。
- 实测（3 次中位数）：基线 10 次独立单查询共 **59.28 s**，候选一次 10 词调用 **6.61 s**（约 **9.0×**，同一次运行）；50/100 词的一次调用为 5.41 s / 6.62 s（另一轮 5.41 s / 6.54 s）。100 次独立单查询未逐一实测；按实测基线每次 5.93 s 推算约 593 s → 6.62 s（**约 90×，推算值**）。
- 逐行匹配微基准（48k 行、约 3.6 MB、混合 ASCII/中文）：单查询旧实现 27.7 ms → 新实现 10.8 ms（**2.56×**，分配 19.99 MB/152k 次 → 15 B/0 次）；10 个词旧式循环 31.3 ms → AC 16.9 ms；50/100 个词 AC 18.3–18.4 ms、0 分配。
- 端到端单查询：新快路径只省匹配部分（约几十毫秒），被约 5–6.7 s 的固定解密/解压/解码成本与主机噪声掩盖，墙钟差异不显著。**不声称端到端单查询加速倍数。**
- 正确性：单查询 `--query performance` 输出与基线逐字节相同；不设 `--max-hits` 时，多查询输出中 `performance<TAB>` 后的 105 行与基线单查询 105 行逐行相同。`TestLens*` 全部通过（含新增多词测试）。

## 2. 环境与语料

| 项 | 值 |
|---|---|
| 主机 | Windows 10 (NT 10.0.19045)，AMD Ryzen 9 5900X 12 核 / 24 逻辑处理器 |
| Go | `go1.27.5 windows/amd64`，`-mod=vendor` |
| PowerShell | Windows PowerShell 5.1.19041.6456 |
| 语料生成器 | `argoseal/cmd/ctzip/testdata/lensbench/main.go`，seed `20261226` |
| 未压缩语料 | 24 个文本文件（8 纯 ASCII、8 GBK、8 UTF-8/GBK 逐行混合），**16,778,387 字节**，**152,283 行** |
| 语料 SHA-256 | `097668615261a7482544acd4e8d2360e42903935fc641e6e6a786c109b64c933`（按排序后的 `path\0content` 串接） |
| 归档 | `ctzip pack --profile fast` → **4,498,694 字节**，SHA-256 `5AD08F73173AEE64677A7E9DC741D9ED80DA1EF30600E7313EF22E32C1CAC9C3`（每次重打包盐不同，哈希会变） |
| Vault/KDF | 基准用 `argoseal.ProfileParams("fast")` 的临时测试 Vault（与单测同路径创建）；非真实密钥 |
| 查询词 | `queries-10.txt` / `queries-50.txt` / `queries-100.txt` 为同一 100 词列表的前缀：前 20 个词按约每 73 行埋入语料，其余 80 个是不命中词 |

生成与运行（从 `argoseal` 目录）：

```sh
# 生成语料、临时 Vault/recipient/pass.txt、三个查询文件、manifest.json
go run ./cmd/ctzip/testdata/lensbench -out <WORKDIR> -mb 16
# 基线二进制：在本次优化前的 lens.go 上构建（0.5.0-lens，无 --queries-file）
# 基线源码对应 git commit 7d9f59b29eafc077074cd4affbbe88c544e6a724（tag ctzip-0.5.0-lens）；
# 当前树中的 0.6.0-lens 不含该旧实现，重新基准时可用该 commit 或 0.5.0 的已签名二进制作对照。
go build -o <WORKDIR>/ctzip-baseline.exe ./cmd/ctzip
# 候选：0.6.0-lens
go build -o <WORKDIR>/ctzip-candidate.exe ./cmd/ctzip
ctzip-candidate pack --to <WORKDIR>/me.recipient.json -o <WORKDIR>/corpus.ctar --profile fast <WORKDIR>/corpus
powershell -NoProfile -ExecutionPolicy Bypass -File cmd/ctzip/testdata/lensbench/run-bench.ps1 \
  -Baseline <WORKDIR>/ctzip-baseline.exe -Candidate <WORKDIR>/ctzip-candidate.exe -WorkDir <WORKDIR> -Runs 3 -BaselineN 10
```

`run-bench.ps1` 生成 `results.json` / `results.md`；`-Reuse` 可复用已生成的语料与归档（此时不再重写归档哈希）。脚本不写仓库、不联网；临时 Vault 口令是写死的非机密测试值。

## 3. 优化设计

### 3.1 多关键词一次扫描（`--queries-file`）

- 解析：每行一个非空查询词；LF 切行、去行尾 CR、忽略长度 0 的行、去开头 UTF-8 BOM；每行独立解码（合法 UTF-8 否则 GB18030）；文件 ≤1 MiB、最多 256 个词；重复词（含与 `--query` 相同）、空文件、NUL、非法编码、超限均为 exit 2。可以与 `--query TEXT` 合并（`--query` 排最前），不能与 `--list`/`--show` 同用。查询词文件只是输入，不会被当作归档内容或口令文件。
- 引擎：普通子串把（折叠后的）查询词插入字节级 Aho–Corasick 自动机。每行只扫描一次，输出所有命中的查询词 id；同一行同一词去重。`--case-sensitive` 直接以原词建自动机；折叠模式以 `cases.Fold()` 后的词建自动机。节点数 ≤ 查询词总字节数+1；≤16384 节点时再构造完整 goto 表（最多约 16 MiB），每字节一次数组查找；更大时使用稀疏转移 + 失败链。`--regex` 每个词独立编译一个 RE2，逐词匹配（不合并正则）。
- 行处理复用原逻辑：同一次 `lensScanLines`/`lensDecodeLine`/二进制判断/UTF-8 截断边界；命中文本只在保留时转成 `string`。
- `--max-hits` 是所有词合计的保留上限；达到后继续解码、匹配、全档验证，只为统计 `files_matched` 与识别 `truncated`，不再保留新命中。保留命中顺序：文件→行→查询词下标。
- 输出：人读 `<query>\t<path>:<line>: <text>`；JSON 顶层 `queries` 数组、`hits[].query`。只给单个 `--query` 时仍是旧结构/旧格式。

### 3.2 单查询字面量快速路径

原实现每行：`bytes.ReplaceAll` 去 CR → `string` → `cases.Fold().String` → `strings.Contains`。新实现：

- 无 CR 时直接以行字节切片匹配；有 CR 才复制一份去 CR 的视图。
- `--case-sensitive`：`bytes.Contains`，不再做折叠。
- 大小写不敏感：全 ASCII 行做逐字节 ASCII 折叠比较（不分配、不构造整行副本），且若折叠后的查询词不是 ASCII 则直接不匹配（ASCII rune 只折叠到 ASCII）；含任一非 ASCII 字节的行仍用完整 Unicode folding（复用 `cases.Caser` 与输出缓冲，不逐行分配）。因此 U+212A KELVIN SIGN→`k`、U+017F→`s` 等旧语义保留。匹配通过后才把行转成 `string`。

### 3.3 逐行缓冲与折叠缓冲复用

- `lensReadLineInto` 让 `lensScanLines` 在一次成员扫描内复用同一条行缓冲（上限 `maxLine+4` 字节）；每次调用重置长度并覆写。回调不保留该切片，只在命中时复制为字符串。
- 单查询折叠用一个扫描内复用的 `lensFolder`（`cases.Caser` + 输出缓冲）；多查询 matcher 自带一个。均不跨调用保存明文。
- AC 匹配直接向可复用 `[]int32` 追加输出 id，再由 generation 标记去重、插入排序为查询词顺序，避免闭包与 `sort.Slice` 的逐行分配。微基准为 **0 allocs/op**。

### 3.4 没有做的事

- 没有并行解 xz：xz/LZMA2 固实流仍是单线程瓶颈；行解码/匹配实测只占端到端小部分，加 worker pool 收益不足且增加内存与复杂度。
- 没有跨调用索引、缓存明文、落盘、改压缩格式、改 A2/CTP1/tar 认证或宽松校验。`Finish()`、Footer 校验与“验证成功才写 stdout”路径未改。
- 没有优化 GB18030 解码器创建、没有优化 A2 AEAD 或 xz 解码本身。

## 4. 正确性论证

1. **子串集合等价**：AC 自动机以完整查询词集合构建；对文本每个结束位置沿 dictionary/失败链输出所有以该处结尾的模式。每行按查询词去重后，命中集合等于“对每个查询词独立做子串匹配”的并集。单元测试 `TestLensMatcherMatchesReference` 对 15 个边界行 × 17 个查询词 × 4 种模式（fold/区分大小写/regex/fold regex）与逐词参考实现对照全部 id，同时逐个查询词对照单查询快速路径。
2. **大小写折叠等价**：ASCII 文本的 `cases.Fold` 等于逐字节小写（A–Z→a–z），且 ASCII rune 的折叠结果仍为 ASCII；因此全 ASCII 行可以用 ASCII 折叠扫描。含非 ASCII 字节的行退回 `cases.Fold` 完整变换，与旧单查询完全相同。测试覆盖 U+212A、U+017F、ß、σ/ς、İ、全角字母、emoji。
3. **编码与行边界等价**：多查询与单查询共用 `lensScanLines`/`lensReadLineInto`/`lensDecodeLine`：逐行 auto（UTF-8 无效才 GB18030）、BOM 仅首行、CRLF 去 CR、剩余 CR 删除、截断最多丢 3 字节的不完整 rune、超长行只在保留前缀匹配、非法/二进制成员整份回滚。`TestLensQueriesFileUnicodeFoldAndGBKQueries` 用 UTF-8 + GBK 混合查询文件验证了 GBK 成员命中。
4. **输出兼容**：未给 `--queries-file` 时仍走旧 `lensLineMatches` 语义的 `lensLineMatchesBytes`、旧 JSON `lensQueryJSON`、旧人读 `path:line: text`。`TestLensQueriesFileMultiQuery` 断言旧 `--query` 输出不变且 JSON 无 `queries` 字段、hit 无 `query` 字段。基线二进制与候选的单查询输出逐字节相同（基准脚本检查）。
5. **认证/全档验证**：多查询命中仍先存内存；Footer 篡改（human、JSON、`--max-hits 1`、`--query`+文件）均 exit 3 且 stdout 为空、stderr 不含明文（`TestLensQueriesFileMaxHitsAndAuthentication`）。`--max-hits` 达上限后的 `files_matched`/`files_scanned`/`text_files` 仍完整计数。
6. **资源边界**：查询词文件 ≤1 MiB、≤256 词；AC 节点 ≤ 查询字节总数+1；完整 goto 表 ≤16384×256×4 B ≈16 MiB；行缓冲 ≤ `maxLine+4`；结果仍受 `max-hits`/`max-line-bytes` 约束。没有 O(total content) 的逐行缓冲。

## 5. 基准结果

### 5.1 逐行匹配微基准（Go `testing.B`，`-benchtime=1s -count=3`）

命令（`argoseal` 目录）：

```sh
go test ./cmd/ctzip -run '^$' -bench '^BenchmarkLens' -benchmem -benchtime=1s -count=3
```

48,000 行、约 3.6 MB，已解码的 `[]byte` 行；6 种行型中 4 种含中文，20 个基础词中约 1/6 行含命中词。下表为 3 个样本的中位数（本机 `GOMAXPROCS=24`，但基准本身单线程）。

| 基准 | 中位数 ms/op | B/op | allocs/op | 说明 |
|---|---:|---:|---:|---|
| `BenchmarkLensSingleQueryLegacy` | 27.65 | 19,989,290 | 152,000 | 旧逻辑：`bytes.ReplaceAll`→`string`→`cases.Fold().String`→`strings.Contains` |
| `BenchmarkLensSingleQueryFast` | 10.82 | 15 | 0 | 单查询新路径（含 Unicode folding 回退，复用折叠缓冲）→ **2.56×** |
| `BenchmarkLensQueriesLegacyLoop` | 31.31 | 16,458,638 | 104,000 | 10 个词：每行折叠一次再 10 次 `strings.Contains`（只算匹配，不含重复解密） |
| `BenchmarkLensQueriesAC10` | 16.90 | 24 | 0 | AC 10 词 → 相对旧式 10 词循环 **1.85×** |
| `BenchmarkLensQueriesAC50` | 18.33 | 29 | 0 | AC 50 词 |
| `BenchmarkLensQueriesAC100` | 18.44 | 33 | 0 | AC 100 词；旧式 100 词循环未单列，按旧式 10 词线性推算约 313 ms（**推算**，约 17×） |

（`B/op` 仅个位数~几十字节是基准框架/切片头等固定开销；`0 allocs/op` 指匹配循环内无堆分配。）

### 5.2 端到端 CLI（每次都是完整进程：Vault/Argon2id→A2Open→xz→tar→解码→匹配→全文验证）

命令形态：`ctzip lens corpus.ctar --vault me.avlt --passphrase-file pass.txt <MODE>`；`-Runs 3`，用 `run-bench.ps1` 的 `Invoke-Sample` 重定向 stdout/stderr 并计墙钟。两次独立运行（每次 3 样本）结果如下，单位 ms：

| 用例 | 运行 1 中位数 [样本] | 运行 2 中位数 [样本] | 两轮 6 样本合并中位数 |
|---|---:|---:|---:|
| 基线 `--query performance` | 5,917.6 [5917.6, 5183.6, 6889.3] | 6,756.8 [6791.5, 5241.3, 6756.8] | 6,337.2 |
| 候选 `--query performance` | 5,313.6 [4471.3, 6509.7, 5313.6] | 6,431.2 [6431.2, 6569.8, 5436.6] | 5,933.9 |
| 候选 `--queries-file queries-10.txt` | 6,613.7 [6614.5, 5208.9, 6613.7] | 6,547.7 [6623.2, 5076.7, 6547.7] | 6,580.7 |
| 候选 `--queries-file queries-50.txt` | 5,408.7 [5408.7, 6625.8, 5022.8] | 5,406.2 [5229.7, 6604.0, 5406.2] | 5,407.5 |
| 候选 `--queries-file queries-100.txt` | 6,618.2 [6618.2, 4579.3, 6646.9] | 6,544.4 [6625.3, 5121.5, 6544.4] | 6,581.3 |
| 候选 `--list`（固定成本参考） | 4,989.3 [4989.3, 6438.6, 4452.4] | 5,378.8 [4953.1, 6414.1, 5378.8] | 5,184.1 |
| 基线 `--list`（固定成本参考） | 6,662.7 [6699.6, 4937.4, 6662.7] | 6,666.0 [6717.1, 4496.5, 6666.0] | 6,664.4 |
| 基线错误口令（仅 KDF/Vault） | 85.0 [83.0, 87.5, 85.0] | 92.9 [107.5, 92.9, 92.3] | 89.9 |
| 基线 10 次独立 `--query`（每次一词） | **59,284.4** [60986.5, 59209.8, 59284.4] | 未测 | 59,284.4 |

**主机噪声**：同一二进制同一参数连续运行时，墙钟会在约 4.5–5.3 s 与约 6.5–6.8 s 两档之间交替（很可能是共享桌面/缓存/调度的两档状态；未进一步归因）。因此单次样本不可比较，上表给样本与中位数。候选 `--list` 合并中位数低于基线 `--list` 的差异主要来自这种两档分布（候选 4 个快样本、基线 2 个快样本），不能据此声称 `--list` 加速。

**从结果能得出且不能得出的结论**

- 能：所有单次调用（单查询、10/50/100 词查询文件、`--list`）墙钟都在约 5.3–6.7 s 同一档；增加 10–100 个查询词没有带来可分辨的额外成本。多次独立调用则每次都要重付这份成本：运行 1 中基线 10 次共 59.28 s，是一次 10 词调用（6.61 s）的 **8.96×**。
- 推算（非实测）：用运行 1 的基线每次均值 5.928 s 线性外推 50 次约 296.4 s、100 次约 592.8 s；对应候选 50/100 词一次调用 5.41 s / 6.62 s（运行 1）→ 约 **54.8× / 89.6×**；用运行 2 的 100 词 6.544 s → 约 90.6×。100 次独立调用没有逐一实测（时间预算）；基线 50/100 的独立调用亦未逐一实测。
- 固定成本：仅 KDF/Vault（错误口令、exit 3）约 0.09 s；其余约 5–6.7 s 是 A2 解密 + xz 解压 + tar + 逐行解码 + 全档验证等。`--list` 只做解码/文本判断，可作为这份固定成本的参考。
- 单查询新快路径的匹配收益见 5.1：3.6 MB 行匹配省约 17 ms；折算到 16.8 MB 约省 80 ms，相对 5 s 固定成本约 1–2%，在端到端两档噪声中不可分辨。端到端单查询中位数（6.34 s vs 5.93 s）不作为加速结论。
- 内存：脚本尝试用 `Process.PeakWorkingSet64` 采样，但 Windows PowerShell 5.1 下在进程退出后读数偏低/不稳定（显示 3.9–7.6 MB，明显不代表 Go 进程峰值），**未获得可信峰值内存数据**；所有运行均 exit 0、未 OOM。可确定的上界是结果随 `--max-hits` × 行文本（默认最多 1000 条）增长，查询词/自动机 ≤1 MiB 输入加 ≤16 MiB goto 表。若需精确内存请用 Windows 性能计数器或 `time -v` 类外部工具复测。

### 5.3 基准脚本自检

- `single_query_output_identical = True`：基线/候选 `--query performance` stdout 逐字节相同。
- `uncapped_queries10_performance_matches_single = True`，`uncapped_performance_hits = 105`：两边都 `--max-hits 0` 时，多查询输出中 `performance<TAB>` 的 105 行与基线单查询 105 行相同。默认上限 1000 时 `candidate-queries-10` 保留 1000 条（`queries10_retained_hits = 1000`），stderr 截断提示存在（脚本的 stdout 检查 `queries10_has_truncation_hint` 恒为 False，因为提示在 stderr，不是产品断言）。
- 每次调用的 stdout 被重定向后统计；没有把明文写入磁盘（benchmark 的 stdout 仅在进程内存字符串中用于比对）。

## 6. 复现与文件

- 语料生成器：`argoseal/cmd/ctzip/testdata/lensbench/main.go`（`testdata` 下，`go test ./...` 不会编译/运行它；不进 ctzip 二进制）。
- 基准脚本：`argoseal/cmd/ctzip/testdata/lensbench/run-bench.ps1`（Windows PowerShell 5.1 兼容；需要 `-ExecutionPolicy Bypass` 或等价策略；`-Reuse` 复用语料；`-BaselineN 0` 跳过多次独立调用）。
- Go 微基准：`argoseal/cmd/ctzip/lens_test.go` 末尾的 `BenchmarkLens*`（只在 `go test -bench` 时运行，不拖慢普通测试）。
- 实现：`argoseal/cmd/ctzip/lens.go`（`lensLoadQueriesFile`、`lensMatcher`、`lensAC`、`lensFolder`、`lensLineMatchesBytesInto`、`lensReadLineInto`、`lensScanTar` 的 query 回调、`lensWriteOutput`）；`argoseal/cmd/ctzip/main.go` 的版本/帮助；测试 `lens_test.go`。
- 本报告为一次性实测（2026-12-26）的留档；不同机器/负载会有不同的固定成本数值，但“固定成本按调用重复、查询文件只付一次”的关系不变。
