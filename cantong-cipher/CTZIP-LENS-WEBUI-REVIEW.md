# CTZIP Lens 浏览器 Lens 页签与多查询加速（源码 `0.6.0-lens`）独立复核

> 复核日期：2026-12-26。复核者：`ctzip-verify`，未参与实现；**不是外部安全审计**。
> 范围：[LENS-WEBUI.md](LENS-WEBUI.md)、[LENS-SPEED.md](LENS-SPEED.md)、[LENS.md](LENS.md)、`cmd/ctzip/gui.go`、`gui_assets/{index.html,app.js,app.css}`、`gui_lens_test.go`、`cmd/ctzip/lens.go`、`lens_test.go`、`main.go` 与测试/基准脚本。**仅评当前源码/测试**；现工作树的 `bin`/`release` 仍是已签 `0.5.0-lens`（`--version` 实测 `ctzip 0.5.0-lens`、release 只有 0.5.0 ZIP），本次不声称 0.6.0 二进制、重签或新 ZIP 已生成/验证。
> 只写本报告与 [ctzip-lens-webui-review-scripts](design/ctzip-lens-webui-review-scripts/) 自有探针/日志/复核构建；未改源代码、文档、发行包。当前 `_gopath-lens/_gomodcache-lens` 不存在，使用 `-mod=vendor` + 工作区新缓存完成测试；未联网。

## 0. 结论

**判级（源码）：无 Blocker、无 High；2 个 Low（浏览器 show 结果被 TrimSpace 去掉首尾空白；性能基线源码未固定到可独立重建的版本），另有已由文档如实披露、未关闭的聚合内存风险（继承原 Lens M-1，不阻断内部实验，不是本次新回归）。**

**可以进入 lead 的 0.6.0 重建/重签/打包流程，但本次仅是源码/测试通过，不代表新发行物已完成；建议先修下面的 Low-1 再打浏览器 GUI 包。**

- **浏览器 Lens API 安全边界通过**：沿用原 token/Host/Origin/Sec-Fetch-Site/CSP/请求体/严格 JSON/CSRF 防护；`action=lens` 有独立字段校验，旧 action 携带任一 Lens 专属字段（即使空值/false）→ HTTP 400 `lens.field.mode`；lens 不接受未知字段 `argv` 等。Vault 与 `passphrase_file` 强制，避免终端提示；list/show 不得携带 query/regex/case/max_hits。`guiRunArgs` 只逐元素传参、不 shell，archive 在 `--` 后，query/show 值用 `=` 附着。实际调用进程内 `run()`。
- **独立真实 HTTP 探针通过**（用当前源码自有构建 `ctzip-review-0.6.exe`，不是旧 0.5 签名包）：search/list/show 成功并只返回 `action:lens, output`；search 大结果触发 4 MiB 捕获时仍 `ok:true,code:0,output_truncated:true` 且有 ASCII 截断标记，**没有误报 I/O**；Footer 篡改的 search/list/show 与错口令均 HTTP 200 `ok:false,code:3`，无 `output` 字段、无明文；旧 pack 带 Lens 字段、list 带 query、search 带 lens_path、缺口令、非 `.ctar`、未知 `argv`、浮点/指数 max_hits 均 400；未带 token 401、错 token 403。token 不在成功响应。
- **多查询/加速通过静态与探针**：`--queries-file` 有 1 MiB/256 词/去 BOM+CR/空行/逐行 UTF8→GB18030/NUL/重复/超限校验；AC 集合、ASCII fast path 与非 ASCII Unicode fold 回退、同词去重/查询词序、总 max-hits 和全档验证逻辑一致。实际 `--queries-file` 人读/JSON 格式正确，单查询旧结构保留；probe 的篡改 Footer + max-hits=1 仍 exit 3、stdout 空。
- **M-1 文档纠正已确认**：LENS-WEBUI.md §4、LENS-GUI.md §3/§7 现已明确 4 MiB/1 MiB 只限**保留显示前缀**，底层 Lens 完整结果/输出缓冲仍可占用大量内存；没有把它称作硬内存上限。当前浏览器端仍没有聚合内存硬上限，默认 1000 hit × 1 MiB 行上限仍可能造成高内存；这是已记录的实验版资源风险，需保留显著警告。

### 发现总览

| ID | 级别 | 内容 | 建议 |
|---|---|---|---|
| L-1 | **Low（功能正确性）** | `guiLensOutputText → guiCappedOutput → strings.TrimSpace(stdout)` 去除 Lens stdout 首尾空白；`--show` 按 CLI 是完整原文，但浏览器返回的去掉了开头空行/末尾换行/尾随空格。自有探针 `show gbk.txt` 预期末尾 `\\n`，API `output` 只到“行”。 | 浏览器 Lens 的 stdout 保留原字节（只对 stderr 可 trim；用空串判断是否拼 stderr，不要修改 success stdout）。UI `textarea.value` 可原样显示；再补首尾换行/空白 show API 回归。内部实验非阻断，但会破坏“读取文本文件”的保真。 |
| L-2 | Low（基准可追溯性） | `LENS-SPEED.md` 说基线由“优化前 lens.go 上构建 0.5.0-lens”，但当前无旧源码 commit/补丁快照；新读者不能仅凭当前树重建当时基线（可用现成 0.5 signed binary 作替代，但方法不完全等同）。 | 保存基线源码/commit/二进制哈希与构建命令，或说明可复用现有 0.5 签名二进制。实测数字本身口径诚实，不是性能结论错误。 |
| R-1 | **既有资源风险，已披露** | Lens 核心仍完整保留命中/show/列表并在 `lensWriteOutput` 构造完整输出 buffer；浏览器 4MiB/1MiB 只限显示捕获，不限制核心内存。默认/显式大 max-hits、长行、show 可造成高内存/OOM（OOM 未映射退出码）。 | 内部实验可接受；如需正式发行，增加核心聚合结果/输出内存预算或更低 GUI 专用上限。文档已准确说明，不再作为文档错误单列。 |

## 1. 浏览器 Lens：静态审阅与实测

### 1.1 安全/请求面

- `gui.go:648-675` 扩展共享 `guiRunRequest`，Lens 专属字段 `lens_mode/query/lens_path/regex/case_sensitive/max_hits` 与旧共享字段分离；`guiHasLensOnlyFields`（`:1054-1070`）从原始 JSON 检查 key 是否出现，`:1153-1156` 对 `action != lens` 一律 HTTP 400，故旧 action 无法借 Lens 参数或不带报错地忽略。未知字段仍由 `DisallowUnknownFields` 拒；`guiLensMaxHits.UnmarshalJSON`（`:677-707`）只收 JSON string 或 numeric literal，非数字/小数/指数交给 Atoi 拒绝，不接受 null/bool/object。
- `validateGUIRunRequest` case lens（`:878-938`）：archive/vault/passphrase_file 必填 + `guiCheckTextField`（≤4096B、UTF-8、无控制字符）；archive 必须 `.ctar` 不区分大小写；`lens_mode` 省略默认 search，其他仅 search/list/show；search 要求非空 query（不 trim 后发送），query 与 lens_path 互斥，max_hits 可空/十进制整数 0..1,000,000；list 要求 query/lens_path/max_hits/regex/case_sensitive 皆为空或 false；show 要求非空 lens_path，拒绝无关 search 字段。模式无关字段/旧 actions 隔离的契约与 docs 一致。
- `guiRunArgs` case lens（`:1006-1032`）：`lens --vault=V --passphrase-file=P`+search `--query=原值`（仅勾选时加 flags/max_hits），list 只 `--list`，show 只 `--show=PATH`；archive 总是最后 `-- ARCHIVE`。值单 argv 元素、无 shell、无 `-o`，`--query=--list` 等无法改模式。`handleRun`（`:1129-1238`）先 max bytes 128KiB 读取+严格 decode/trailing检查，再 Lens-only 字段检查+validate，然后 `opMu.TryLock()`，最后真实调用 `run(args, stdout/stderr)`。原有 token/Host/Origin/Sec-Fetch-Site、CSP/no-store/静态路径和新请求验证没有放宽；先认证再处理 API 的旧代码保持。
- 旧 action 的捕获保持原样：非 lens 仍 `bytes.Buffer` + `guiCombineOutput` 64 KiB；只有 lens 走 `guiCappedBuffer`（stdout 4 MiB、stderr 1 MiB，:45-50,1173-1186）。失败路径 lens 只取 capped stderr 作为 message；成功返回 lens output，不带 key/out。`guiCappedBuffer.Write` 返回 `len(p),nil`，超限计数并丢弃（`:1076-1095`），不会让 `fmt.Fprint`/lensWriteOutput 误判 short write。输出截断加固定 ASCII marker 并置 `output_truncated`（`:1099-1127`）；标记可能切断 UTF-8，JSON 编码替换坏尾，属于显示层可接受现象。
- 仍是同步 handler + `opMu.TryLock`；第二个操作 409，无新 goroutine/取消/超时，与文档一致。大 Lens 占锁久是既有设计。接口错误没有返回 stdout；我们的探针失败响应无 output。浏览器结果只在 `state.statuses.lens` 与 `#lens-result`，不写 localStorage/服务端文件；仅语言偏好 localStorage。i18n 45 个新增 key 由静态测试成对检查；app.js `innerHTML/outerHTML/insertAdjacentHTML/document.write/eval/new Function/console` 均 0，结果用 `area.value = text`（`app.js:621-655`），动态状态节点使用既有 textContent，不把错误/结果拼成 HTML。`node --check app.js` exit 0，CSP/inline/外部源静态断言通过。

### 1.2 自有 HTTP 黑盒探针

[probe_webui_lens.py](design/ctzip-lens-webui-review-scripts/probe_webui_lens.py) / [结果 JSON](design/ctzip-lens-webui-review-scripts/probe_webui_lens_results.json) / [日志](design/ctzip-lens-webui-review-scripts/probe_webui_lens_run.log)。用当前源码编译自有未签 `ctzip-review-0.6.exe`（`--version = 0.6.0-lens`）开 `gui --no-open --lang en`，公共一次性夹具 Vault/recipient；打包 UTF8 中文、GBK、NUL binary、5000B×1000 行大文件；调用真实 HTTP `/api/run`。

| 探针 | 实际结果 |
|---|---|
| Lens search `query=文献` | HTTP 200、ok true/code0/action lens；output 含 gbk/zh 正确命中，不含 binary；无 `output_truncated` |
| Lens list | HTTP 200；output 为大文件、gbk、zh 的 `path<TAB>size`；不列 binary、不泄露文本 |
| Lens show gbk.txt | HTTP 200/ok；返回正确 UTF8 文本，但**末尾 `\\n` 被去**（`output_len=12` 而不是预期的13）；L-1 |
| Lens search NEEDLE max_hits="1000" 大输出 | HTTP 200 **ok true/code0**、`output_truncated:true`、`output_len=4,194,445`、含 `GUI stdout truncated` 标记、约835条完整行在保留前缀内；未误报 I/O，实际显示截断 |
| Footer 最后1B篡改：search/list/show | 均 HTTP 200、ok false、**code3**、**无 `output` 字段**、message 不含“文献”；请求体/响应体均未泄 plaintext |
| 错口令 search/show | 均 ok false/code3、无 output、无明文/口令值 |
| 旧 pack 带 `query:""` / `max_hits:1` | HTTP400/code2/`lens.field.mode` |
| list 带 query、search 带 lens_path | HTTP400/code2/`lens.field.mode` |
| 缺 passphrase_file | HTTP400/code2/`passphrase.required` |
| 非 `.ctar` 后缀 | HTTP400/code2/`lens.archive.ext` |
| 未知字段 `argv` / 数值 max_hits `1.5` 与指数 | 均 HTTP400/code2/`status.badRequest`（浮点见探针） |
| 无 token / 错 token | 401 / 403 |
| `/api/state` | HTTP200, version `0.6.0-lens`, lang en；token 不在成功响应 |

`TestGUILensHTTPEndToEnd` 与 `TestGUILensAuthAndRequestValidation`/`RunArgs`/`StaticAssets` 已由本次重新跑过并通过；它们进一步覆盖 token、错 Vault、最后字节篡改、旧 GUI 静态顺序/只读结果区、i18n key 等。真实浏览器人工点击/截图本轮未做（现环境无新结果，LENS-WEBUI 也明确这一限制）；本次是实际 HTTP 服务 + 静态前端审读，不把其写成浏览器 UI 手工验收。

## 2. 多关键词 `--queries-file` 与字面量快速路径

### 2.1 查询文件与多词语义

- `lens.go:227-413`：`--queries-file` 本身即 query 模式，可与 `--query` 组合，与 `--list/--show` 冲突 exit2；正则/大小写/max-hits 对全部查询词一致。`:469-519` `CheckRegularSource`、最多读 1 MiB+1（超限 exit2）、去文件起始 UTF8 BOM、LF切行、每行去一个尾随CR、去空行（纯空格行算非空查询）、每行合法UTF8否则GB18030且拒绝替换符、拒绝 NUL；超过256词或空文件 exit2；未把查询文件内容写入 stdout/日志。`--query` 排前，后续查重精确字符串（大小写/折叠不同不算重复，符合文档）。查询文件本身缺/不可读为 I/O 错；不算归档/口令。
- `lensBuildMatcher`（`:541-570`）：普通子串将 `cases.Fold` 后（或 case-sensitive 原词）的模式插 AC；regex 逐词编译独立 RE2、默认 `(?i)`；任一正则失败 exit2。`:607-657` 匹配得到所有 query id、按 generation 去重、插入排序为 query 顺序；regex 也按 id 顺序。同模式重复折叠结果能同时输出对应查询 id，语义等同逐词。
- AC（`:659-804`）：trie→fail→dict（最近输出后缀）→BFS解析 goto；节点≤16384 使用完整 dense 表（约≤16MiB）；更大用稀疏 map + fail 链。遍历在状态及 dict 链收集输出，无漏后缀/重复；空模式不存在（loader拒空）。ASCII 输入用逐字节 ASCII fold，查询已折叠；非 ASCII 输入回退 `cases.Fold`。`lensFolder.fold` 复用缓冲，ErrShortDst 扩增；只顺序使用。单查询旧路径 `lensLineMatchesBytesInto`：regex 原字节、case-sensitive `bytes.Contains`、全 ASCII 行按 ASCII lower + 折叠 query、其余行 Unicode fold；与旧实现等价（U+212A/U+017F等回退覆盖）。
- `lensScanTar`（`:983-1160`）：复用同一解码/行边界/二进制判断，query 分支拿到 ids 后，同 line 的 text 字符串只在第一次需要保留时拷贝；总 maxHits 按文件→行→query id 累加；达到上限后后续 id 命中只设 hitsTruncated（fileMatched 仍真），继续读；候选后续非法时回滚 hits/truncated/anyLineTruncate 到进入文件前；filesMatched 只对 accepted 文件累计，filesScanned/textFiles 口径旧。tar EOF+stream.Finish 后才输出；未改认证门。
- `lensWriteOutput`（`:1407-1492`）：无 `--queries-file` 的单查询仍 `lensQueryJSON`/旧 `path:line: text`；给 `--queries-file`（即使仅一个词/与--query合）使用 `lensMultiQueryJSON`（顶层 queries、hits[].query，无顶层 query）或人读 `<query>\\t<path>:<line>: <text>`。本次 probe：

```
文献<TAB>gbk.txt:1: 中文文献检索
文献<TAB>zh.txt:1: 第一行：文献检索
Second<TAB>zh.txt:2: Second Line NEEDLE
```

JSON keys = archive/case_sensitive/encoding/files_matched/files_scanned/hits/hits_truncated/mode/queries/regex/text_files/truncated；`queries=["文献","Second"]`，hit keys 含 query/path/line/text/line_truncated，无顶层 query。`--queries-file --regex` 成功（exit0）；`--queries-file --list` exit2、stdout空；Footer 篡改 + `--max-hits=1` exit3、stdout空且无明文。文件过大/重复/坏编码等由新增 `TestLensQueriesFileErrors` 等单测覆盖。

### 2.2 性能/资源口径

- `LENS-SPEED.md` 的端到端口径诚实：明确固定成本约 5–6.7s、单查询快路径只省约几十 ms、端到端单查询不宣称倍数；10 独立调用 59.28s vs 一次 10 词 6.61s 是**调用次数固定成本**比较；50/100×是明确标注的线性推算，非实测。`--list` 两档样本差归因于主机噪声，不强称加速。内存 PeakWorkingSet 读数不可信已注明，不拿无效数字作证。
- 本次仅抽查微基准（省时，未重跑全 59s）：`go test -mod=vendor ./cmd/ctzip -run '^$' -bench '^BenchmarkLensSingleQuery(Legacy|Fast)$' -benchmem -benchtime=200ms -count=1` → exit0；Legacy 29.44ms/op、19,989,342 B/op、152,001 allocs/op；Fast 11.28ms/op、76 B/op、0 allocs/op（约2.6x，与报告27.7→10.8ms、0 allocs同量级）。本次未独立复跑完整端到端 3 次基准；报告数字可作为作者实测引用，不是本复核重测。
- 资源：查询文件≤1MiB、≤256词；AC dense表≤约16MiB，但稀疏自动机每节点 map/切片有额外 overhead（LENS-SPEED 已说明大查询文件退回稀疏；不要将16MiB当作全自动机精确内存）。全行匹配最坏复杂度约为 输入字节数×常数；regex O(词数×每行工作量) 且受输入行/总输出限制；结果内存仍受 maxHits×行＋多词前缀、list 全路径、show 文本影响，OOM 未映射。没有新明文落盘/缓存；benchmark stdout 存内存的说明合理。
- 基准脚本可复现性：`testdata/lensbench/main.go` 生成器、`run-bench.ps1`、`BenchmarkLens*` 均在树中，命令/语料SHA/归档说明齐全；但历史 baseline 版本未在仓库固定为可重建 source/commit（当前仅有0.5 signed二进制），完整旧数值的 baseline 构建不可单靠当前树重放。见 L-2，非算法结论问题。

## 3. 实际命令结果（当前源码，非新发行物）

环境 Go1.27.5 `_go-toolchain/go/bin/go.exe`，`-mod=vendor`、`GOPROXY=off`、`CGO_ENABLED=0`；原 `_gopath-lens/_gomodcache-lens` 在工作区暂不在，使用 `design/ctzip-lens-webui-review-scripts/{gopath,gocache,tmp}` 完成；日志均在 scripts 目录。

| 命令 | 结果 |
|---|---|
| `go test -mod=vendor -count=1 ./...` | **exit 0**；argoseal/cmd/argoseal/cmd/ctzip/internal/cantong/internal/privatefs 全 ok；[go-test-all.log](design/ctzip-lens-webui-review-scripts/go-test-all.log) |
| `go vet -mod=vendor ./...` | **exit 0**；[go-vet.log](design/ctzip-lens-webui-review-scripts/go-vet.log) |
| `go test -mod=vendor -tags ctzip_desktop -count=1 ./cmd/ctzip` | **exit 0**，旧 P0/GUI/原生 + 新 Lens/多查询/GUI Lens 全部通过；[go-test-tagged.log](design/ctzip-lens-webui-review-scripts/go-test-tagged.log) |
| tagged `-run 'TestLens|TestGUILens' -count=1 -v ./cmd/ctzip` | **exit 0**：base TestLens* + 5 个新多查询参考/边界测试 + 4 个 TestGUILens* PASS；`TestGUICappedBufferAndLensOutput` 因名字不含 Lens 前缀在 tagged 全套中通过；[go-test-focused.log](design/ctzip-lens-webui-review-scripts/go-test-focused.log) |
| 自有 `go build -mod=vendor -trimpath -ldflags '-s -w' -o scripts/ctzip-review-0.6.exe ./cmd/ctzip` | exit 0；只用于探针的未签复核构建，不写入 bin/release、不声称发行哈希 |
| `node --check gui_assets/app.js` | exit 0；无 innerHTML/eval/console 等；结果 area.value/textContent |
| `probe_webui_lens.py` | exit 0（探针成功）；独立真实 HTTP + 多查询 CLI 见 §1.2、§2 |
| 微基准抽查 | exit 0；见 §2.2，与报告数量级/分配一致 |

未重跑完整端到端 benchmark、不重建/重签正式发布二进制、不运行新浏览器真实点击/截图。当前 bin `ctzip-windows-amd64.exe --version` 仍为 0.5.0-lens，release 仅 `CTZIP-0.5.0-windows-x64.zip`；所以没有新 ZIP/签名/版本一致性的声明。lead 重建后仍需按签名与发行检查流程验证新产物。

## 4. 发布意见与需修项

1. **源码质量：可进入重建/打包（GO，内部/实验）**，无 Blocker/High；新增浏览器 API 的 token/权限/CSRF/字段隔离、全档验证、无 stdout on failure 实测通过；多查询/加速语义和探针通过。
2. **推荐打包前修 Low-1**（保留 Lens success stdout 原文，别 TrimSpace；只对拼接判断用临时 trim，并补首/尾空行与尾随换行 show API 的回归）。不修也可在内部实验交付，但浏览器“读取文本文件”将静默不保真，需在文档写明。
3. **L-2**：固定 baseline 源码/commit/二进制哈希和构建命令，或说明复用 0.5 signed binary；不改变现有实测口径。
4. **保留 R-1 资源警告**：4MiB/1MiB 捕获只限显示，不等于核心/进程内存上限；若要对外正式发行，应在核心或 GUI 层加聚合 budget/降低上限。继续明确 UOS/Linux 未真机、无外部审计、旧 Walk vendored 依赖未 CVE 审计；仍有 M-2/M-3 资源边界和 Portable 降级安全模型。新版本重签/新 ZIP 由 lead 完成后再另行核验，不能提前引用本次源码版本为已发布。

**最终：本次只通过源码/测试复核；0 Blocker、0 High、2 Low（show 首尾空白保真、baseline 可追溯性），无新 Medium 安全缺陷；已知 Lens 聚合内存风险仍如实披露。可继续重建为内部/实验版，建议先修 Low-1，不能把当前源码测试通过当作 0.6.0 发行包/签名已验证。**

---

## 5. 修复后 Addendum（最终结论）

> lead 已重建/重签 0.6.0；本节为源码修复与当前发行文件的快速复核，上文“当前仍是 0.5.0”是前一轮历史快照，以本节为准。

### 5.1 Low-1 / Low-2 已关闭

- **Low-1 修复正确**：当前 `gui.go` 新增 `guiCappedOutputRaw`，只对 Lens stdout 做完整字节保留（仅追加截断 marker，不改首尾空白）；`guiLensOutputText` 使用 raw stdout，stderr 仍走 trim 的 `guiCappedOutput`，仅当 stdout 非空且不以 LF 结尾时补一个分隔换行再拼 stderr。`gui_lens_test.go:317-324` 新增首尾空行/换行保留回归，`:455` 断言 HTTP E2E 的 show `res.Output == notesText`。
- 本次重跑 `go test -mod=vendor -count=1 -run 'TestGUICappedBufferAndLensOutput|TestGUILens' -v ./cmd/ctzip` → **exit 0**，5 个匹配顶层测试均 PASS（Auth/Request、RunArgs、CappedBuffer、HTTP E2E、StaticAssets），见 [addendum-test.log](design/ctzip-lens-webui-review-scripts/addendum-test.log)。
- 用当前修复源码在自有目录重新构建未签 `ctzip-review-0.6.exe`（`--version 0.6.0-lens`），重跑 [probe_webui_lens.py](design/ctzip-lens-webui-review-scripts/probe_webui_lens.py)：API show `gbk.txt` 现在 `output_len=13`、`output="中文文献检索\nGBK 行\n"`、`equals_expected=true`；大 search 截断仍 `ok/code0/output_truncated:true`、4,194,445B 前缀与 marker、无 I/O 误报；Footer 篡改 search 仍 HTTP200 `ok:false/code3`、无 `output`、无明文；错口令仍 code3 无 output；多查询 JSON 仍带 `queries`/hit `query`。结果已覆盖 [probe_webui_lens_results.json](design/ctzip-lens-webui-review-scripts/probe_webui_lens_results.json)。**Low-1 关闭。**
- **Low-2 已关闭**：[LENS-SPEED.md:33](LENS-SPEED.md) 现在明确基线源码为 git commit `7d9f59b29eafc077074cd4affbbe88c544e6a724`（tag `ctzip-0.5.0-lens`）与构建说明；不再只是无出处的“优化前 lens.go”。本次未重跑长端到端基准，仅确认追溯信息存在。

### 5.2 当前 0.6.0 发行物的快速核对

- 当前 `CTZIP.exe` 15,332,896 B SHA-256 **`a81cbba94c4b72e68687044302787c884d2070f79c1cdd60da3a2e625c867cd8`**；`ctzip-windows-amd64.exe` 10,756,640 B SHA-256 **`54db538a614c99119565ac48f17b7129acdaf3eb7fe518b34190395d90baf80c`**；`--version` = **`ctzip 0.6.0-lens`**。
- `Get-AuthenticodeSignature`：两个 exe 均有项目自签 signer `CN=CTZIP Development Code Signing`、Thumbprint `EB4D106DA58F0B4B9301B584ECF2DE68BA48F110`、DigiCert 时间戳；Status 仍为 `UnknownError`（自签根不受系统信任，与既有 SIGNING 声明一致，不是未签名）。
- 当前 `release/CTZIP-0.6.0-windows-x64.zip` 10,432,312 B SHA-256 **`af0ae5ba4a9bda8c09d2ae308076edd04ebd96357edfbd8af7b9c1065ff93da1`**；`testzip()` 无坏成员，6 个成员为 `CTZIP.exe`、`cli/ctzip.exe`、`QUICKSTART.txt`、`LICENSE`、`certs/CTZIP-Dev-CodeSigning.cer`、`SHA256SUMS.txt`；包内两 exe 哈希与当前 `bin` 精确相同，内层五个成员哈希核对一致；`bin/SHA256SUMS-ctzip.txt` 六项重算全匹配。release 目录仅当前 0.6.0 ZIP。未做完整新 ZIP 的所有发行项复核（如 QUICKSTART 文本审阅/PE 重跑）；本次仅快速核对文件存在性、版本、哈希、签名和 ZIP 成员内层清单。

### 5.3 最终判级与发布意见

**最终判级：0 Blocker、0 High、0 Medium（新增/未关闭）；0 未关闭 Low。** Low-1、Low-2 均已关闭；仅剩 **R-1 既有资源风险**：4 MiB/1 MiB 只限制显示捕获，Lens 核心完整结果/输出缓冲无聚合硬上限、极端参数或大结果可 OOM，CLI/浏览器/原生文档当前均如实披露，不阻断内部实验版，但正式发行前仍应加 budget/降上限。真实浏览器人工点击/跨浏览器验收、UOS/Linux 真机、外部审计/Walk 依赖 CVE 审计仍未做；源码复核与本次快速发行校验不能写成这些已通过。

**最终意见：Low-1 修复已实测关闭，Low-2 可追溯性已补；当前 0.6.0 签名二进制、重封 ZIP 与源码版本一致，可作为内部/实验性 `0.6.0-lens` 推送。** 不宣称生产级安全、外部审计或完整真实浏览器验收；保留 R-1 资源边界和无硬内存上限的显著警告。
