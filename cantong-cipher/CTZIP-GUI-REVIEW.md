# CTZIP P1（GUI + 资源加固）独立复核报告

> 复核日期：2026-12-26（Asia/Shanghai）。复核者：`ctzip-verify`，未参与本轮实现；**不是外部安全审计**。
> 对象：工作区当前源码、`cantong-cipher/bin/ctzip-windows-amd64.exe`（`ctzip 0.2.0-gui`，SHA-256 **`d6d9e529fb2cede7ed1bc338f549737e8495f6ab2f1a1dc4bc9a76492d08005e`**）及 [GUI.md](GUI.md)、[CTZIP-HARDENING.md](CTZIP-HARDENING.md)。根目录无 `.git`，结论绑定此次源码快照与二进制哈希。
> 仅写本报告与 `cantong-cipher/design/ctzip-gui-review-scripts/` 下的自有探针、日志和副本；未改生产代码、文档、fixtures 或其他报告。夹具探针在自有复制目录运行，未写原 fixtures。

## 0. 结论

**判级：无 Blocker、无 High；本轮新增 2 个 Low（不阻断内部实验），另有 2 个仍开放的 Medium 为 P0 遗留风险的部分缓解（M-2、M-3）。**

- **GUI 可作为内部/实验性原型推送**：本地回环、会话令牌、Host/Origin/Sec-Fetch-Site、CSP、API 白名单和字段验证、口令文件强制、Bridge Key 默认隐藏与显式确认路径，经代码审阅和真实二进制回环探针未发现可越权的引用问题。测试/依赖校验通过，22/22 互操作复跑通过。
- **不能作为正式/生产或“已审计安全浏览器 UI”发布**：M-2 仍有 PPMd、其它 codec、7z 头/多 coder/多 folder 合计内存、KDF/解码 CPU 聚合预算等未限额面；M-3 只是把 AES ZIP 每成员缓冲降到声明上限 256 MiB，仍是整段缓冲且无全归档/进程内存上限。真实浏览器手工验收、UOS/Linux 真机、目标 WinRAR 7.13+、fuzz 和外部审计均未完成。
- **无阻断性修复项**。若追求下一轮整洁，可先处理 L-1（自动打开把含 token 的 URL 放进子进程 argv 的暴露说明/缓解）和 L-2（vendor 中两份 hardening 文档未同步）；二者均不是本轮内部实验推送的阻断条件。

### 发现总览

| ID | 级别 | 问题 | 状态 |
|---|---|---|---|
| R-1 | **Medium，遗留/部分缓解** | M-2：仅每 LZMA/LZMA2 coder 字典限 64 MiB；其它内存、聚合 CPU/内存仍无硬上限 | **未关闭，文档如实披露** |
| R-2 | **Medium，遗留/部分缓解** | M-3：加密 ZIP 仍整段缓冲；每成员声明压缩大小限 256 MiB，无全归档或进程内存上限 | **未关闭，文档如实披露** |
| L-1 | Low | 自动打开浏览器时含会话 token 的完整 URL 进入子进程 argv，可被本机进程信息观察；无 shell 注入 | **未关闭；内部单用户威胁模型内可接受** |
| L-2 | Low | `go mod vendor -o` 重新生成的内容比实际 vendor 多 `HARDENING.md`、`HARDENING.patch`；Go 源与 modules.txt 一致 | **未关闭；文档/打包漂移** |

**Info（非阻断）**：文件浏览只拒绝 ASCII C0/DEL/0x7F，Unicode C1/行分隔符未拒绝；`os.ReadDir` 先读取整个目录再截到 2000 条，2000 是响应截断而非目录读取 I/O 上限。二者在“仅本机已认证用户、浏览不是沙箱”的边界内不构成越权。

## 1. GUI 本地服务与请求面

### 1.1 代码核对

- 监听：`argoseal/cmd/ctzip/gui.go:107-133` 只接受 IP 字面量且 `IP.IsLoopback()`，`localhost` 固定映射 `127.0.0.1`；拒绝空 host、非数字/前导零/超 65535 端口，不解析任意域名。`:164` 直接 `net.Listen` 于规范化地址。真实二进制 `gui --listen 0.0.0.0:0 --no-open` **exit 2**，诊断“只允许回环地址”，未打印会话 URL。
- token：`:237-245` 用 `crypto/rand` 读 32 B，再 `base64.RawURLEncoding` 得 43 字符；`:349-355` 只读 `X-CTZIP-Token`，`subtle.ConstantTimeCompare`。错长度会提前返回，只暴露公开的固定长度，可接受。
- 请求门：`:265-287` 先设安全头，再验 Host/Origin/Sec-Fetch-Site，之后 `/api/` 前缀一律先验 token（401 缺失/403 错误）再按端点/方法分派。未知 API、错误方法同样不能绕过认证。`:320-347` 校验 Host 端口等于实际端口、Origin 为 http 回环同端口且无 userinfo/query/fragment、Sec-Fetch-Site 只许空/same-origin/none。
- 响应头：`:39,289-298` CSP 为 `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'`；无 `unsafe-inline`/`unsafe-eval`/外部源；加 `nosniff`、frame DENY、no-referrer、COOP/CORP、Permissions-Policy，静态与 API no-store。无 CORS 允许头。
- `/api/run`：`:916-995` 只接受 POST + `application/json`，请求体 `MaxBytesReader` 128 KiB（`:42,922`），`DisallowUnknownFields`，对象后只许 EOF。`:722-831` 仅白名单四 action，固定字段类型/长度/控制字符/recipient 数/profile/输出后缀和输入二选一。
- 参数构造 `:837-895`：固定前缀 + 独立 argv 元素，路径统一 `--flag=value` 或 `--` 后作为位置参数；没有 shell、命令字符串、任意 flag。`:939-953` `opMu.TryLock`，忙则 HTTP 409/code 7；`run()` 进程内同步调用，返回并释放。
- 错误处理：`:252-262` handler 最外层 recover 只回显 `internal error`，不记录 panic 值；`:203-226` `http.Server.ErrorLog` 指向内存上限 4 KiB 的 `guiLogSink`，不写 stdout/stderr/文件；业务处理无访问日志。CLI 错误在返回前经原 `reportError`/`sanitizeMessage`，响应 `output` 限 64 KiB（`:898-913`）。
- 浏览器打开 `:55-68`：Windows 用 `exec.Command("rundll32", "url.dll,FileProtocolHandler", rawURL)`，不经 cmd.exe；macOS/Unix 参数数组直传 `open`/`xdg-open`。URL 由回环 IP、数字端口、base64url token 组成，无引号/空白/`&`/`|`/`%`/换行，**未发现命令/参数注入**。token 进入子进程 argv 的暴露见 L-1。
- 静态 HTML/JS 未发现 `<script>` 无 src、`<style>`、`style=`、`on*=`、`javascript:`、iframe/object/embed。Node `--check app.js` exit 0；`app.js` 无 innerHTML/outerHTML/insertAdjacentHTML/document.write/eval/new Function/console/sessionStorage/document.cookie/外部 URL，动态节点走 `createElement`+`textContent`（`:346-351` 等），用户路径/CLI 错误不会成为 HTML。`localStorage` 只在 `ctzip.lang` 读/写（`:392,1271`）；token 仅 `state` 内存、header 和启动时从 `location.hash` 读取后 `history.replaceState` 移除（`:1257-1264`）。

### 1.2 真实二进制黑盒探针

脚本 [probe_gui.py](design/ctzip-gui-review-scripts/probe_gui.py)，结果 [probe_gui_results.json](design/ctzip-gui-review-scripts/probe_gui_results.json)。启动 `gui --no-open --lang en`，从 stdout 取一次性 URL，用 Python `http.client` 发请求；不打印 token/Bridge Key。

| 检查 | 实际结果 |
|---|---|
| 启动 URL | `http://127.0.0.1:<port>/#token=<43 base64url>`，token 长度 43；`/api/state` 200，version `0.2.0-gui`、lang `en`、max_recipients 256 |
| 未授权 API | `/api/state`、`/api/browse`、`/api/run`、未知 `/api/nope`、错误方法 `GET /api/run` 无 token 全部 **401**；错误 43 字符 token **403**；仅把 token 放 query **401** |
| Host/Origin | 外站 Host 403、错误端口 Host 403；`localhost:<port>` 200；外站 Origin 403、`null` 403、https 403、userinfo Origin 403；同源 http 200；`Sec-Fetch-Site: cross-site` 403，same-origin 200 |
| 静态响应 | `/` 200，CSP 与代码常量一致，`nosniff`/DENY/no-referrer/no-store 均存在；无 inline script/style/on* 属性 |
| 请求验证 | 未知 action、`argv`、`command`、export 两种输入同时给、坏 profile、缺 recipients、`reveal:"yes"`、缺 Vault 口令文件等均 **HTTP 400**，不执行；缺口令返回 `error_key=passphrase.required`；>128 KiB 请求体 400；`text/plain` 415；GET `/api/run` 405 `Allow: POST`；认证后未知 API 404 |
| 浏览边界 | 合法 cwd 200；相对路径、含 `..` 段、NUL、换行、非法 mode 均 400（code 2）；不存在目录/把普通文件当目录为 400（code 5）。本次 Windows 会话创建符号链接被拒绝（OSError），符号链接末级跳过由代码静态核对，未做运行探针 |
| Vault 口令文件 | `extract` 带 vault 无 passphrase_file、`unlock` 无 passphrase_file 均立即 HTTP 400，不进入 `run()`；`.ctar` 导出的规则同代码 `:801-808`。`--password-file` 仅由 extract 的第三方归档分支透传，in-process `run` 无 shell |
| verify-only/unlock | 公共夹具 unlock verify-only：HTTP 200/`ok:true`，**无 `key` 字段、无 `revealed`、响应无 64-hex、output 含 `CTK1 OK`**；显式 reveal：`key` 严格 64 小写 hex、`output` 不含 key；错误 Vault 口令 reveal：HTTP 200/`ok:false`、code 3、无 key/64-hex/真实 key，无提交 |
| 进程输出 | 读取两行启动文本后进程 stderr 为空；终止前没有进一步 stdout；所检查响应不回显 token |

未做真实 DOM/浏览器手工交互或截图（本复核没有浏览器自动化工具，且实现记录说明 Chrome headless 在该宿主不可用），因此不对焦点循环、实际复制行为、移动端视觉像素或浏览器版本兼容作通过结论。仅完成 HTML/CSS/JS 静态核对与 HTTP 黑盒验证。

## 2. 双语、表单和可访问性静态检查

- `index.html`：105 个 `data-i18n` 节点、18 个 `data-i18n-placeholder`、4 个 `data-i18n-aria-label`；21 个 input/textarea/select 控件均有匹配的 `label for`，未发现缺失。`gui_test.go::TestGUILanguageResourcesAndStaticHygiene` 通过（6 个 GUI 顶层测试之一），覆盖 zh/en 键、降级警告、无内联汇/日志汇等静态不变量。
- `app.js`：`t()` 查 `I18N[lang]`，`applyLang()` 更新文本、placeholder、aria-label、按钮状态并重绘状态条；表单值不改写。原始 CLI 诊断可能为中文，但成功/失败/退出码/说明/前端错误本地化，GUI.md 如实披露。
- 表单状态：`setBusy` 快照/恢复每个控件 disabled 状态，`build*Payload` 从现有输入读取，切换语言不重置字段（静态核对）；清空才调用 form.reset 并恢复 cwd 默认值。Bridge 类型切换清空输入路径并按 `data-export-ctar` 显示/禁用 Vault 字段，代码符合描述。
- Key 生命周期：默认 `verify` 操作发 `reveal:false`（实际 CLI `--verify-only`）；只有显式按钮置 pending reveal、先 `window.confirm`（app.js:1157），成功后才 `showKey` 到只读 field。切 tab、清空、隐藏、编辑解锁表单、pagehide/beforeunload 都会调用 clearKey（:537-568 等）；成功状态副本剔除 `key`（:805-814 左右）。静态检查未发现 key 写 storage/URL/console。JS 字符串/GC/剪贴板不可擦除仍属文档已披露边界。
- CSS：含 `prefers-color-scheme: dark`、`:focus-visible`、`prefers-reduced-motion: reduce`、760px 与 380px 响应式媒体查询；无外部字体/图片/CDN 引用。实际窄屏布局与对比度未用浏览器验收。

## 3. Hardening 复核

### 3.1 7z 字典上限：真实 exit 7，边界正例通过

自有脚本 [probe_hardening.py](design/ctzip-gui-review-scripts/probe_hardening.py)、[结果](design/ctzip-gui-review-scripts/probe_hardening_results.json)。对真实二进制，不修改生产代码。

| 输入 | `ctzip extract` 结果 |
|---|---|
| `testdata/hardening/lzma2_dict96m.7z`（属性 29，声明 100,663,296 B） | **exit 7**；诊断“字典超过 64 MiB … 100663296 bytes (limit 67108864)”；无输出目录、无 staging |
| `testdata/hardening/lzma1_dict66m.7z`（声明 69,206,016 B） | **exit 7**；诊断“lzma properties declare 69206016 bytes (limit 67108864)”；无输出目录、无 staging |
| 由 7z 21.07 即时生成，68 MiB 输入强制 64 MiB 字典；`-m0=lzma2:d=64m -ms=off` | `l -slt` 为 `LZMA2:26`（2^26=64 MiB）；**extract exit 0**，内容与源逐字节一致 |
| 同上，`-m0=lzma:d=64m -ms=off` | `l -slt` 为 `LZMA:26`；**exit 0**，内容一致 |

代码：`argoseal/third_party/sevenzip/internal/lzma2/reader.go:56-103` 用 uint64 计算字典，超 64 MiB 在 `Reader2Config` 前返回 sentinel；`internal/lzma/reader.go:56-95` 先检查经典 5 B 属性，再以 `lzma.ReaderConfig{DictCap: 64 MiB}` 构造；`internal/dictcap` 定义 64 MiB 常量。`extract_7z_rar.go:99-104` 在解读密码/加密错误前识别 sentinel，包装为资源错误 exit 7。真实边界正例排除了“LZMA2/LZMA1 一律拒绝”或 `DictCap` 静默缩小字典的回归。

`go test -mod=vendor -count=1 -run 'TestExtractRejectsOversized|TestPortableVerifyRejectsOversized|TestSevenZipDictionary|TestExtractPublicInteropFixtures' -v ./cmd/ctzip` 通过，包含字典 helper、两个超限 7z、ZIP 超限 extract/layout 及公共互操作夹具（含普通/BCJ-LZMA2、AES 数据/头加密 7z、WinRAR/7zip AES ZIP、RAR、ZipCrypto 拒绝）。

### 3.2 AES ZIP 256 MiB/成员上限：extract 与 verify 均在缓冲前/认证前拒绝

- 常量与检查：`argoseal/cmd/ctzip/verify_zip_layout.go:28-42` `256 << 20`，只有 `>` 才拒绝；`:102` 在布局遍历前对所有中央目录条目检查；`extract_zip.go:222-235` 在混合检查后、首次 `f.Open()` 前对所有加密普通成员预扫。`PortableVerifyRejects...`/`ExtractRejectsOversized...` 自动测试覆盖。
- 实测：复制公共导出 ZIP，仅将首个加密成员 `README.txt` 的中央目录压缩大小字段改为：
  - `256 MiB + 1`：`ctzip extract` **exit 7**，无 out/staging；`key-unlock --portable ... --reveal` **exit 7**，stdout 空，输出无真实 key。
  - `0xffffffff`：extract 与 verify **exit 7**，无提交、无 key。
  - `256 MiB`（恰好上限）：不被上限误拒；extract 因 HMAC/结构失败 **exit 3**、无提交；verify 因声明长度超过真实布局 **exit 4**、stdout 空、无 key。即边界为包含式，后续必须靠真实数据认证。
  - 声明值比真实密文小 1 B：extract **exit 3**，无提交。yeka 的 SectionReader 以中央目录声明长度限制读取，不能通过“说小”绕过认证或扩大缓冲。
- yeka 仍默认缓冲整段密文（`third_party/yeka-zip/crypto.go:223-253`）；预检只检查声明 `CompressedSize64`，不是总压缩大小、明文总量之外的全局内存/CPU 配额。超限会在分配前被拒，但 ≤256 MiB 的单个成员可消耗数百 MiB，多个合法成员可累计成本。`export-portable` 自检对 >256 MiB 压缩成员现在会在生成 ZIP staging 后失败回滚，这是功能取舍，文档已披露。

### 3.3 仍有风险与文档诚实性

- **R-1（Medium 遗留）**：PPMd、Brotli 等其它 codec 自身内存、7z 头部/entry/stream 数量、多个 coder/folder 合计内存、solid 解压 CPU、KDF 多次派生（LRU 仅 10 项）、总压缩输入/墙钟仍无归档级硬上限。源文件 `third_party/sevenzip/internal/lzma*/reader.go` 只覆盖两类字典；`extract_7z_rar.go` 除字典分类外未新增 CPU/memory budget。CTZIP-HARDENING.md §1、§6 明确承认，**没有把加固夸称 M-2 已关闭**。
- **R-2（Medium 遗留）**：M-3 仅部分缓解；每成员 256 MiB 上限不是“安全内存预算”，无流式重写、无总压缩大小/全进程内存/磁盘 CPU 限制；GUI 与操作同进程，不提供隔离。CTZIP-HARDENING.md §2、§6 明示；GUI.md 也没有承诺资源隔离。
- 7z CRC 复核仍保留（`extract_7z_rar.go` 用 TeeReader 计算 CRC32、检查 Close，再比较 zf.CRC32）；本轮 P0 回归通过，未见 H-1/M-1/L-1/L-2 回退。7z 的 CRC 只检损坏/错口令，不是抗主动篡改 MAC，之前报告的边界仍成立。

### 3.4 fork、vendor 与模块一致性

- `argoseal/go.mod:32`：`replace github.com/bodgit/sevenzip => ./third_party/sevenzip`；`vendor/modules.txt:12,112` 与 yeka replace 均存在。fork 的 `HARDENING.md`、`HARDENING.patch` 记录上游 v1.6.5 来源、修改、复现/还原方法，上游 LICENSE 保留。
- 与 `_gomodcache-hardening/github.com/bodgit/sevenzip@v1.6.5` 对照：上游已有 Go 文件中只改了 `internal/lzma/reader.go`、`internal/lzma2/reader.go`；新增 `internal/dictcap/dictcap.go`、`hardening.go`、对应 `*_test.go` 等。全部非测试 Go 源文件与 `vendor/github.com/bodgit/sevenzip` 哈希一致（0 diff），`vendor/modules.txt` 与 regenerated 版本一致。
- 使用 `go mod vendor -o <自有目录>` 重新生成，共 935 个文件；实际 vendor 933 个；差异只有两份文档：重新生成包含 `github.com/bodgit/sevenzip/HARDENING.md` 与 `HARDENING.patch`，实际 `vendor/github.com/bodgit/sevenzip/` 没有。**L-2 Low**：这说明 checked-in vendor 不是 `go mod vendor` 的逐文件完整快照，尽管全部 Go 代码/模块元数据一致，构建与 `-mod=vendor` 不受影响。建议下次同步这两份文档或从 fork 移除它们，避免声称“完全一致”。
- `go mod tidy -diff` 与 `go mod verify`：`_gomodcache-gui` 不完整/离线失败（`module lookup disabled by GOPROXY=off`），改用工作区已有的 `_gomodcache-hardening` 后 **均 exit 0**，verify 输出 `all modules verified`。`go mod verify` 不能替代对本地 replace 源码的审计/哈希比对；上面的 fork↔vendor diff 单独完成。未把第一次缓存缺失误判为模块内容损坏。

## 4. 实际命令与互操作回归

环境：Go 1.27.5 `_go-toolchain/go/bin/go.exe`，从 `argoseal/` 运行，`GOFLAGS=-mod=vendor`、`GOPROXY=off`、`CGO_ENABLED=0`，TEMP/TMP 指向 `cantong-cipher/design/ctzip-gui-review-scripts/tmp`；测试用 `_gopath-gui`/`_gomodcache-gui`/`_gocache-gui`，模块 tidy/verify 用已填充的 `_gomodcache-hardening`。原始日志均在 `design/ctzip-gui-review-scripts/`。

| 命令 | 结果与证据 |
|---|---|
| `go test -mod=vendor -count=1 ./...` | **exit 0**；argoseal、cmd/argoseal、cmd/ctzip、internal/cantong、internal/privatefs 均 ok；[go-test-all.log](design/ctzip-gui-review-scripts/go-test-all.log) |
| `go vet -mod=vendor ./...` | **exit 0**，无诊断；[go-vet.log](design/ctzip-gui-review-scripts/go-vet.log) |
| `go test -mod=vendor -count=1 -run TestGUI -v ./cmd/ctzip` | **exit 0**；6 个顶层 PASS：CLI/loopback、静态 CSP/认证、browse、run 验证/busy、archive/portable E2E、语言资源/静态卫生；[go-test-gui.log](design/ctzip-gui-review-scripts/go-test-gui.log) |
| `go mod tidy -diff` / `go mod verify`（可用缓存下） | 均 **exit 0** / `all modules verified`；[tidy retry](design/ctzip-gui-review-scripts/go-mod-tidy-diff-retry.log)、[verify retry](design/ctzip-gui-review-scripts/go-mod-verify-retry.log) |
| `go mod vendor -o ...` + 递归 SHA-256 对比 | vendor 生成 exit 0；Go 源/元数据相同，两份 HARDENING 文档差异（L-2）；日志 [vendor-regen.log](design/ctzip-gui-review-scripts/go-mod-vendor-regen.log) 与自有 `vendor-regen/` |
| hardening 聚焦 Go 测试 | **exit 0**：5 个顶层 PASS；[go-test-hardening-focused.log](design/ctzip-gui-review-scripts/go-test-hardening-focused.log) |
| `node --check cmd/ctzip/gui_assets/app.js` | **exit 0** |
| `probe_gui.py` / `probe_hardening.py` | 均完成并写自有 JSON；结果如 §1.2、§3 |
| 非回环真实二进制 | `gui --listen 0.0.0.0:0 --no-open` → **exit 2**，未打印 token/URL；[gui-nonloopback.log](design/ctzip-gui-review-scripts/gui-nonloopback.log) |

### 4.1 夹具探针 22/22（真实二进制）

原 `design/ctzip-interop-fixtures` 未改。将 `candidate_probe.py`、`verify_fixtures.py`、`expected/`、`samples/`、`payload/` 复制到自有 `design/ctzip-gui-review-scripts/interop-copy/`，仅把复制脚本的 WORKSPACE 深度改为 `ROOT.parents[3]` 以定位原二进制和 `argoseal/dist/argoseal.exe`，在自有目录生成 `_work` 与 `results`。结果 [candidate-probe.json](design/ctzip-gui-review-scripts/interop-copy/results/candidate-probe.json)：

- `binary.sha256 = d6d9e529fb2cede7ed1bc338f549737e8495f6ab2f1a1dc4bc9a76492d08005e`，`binary_unchanged_during_probe=true`。
- `extract` **22/22 pass**，`all_extract_checks_passed=true`、`export_ok=true`；独立校验 `verified=true`（脚本内置 AES 读取器 + 7z 21.07）。
- 新导出为 AE-2 AES-256（9 普通成员加密、9 明文目录）；verify-only/summary 不含新 key、zip/ctkey 不含 key；新 key 为 64 小写 hex、与 fixture key/Vault 口令不同；两次篡改检查 exit 3、无 out。
- 该脚本只描述当前 Windows 二进制与 Windows/7z 21.07/内置纯 Python 校验器的互操作；它不替代真实 WinRAR 7.13+、UOS 真机、浏览器或安全审计。

### 4.2 WinRAR 引用证据（非本次独立重跑）

lead 提供的 [CTZIP-WINRAR-CLI-VALIDATION.md](design/CTZIP-WINRAR-CLI-VALIDATION.md) 记录：fixture `ctzip-fixture.portable.zip` SHA-256 `9719f28a…`；**WinRAR 6.00 x64 CLI**（`WinRAR.exe t -ibck`、`x -ibck -y -o+`）exit 0，9 文件/9 目录/2,315 B，全部 9 文件 SHA-256 与 payload 一致。该记录同时注明首次无显式目标尾分隔符/选项的调用曾 exit 10，只有成功调用的形式作互操作证据。**本复核未重新运行 WinRAR**；WinRAR 6.00 是旧版、存在历史漏洞，不能当安全解压目标。真实 GUI 双击/粘贴口令、WinRAR 7.13+ 目标矩阵、UOS/Linux 真机均未测；WinRAR 不能解原生 `.ctar`。

## 5. 发布前仍需完成

1. **内部/实验推送**：当前无需阻断修复；保留 `0.2.0-gui` 实验性标记、资源已部分缓解但未关闭的警告、便携桥降级与未审计声明。可顺手同步 L-2 vendor 文档、在 GUI.md 写明 L-1 自动打开 argv 暴露及单用户前提。
2. **M-2/M-3 完整关闭**：增加 7z 其它 codec/总内存/CPU 时间预算或私有受限 worker；AES ZIP 改流式 HMAC + staging 后只提交或全局限额；对恶意头部、聚合 KDF/多 folder、超大但 ≤256 MiB 的成员做 RSS/墙钟/fuzz 测试。
3. **GUI 真实验收**：真实 Chromium/Firefox/Safari 的目标版本上做 DOM/XSS 回归（恶意归档诊断中的引号/标签/路径、动态错误/语言切换）、焦点/模态框/粘贴/确认/复制/清除/刷新、Windows/Linux/UOS 与 Windows 各 DPI/360px 布局；截图与人工可访问性检查。本次只做静态与 HTTP，不声称真实浏览器通过。
4. **发布级证据**：WinRAR 7.13+ 目标版本 CLI/GUI、UOS/Linux 真机、fuzz、CVE/许可证/供应链审核、外部密码/实现审计；G4/生命周期评审仍不能由 GUI 测试或本次 22/22 互操作通过而关闭。

**最终意见：可推送为内部/实验原型（GUI + 部分加固），未发现新的 Blocker/High；保留 R-1/R-2 两个 Medium 风险与 L-1/L-2 两个非阻断 Low。不得将其宣传为生产级安全 UI、抗不受信归档资源耗尽的沙箱或已完成外部审计。**
