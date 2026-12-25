# Cantong Cipher 0.1.0-prototype — 独立复核报告

> 复核日期：2026-12-26。对象：`cantong` 0.1.0-prototype 源码、构建产物、[实现报告](PROTOTYPE.md) 与 [7z 设计稿](design/CANTONG-7Z-DESIGN.md)。本报告只新增复核文档与 [review-scripts](design/review-scripts/) 下的临时脚本/日志，未修改生产代码、原型代码、依赖或原报告。

> **复核后更新（2026-12-26，F-01/F-02 修复复测）：** 保留下方首次复核的原始发现作为历史，并已就地标注处置状态。**F-01 已修复并复测通过：** 下游提前失败时改为排空剩余 opaque 明文，使 A2Open 正常验证 Footer；本次独立夹具现为完好 Footer exit 6、篡改 Footer exit 3。**F-02 的设计稿对齐说明已添加：** 设计稿头部第 7 行明确其是未冻结研究稿、以 `PROTOTYPE.md` 为准并逐项列出差异，原规格漂移不再构成误导。当前**无未关闭的 Blocker/High/Medium**；仍保留 Low F-03（原型基准原始证据缺口）与 Info F-04（mtime 措辞）。修复后发布物哈希、新增回归测试和复测结果见 §6。

> **路径说明（2026-12-26 后续 CTZIP P0 重构）：** 本报告的源码链接已从旧的 `argoseal/cmd/cantong/` 更新为共享核心 `argoseal/internal/cantong/`；旧 `cmd/cantong/main.go` 仍是薄入口。重构后行号可能漂移，原始发现保留历史价值；当前 CTZIP 新代码复核见 [CTZIP-REVIEW.md](CTZIP-REVIEW.md)。

## 0. 首次复核结论（修复前；当前状态见文首更新与 §6）

- **未发现 Blocker 或 High。** 核心数据路径、tar/path 防线、独立输出预算、私有 staging 与 no-replace 提交的设计与代码总体一致；现有测试与本次独立探针没有发现越界写、覆盖目标、认证失败仍提交或普通篡改被当作成功。
- **发现 1 个 Medium 的行为/说明不符：** 下游因恶意 tar 提前停止时，A2 的后续认证错误会被掩盖，不能支持代码注释中“认证失败总是优先 exit 3”的强断言。**无最终目录、无文件提交绕过**，是错误分类/证明边界问题（F-01）。
- **发现 1 个 Medium 的规格治理问题：** 设计稿的“第一阶段规格”与已交付原型在 CTP1 字段、字典/校验和、默认限额及功能面上不一致，不能把两篇文档合起来当作一份已冻结规范（F-02）。
- 原型基准数字没有保留可复核脚本、清单或原始结果，本次不能独立重现 705,454 B / 476,434 B 等数值；这是证据缺口，不是已证实的数据错误（F-03）。
- **结论：可作为内部/实验性“发布原型”交付，不能作为生产产品、“高安全已实现”或经审计的发布版本。** 对外发布说明前应修正 F-01 的断言或实现、统一 F-02 的规格来源；若宣称压缩效果，需补 F-03 的原始证据。

严重度口径：**Blocker** 阻断任何发布；**High** 可造成越界写、认证绕过、密钥/内容泄露或稳定崩溃；**Medium** 安全断言/规格不成立但未形成上述利用；**Low** 证据或低影响文档问题；**Info** 正面确认/覆盖说明。

## 1. 发现

### F-01 — 原 Medium（已修复）— 下游先报策略错误时，后续 A2 认证失败不保证优先

**复核后状态：已修复并复测通过。** `unpackStream` 不再提前关闭读端，改为排空 opaque 明文后由 `combineUnpackErrors` 优先返回 A2 认证错误；本次独立 unsafe-intact/tampered 夹具和新增回归测试均通过（§6）。下方保留首次复核的原始机制与复现作为历史。

**位置：** [unpack.go:171–176](../argoseal/internal/cantong/unpack.go#L171-L176)、[unpack.go:209–233](../argoseal/internal/cantong/unpack.go#L209-L233)、[a2_stream.go:775–789](../argoseal/a2_stream.go#L775-L789)。

**机制：**

1. 解包器先遇到已认证 tar 中的不安全条目，`extractCTP1Payload` 返回策略错误；调用方用 `errExtractorStopped` 关闭管道（[unpack.go:211–215](../argoseal/internal/cantong/unpack.go#L211-L215)）。
2. 此时 `A2Open` 的 `io.CopyBuffer` 得到写管道错误。`a2OpenWithSuite` 随后调用 `r.Close()` 去读完并验证后续记录/Footer，但**丢弃 `Close` 的返回值**，只返回先前的复制错误（[a2_stream.go:782–787](../argoseal/a2_stream.go#L782-L787)）。
3. `unpackStream` 把 `errExtractorStopped` 改写成 `nil`，所以主 switch 看不到后续的 `ErrAuthentication`，最终返回 tar 策略错误（[unpack.go:216–219](../argoseal/internal/cantong/unpack.go#L216-L219)、[unpack.go:221–233](../argoseal/internal/cantong/unpack.go#L221-L233)）。

**独立复现：** [probe.go](design/review-scripts/probe.go) 用 fast Vault 生成一个本人可正确解包的 A2-S(kind=1) 文件，其 CTP1+xz 内层先放 `../escape.txt`，后面放 2 MiB 随机数据；随后只翻转归档 Footer 的标签字节，未重新认证。运行 [repro-auth-precedence.ps1](design/review-scripts/repro-auth-precedence.ps1)（Windows PowerShell 5.1 下可用 `-ExecutionPolicy Bypass -File`），[日志](design/review-scripts/repro-auth-precedence.log) 为：

```text
tar=2099712 payload=2098774 archive=2100198 footer-tamper-offset=2100191
unsafe-good-footer: exit=6 outExists=False
unsafe-bad-footer: exit=6 outExists=False
```

对照组：独立生成的有效归档仅篡改 Footer 标签，`cantong` exit 3、无输出目录；普通恶意 tar 且 Footer 完好时 exit 6、无输出目录。因此同样是“不安全条目 + 坏 Footer”，结果仍是 6 而不是代码注释承诺的 3。

**影响：** 没有最终 `OUT_DIR` 泄露/覆盖；staging 也在 defer 中清理。但脚本/调用方若依赖“坏认证必定 exit 3”，此归因错误；一个已持有 AK 的错误发送者可能借退出码差异区分下游策略失败与认证失败，即对已认证但恶意输入的错误分类 oracle。该差异不帮助无 AK 攻击者，不足以单独构成认证绕过。

**建议：** 在 `a2OpenWithSuite` 的提前写失败分支保留/返回 `Close` 的认证错误（至少 `errors.Join` 并在 `unpackStream` 优先匹配 `ErrAuthentication`），或将“认证始终优先”的注释与说明降为实际成立的条件。加一个“恶意 tar + 篡改后续记录或 Footer”的回归测试。修复涉及共享 A2 函数时须回归全部既有 A2 测试，不能只改 CLI 文案。

### F-02 — 原 Medium（文档已对齐）— 设计“第一阶段规格”与已交付原型不是同一份规格

**复核后状态：已通过设计稿头部对齐说明处理。** 设计稿新增第 7 行显著声明：本文是未冻结研究稿，实际原型以 `PROTOTYPE.md` 为准；明确列出 CTP1 `flags u8 + reserved[3]`、默认 level 5 的 16 MiB/HashTable4/CRC64/读端 32 MiB、默认 `--max-output` 8 GiB、未交付的 `--compress none`/inspect/selftest、强制 NFC 名称，以及 v4 草案未实现未冻结。下方差异表保留为首次复核的历史依据；这些差异不再是未说明的规格冲突。

| 项目 | 设计稿 | 原型实际 | 影响 |
|---|---|---|---|
| CTP1 字段 | `flags u16 BE` + `reserved u16 BE`（[设计:110–118](design/CANTONG-7Z-DESIGN.md#L110-L118)） | `flags u8` + `reserved 3 B`（[ctp1.go:10–19](../argoseal/internal/cantong/ctp1.go#L10-L19)、[ctp1.go:64–68](../argoseal/internal/cantong/ctp1.go#L64-L68)）；固定字节 `43 54 50 31 01 01 00 00 00 00` | 两者当前都只接受全 0，所以合法 v1 字节恰好相同；但字段边界不同，独立实现/未来非零扩展会歧义 |
| 压缩配置 | 第一阶段固定 8 MiB 字典、显式 CRC32、建议 16 MiB 解码字典上限（[设计:130](design/CANTONG-7Z-DESIGN.md#L130)、[设计:149–151](design/CANTONG-7Z-DESIGN.md#L149-L151)） | 默认 level 5 为 **16 MiB**；1–9 表最大 32 MiB；零值校验和为 **CRC64**；读端 `DictCap=32 MiB`（[xz.go:22–48](../argoseal/internal/cantong/xz.go#L22-L48)、[xz.go:67–85](../argoseal/internal/cantong/xz.go#L67-L85)、[writer.go:44–46](../argoseal/vendor/github.com/ulikunitz/xz/writer.go#L44-L46)） | 内存/压缩结果与设计估算不可直接比较；不是格式兼容性事故 |
| 默认 `--max-output` | 设计提出沿用 64 GiB（[设计:267](design/CANTONG-7Z-DESIGN.md#L267)） | 实现默认 `8 GiB`（[unpack.go:19](../argoseal/internal/cantong/unpack.go#L19)） | 默认资源政策不同，文档读者可能误判上限 |
| 第一版功能面 | `--compress none`/raw pack、`inspect`、`selftest`、`vault init/pub` 为 S1 交付（[设计:91–96](design/CANTONG-7Z-DESIGN.md#L91-L96)、[设计:101](design/CANTONG-7Z-DESIGN.md#L101)、[设计:418–426](design/CANTONG-7Z-DESIGN.md#L418-L426)） | 只实现 `pack`（只写 codec 1）、`unpack`（能显式读 codec 0）、help/version；raw 只能由测试/外部工具造，不能由 `pack` 产出（[main.go:81–108](../argoseal/internal/cantong/main.go#L81-L108)、[main.go:24–27](../argoseal/internal/cantong/main.go#L24-L27)、[PROTOTYPE.md:47–48](PROTOTYPE.md#L47-L48)） | S1 范围并未全部交付；原型报告对此如实承认，但设计稿没有闭环状态表 |
| 路径/Unicode 政策 | 建议不因 OS 规范化，按原始 UTF-8 字节保存（[设计:304](design/CANTONG-7Z-DESIGN.md#L304)） | 强制 NFC，拒绝合法但非 NFC 的 Linux 名字（[tarutil.go:87–89](../argoseal/internal/cantong/tarutil.go#L87-L89)、[PROTOTYPE.md:281](PROTOTYPE.md#L281)） | 实现是更保守的可移植策略，不是注入漏洞；但 Linux 文件名兼容性预期相反 |

**影响：** 安全默认值、压缩行为和一组命令在设计稿/实现报告中说法不同。代码和 `PROTOTYPE.md` 对已交付子集更接近事实；设计稿本身明确标为“研究稿、未实现本设计 Go 代码”（[设计:4–6](design/CANTONG-7Z-DESIGN.md#L4-L6)），因此这不是虚假的“已实现”声明，但若团队把它当第一版验收规范会误判完成度。

**建议：** 冻结一份单一 CTP1 规范并让设计稿链接它；在设计稿顶部加“已被原型替代/尚未实现”的状态表，或直接更新上述字段、默认值与功能面。明确 v0.1 接受协议是 `PROTOTYPE.md` + 代码，设计 v4/BCJ 仍是未实现草案。

### F-03 — Low — 原型压缩/耗时基准未保留可复核输入与原始记录

**位置：** [PROTOTYPE.md:202–236](PROTOTYPE.md#L202-L236)（尤其 207、213–220、228–234）。

**事实与影响：** 报告给出 570 文件 / 9,133,302 B、默认 705,454 B、单份 476,434 B 及墙钟/工作集数字，但没有随交付保留原型专用的基准脚本、逐文件 SHA-256 清单、归档 hash 或原始 JSON/CSV。现有 [design/research/bench.py](design/research/bench.py) 是研究稿中调用原生 `xz`/`zstd` 的较早实验，不是使用 `cantong.exe` 的这份产品基准。当前源码树也没有可定位到当时的固定快照；本次只读核对时 non-vendor `.go` 数量等已与报告的口径不同，无法重建精确的 570 文件输入。

**结论边界：** 所以 705,454 B、476,434 B、时间与峰值是**未独立复现的单次观测**，不能当作可重复测量或产品性能承诺；报告已自行注明单次采样、语料偏向重复文本，且未声称等同原生 xz，这一点是诚实的。它不否定尺寸方向，但不足以供外部复核。

**建议：** 将基准生成/运行脚本、固定成员清单及 hash、每组归档大小与 hash、原始计时/RSS 输出存入 `design/review-scripts/` 或独立证据目录；至少保留重跑一次的输入快照。本次确认的是全部二进制尺寸/hash 可复现（见 §2 证据）。

### F-04 — Info — “零时间”实际编码为 Unix epoch 0

[PROTOTYPE.md:113](PROTOTYPE.md#L113)、[PROTOTYPE.md:189](PROTOTYPE.md#L189) 称 `ModTime` 为“零时间”；Go 的零 `time.Time{}` 写出到 tar 后，独立读取到的 mtime 是 `1970-01-01T00:00:00Z`（epoch 0），不是公元 1 年。确定性和规范化不受影响，只是文档措辞应精确为“固定 epoch 0 / Go 零时间”。

## 2. 重点核查结果与证据

### 2.1 认证、提交顺序与 CTP1

- **通过（结构）：** `pack` 只调用稳定 `A2Seal`，显式 `T1CodecRaw`；`a2SealWithSuite` 将 A2 kind 固定为 opaque，suite 仍是 4（[pack.go:186–188](../argoseal/internal/cantong/pack.go#L186-L188)、[a2_stream.go:465–469](../argoseal/a2_stream.go#L465-L469)、[a2_stream.go:482–484](../argoseal/a2_stream.go#L482-L484)）。A2Seal 选项只有压缩策略，未发现把文件名、内容或 CTP1 写进 A2 公共头的路径。
- **通过（认证前解释）：** A2 数据记录先 `aead.Open` 认证、再 `decodeT1Frame`、再检查限额并放入 `pending`（[a2_stream.go:610–646](../argoseal/a2_stream.go#L610-L646)）；`A2Open` 只通过 `Read` 向外写已认证明文。Footer 的 label、记录数、明文总数及 EOF 检查见 [a2_stream.go:648–690](../argoseal/a2_stream.go#L648-L690)。`T1CodecRaw` 在该路径只接受没有压缩的 T1 帧，不嗅探其他 codec（[t1_codec.go:337–342](../argoseal/t1_codec.go#L337-L342)）。
- **通过（整体提交）：** 解包器先读满 10 B CTP1、按声明 codec 唯一分派、解析 tar 到结束标记、再把所选解码器 drain 到 EOF；只有 tar 之后没有额外字节、且 A2 解密 goroutine 也返回 nil 才返回 nil（[unpack.go:319–345](../argoseal/internal/cantong/unpack.go#L319-L345)、[unpack.go:350–435](../argoseal/internal/cantong/unpack.go#L350-L435)、[unpack.go:185–238](../argoseal/internal/cantong/unpack.go#L185-L238)）。之后才 `RenameNoReplace(staging, absOut)`；失败路径 defer `RemoveAll(staging)`（[unpack.go:141–162](../argoseal/internal/cantong/unpack.go#L141-L162)）。Windows 提交用无 `REPLACE_EXISTING` 的 `MoveFileEx`（[rename_windows.go:12–32](../argoseal/rename_windows.go#L12-L32)），Linux 用 `renameat2(RENAME_NOREPLACE)`（[rename_linux.go:12–24](../argoseal/rename_linux.go#L12-L24)）。
- **通过（不覆盖）：** 目标先 `Lstat` 检查，任意已存在对象（含目录/链接）拒绝 exit 6；实测已有目录内 `keep.txt` 内容不变、无 staging 残留。替换在提交时仍由 no-replace 原语保护。
- **通过（CTP1 解析）：** codec 只接受 0/1；magic、version、flags、reserved 全严格校验；非零标志/保留/未知 codec 均拒绝，无回退（[ctp1.go:50–70](../argoseal/internal/cantong/ctp1.go#L50-L70)）。独立解出的首个 opaque payload 前 10 B 为 `43 54 50 31 01 01 00 00 00 00`，与 pack 声明一致。
- **修复复测：** 首次复核的 F-01 失败点（下游先失败时认证错误不优先）已由 `unpack.go` 的排空+优先级修复关闭；修复后完整回归与独立夹具结果见 §6，未发现新的提交或认证绕过。

### 2.2 限额与压缩炸弹

- `budgetReader` 对**解码后的 tar 字节**逐次扣减，达到预算后再探测 1 B，多 1 B 返回 `ErrResourceLimit`；因此恰好等于上限允许，多一字节拒绝（[unpack.go:273–301](../argoseal/internal/cantong/unpack.go#L273-L301)）。它套在 CTP1/xz/raw 之后、`tar.Reader` 之前，tar 头、文件内容、填充和解压器最终 drain 的数据都经过它（[unpack.go:345–346](../argoseal/internal/cantong/unpack.go#L345-L346)、[unpack.go:428–434](../argoseal/internal/cantong/unpack.go#L428-L434)）。
- `A2Open.MaxOutputBytes` 是另一个计数：opaque T1 输出（CTP1+xz）上限 `max-output + 10`（[unpack.go:187–200](../argoseal/internal/cantong/unpack.go#L187-L200)）。`--max-output` 先限制正数且 ≤ `MaxInt64`，加法不会溢出；A2 自己的边界检查使用溢出安全 helper（[a2_stream.go:634–638](../argoseal/a2_stream.go#L634-L638)）。两个预算口径独立，未发现混用。
- 独立实测：有效归档 tar 流 **102,912 B**、opaque **346 B**。`--max-output 102912` → exit 0 并还原；`102911` → exit 7、无目标/残留；限制 346（等于 opaque 长）与 345 都因解压 tar 需求超过预算而 exit 7、无目标/残留。`102912B` 被当作无此后缀的非法值 → exit 2。
- xz 显式 `ReaderConfig{DictCap: 32<<20, SingleStream: true}`（[xz.go:84–90](../argoseal/internal/cantong/xz.go#L84-L90)）；vendor 实现在每个 block 的 filter 字典大于 cap 时返回 `ErrDictSize`（[lzmafilter.go:62–89](../argoseal/vendor/github.com/ulikunitz/xz/lzmafilter.go#L62-L89)）。`SingleStream` 在 stream 末尾多读 1 B 并要求 EOF，否则 `errUnexpectedData`（[reader.go:100–110](../argoseal/vendor/github.com/ulikunitz/xz/reader.go#L100-L110)）。已有负向测试覆盖多流、tar 尾随、坏 xz 体，本次全套通过。
- tar 条目 1,000,000、跟踪键 1,000,000/64 MiB、名称 1024 B/64 段/255 B 段由 `nameTracker` 在插入前原子预算；这些是常量而非可调 flag（[tarutil.go:127–186](../argoseal/internal/cantong/tarutil.go#L127-L186)、[unpack.go:20–21](../argoseal/internal/cantong/unpack.go#L20-L21)）。没有发现负 size、`int` 截断或重复计数导致放宽预算的路径；只有 64 位发布目标，未做 32 位目标评估。
- **限制仍在：** 没有 RSS/CPU/超时/磁盘配额硬上限；`DictCap` 不是解码输出或总内存上限。标准库 `archive/tar` 会把单条 PAX 扩展头读入内存（最多 1 MiB），随后本实现因非 `path`/过大名字拒绝；不算绕过，但不是流式零缓冲。没有做百万极小条目、深路径或巨型恶意 PAX 的压力/内存测量。

### 2.3 tar/path 安全

- **通过：** [tarutil.go:71–125](../argoseal/internal/cantong/tarutil.go#L71-L125) 拒绝空名、非 UTF-8、非 NFC、绝对路径、`.`/`..`、空段、反斜杠、冒号、NUL/控制字符（含 C1）、Windows 通配字符、段尾空格/点、保留设备名、超长名/段；路径限制在新建 staging 下并二次 `pathWithin`（[unpack.go:370–375](../argoseal/internal/cantong/unpack.go#L370-L375)）。`filepath.Join` 前已有禁止分隔符/盘符的校验。
- **通过：** 只允许普通文件/目录；拒绝符号链接、硬链接、FIFO、字符/块设备、非空 Linkname；只接受 USTAR/PAX，拒绝 Xattrs、除 `path` 外所有 PAXRecords、负大小及非零目录大小（[tarutil.go:221–247](../argoseal/internal/cantong/tarutil.go#L221-L247)）。标准库内部消费的 GNU 长名/PAX 扩展得到 GNU/PAX 或额外记录，最终被格式/类型/记录规则拒绝；恶意用例 26 项全套通过。
- **通过：** 冲突跟踪用 NFC+cases.Fold 的完整 key 与隐式父目录 key，拒绝重复文件/目录、大小写折叠碰撞、文件-目录互换、把文件当父目录、子项先于显式父目录（[tarutil.go:151–215](../argoseal/internal/cantong/tarutil.go#L151-L215)）。解包只用 `MkdirAll(0700)`、`O_CREATE|O_EXCL|O_WRONLY,0600` 创建，不信任 tar mode 设置 setuid/链接（[unpack.go:377–418](../argoseal/internal/cantong/unpack.go#L377-L418)）。
- **通过：** pack 的 `WalkDir` 不跟随链接，`Lstat` 根、逐项检测 symlink/reparse、打开后再以 `SameFile` 核对，仅收普通文件和目录；硬链接当完整普通文件写入，不生成 tar link 类型（[pack.go:265–349](../argoseal/internal/cantong/pack.go#L265-L349)、[platform_windows.go:12–21](../argoseal/internal/cantong/platform_windows.go#L12-L21)）。Windows 源根若为 junction/其他 reparse 拒绝。
- **说明：** 极端并发下源树被本机攻击者替换的 TOCTOU 未压测；实现做了打开后 `SameFile`/size 校验，但报告仍把它列为覆盖缺口，合理。

### 2.4 加密、格式与依赖构建

- **A2 边界：** 没有发现新 A2/X 格式或 T64-2 路径；`A2Inspect` 只读公共头，随后检查 suite=4/version=3/kind=1/transform=0（[unpack.go:102–112](../argoseal/internal/cantong/unpack.go#L102-L112)），再解锁 Vault、构造 staging。A2-X 和 kind=2 负向测试通过。CTP1 与 xz 流仅在 opaque AEAD 明文中。
- **不能证明“仓库其他文件完全没动”：** 当前 `argoseal` 不是 git 工作树，没有基线可做 diff/hash 对比；只能确认读过的 A2 路径没有 cantong 特判，且既有完整测试均通过。报告称“未改 `a2_*.go`”本次无法以版本控制独立证实。
- **xz 风险记录：** [PROTOTYPE.md:104](PROTOTYPE.md#L104)、[PROTOTYPE.md:278](PROTOTYPE.md#L278) 与 [xz.go:16–21](../argoseal/internal/cantong/xz.go#L16-L21) 明确记载 v0.5.18 `BinaryTree` 在本项目 tar 上自解码失败；所有级别的 `WriterConfig.Matcher` 都显式为 `lzma.HashTable4`，无用户可选项（[xz.go:38–48](../argoseal/internal/cantong/xz.go#L38-L48)、[xz.go:67–71](../argoseal/internal/cantong/xz.go#L67-L71)）。记录与配置相符；本次未重建该上游缺陷的复现向量，也未用它做任何输入路径，故不扩大为“整个依赖无缺陷”的结论。
- **依赖：** `go.mod` 仅新增 `github.com/ulikunitz/xz v0.5.18`，既有六个依赖版本未变；vendor `modules.txt` 有 xz 及其 `lzma`、`internal/hash`、`internal/xlog`；LICENSE 是 BSD 风格三条款许可（Copyright 2014–2022 Ulrich Kunitz）。vendor 的 48 个文件与经 `go mod verify` 验证的 GOMODCACHE 源逐字节相同；未复制的是上游测试、示例、命令、`.github` 等非运行必需文件。没有发现运行时代码调用 `os/exec`、CGO import、动态加载。
- **可复现构建：** 用指定 Go 1.27.5、`CGO_ENABLED=0`、`GOFLAGS=-mod=vendor`、`GOPROXY=off`、`-trimpath -ldflags "-s -w"` 重建五个目标，全部 exit 0，SHA-256 与发布清单**逐一完全相同**。发布文件长度也与 [PROTOTYPE.md:242–248](PROTOTYPE.md#L242-L248) 一致。

> **历史记录：** 下表是 F-01 修复**前**首次复核时的产物哈希；修复后二进制已重建，当前哈希见 §6。

| 产物 | 工作树实测 SHA-256 | 重建/清单 | 文件格式 |
|---|---|---|---|
| `cantong-windows-amd64.exe` | `7dc2113549fc6ae15cda9f4ada1a35dcd03926fb4f0579fe64c45768aae32350` | 一致 | `MZ` PE，5,233,152 B |
| `cantong-linux-amd64` | `c5be3e89c56a59748bcdd637dc3bd9d9c042108643a25c81252066d9d5e3b511` | 一致 | ELF64 little-endian，e_machine `0x3e`，4,976,800 B |
| `cantong-linux-arm64` | `ce56914f40353a86815da998b1d2906c7f9cbc3beebf1e80da29e3ca0bbf876d` | 一致 | ELF64 little-endian，e_machine `0xb7`，4,653,216 B |
| `cantong-linux-loong64` | `bad09f6c96e03d358b312b8d72ad0ae74945630679350b73d3ce39043ba61783` | 一致 | ELF64 little-endian，e_machine `0x102`，4,849,824 B |
| `cantong-linux-mips64le` | `9c6047c7bd1f38ff3dbac4240b075bcc551f854ff69b8732883fab0686df8b8d` | 一致 | ELF64 little-endian，e_machine `0x8`，5,505,184 B |

`go version -m` 五个产物均为 go1.27.5、`path argoseal/cmd/cantong`、`mod argoseal (devel)`、`CGO_ENABLED=0`、`-trimpath=true`；依赖列表与报告一致（mlkem768、klauspost/compress v1.17.9、ulikunitz/xz v0.5.18、x/crypto v0.32.0、x/sys v0.29.0、x/text v0.21.0）。**只验证到可构建且 ELF/PE 结构、构建信息正确，四个 Linux 目标均未在实机执行。**

## 3. 实际重跑记录（首次复核，F-01 修复前）

环境：Windows/amd64，指定 `_go-toolchain/go/bin/go.exe`（go1.27.5），`GOPATH/GOMODCACHE/GOCACHE` 指向工作区的 `_gopath-prototype`/`_gomodcache-prototype`/`_gocache-prototype`，`GOPROXY=off`、`GOSUMDB=off`、`GOTOOLCHAIN=local`、`CGO_ENABLED=0`。

| 命令/探针 | 结果 | 留存证据 |
|---|---|---|
| `go test -mod=vendor -count=1 -v ./cmd/cantong` | exit 0，13 个顶层 PASS，**109 个 `--- PASS`，0 FAIL**，7.151 s | [go-test-cantong.log](design/review-scripts/go-test-cantong.log) |
| `go test -mod=vendor -count=1 ./...` | exit 0：`argoseal` 14.983 s、`cmd/argoseal` 3.323 s、`cmd/cantong` 7.450 s、`internal/privatefs` 0.024 s；其余无测试包 | [go-test-all.log](design/review-scripts/go-test-all.log) |
| `go vet -mod=vendor ./...` | exit 0，无诊断 | [go-vet.log](design/review-scripts/go-vet.log) |
| `go mod tidy -diff`、`go mod verify`（离线缓存） | 均 exit 0；无 tidy 差异，`all modules verified` | [go-mod-tidy-diff.log](design/review-scripts/go-mod-tidy-diff.log)、[go-mod-verify.log](design/review-scripts/go-mod-verify.log) |
| 五个目标同标志重建 + `go version -m` + ELF/PE 头 | 全部成功，五个 SHA-256 完全一致；格式与架构字段正确 | 本报告 §2.4 |
| Windows 发布二进制独立 pack→unpack | exit 0；`hello.txt` SHA-256 一致、空目录存在、`sub/b.bin` 长度一致、源多字节 UTF-8 文本正确；A2 独立读取为 header_len 1272、version 3/suite 4/kind 1/transform 0/slots 1；CTP1 与 xz 独立解码成功；tar 102,912 B | 以下手测结果 |
| `--max-output` 边界 | tar 精确 102,912 → 0；-1 → 7；opaque 长 346 与 345 → 7；均无目标/残留 | 以下手测结果 |
| 已存在目录 / Footer 篡改 / 恶意 tar + 篡改 Footer | 已存在 → 6、`keep me` 不变、无 staging；仅坏 Footer → 3、无目标；恶意 tar 好坏 Footer 均 → 6、无目标（F-01） | [repro-auth-precedence.log](design/review-scripts/repro-auth-precedence.log) 及脚本 |

没有运行：`-race`（Windows 需 CGO）、fuzz、百万条目压力、长时间/低磁盘/掉电中断、真实终端无回显提示、Linux/UOS 真机或 QEMU、外部 `xz(1)` 交叉解码、真实旧 A2-KAT 与改动前文件的独立 diff。未开展独立密码学审计。

## 4. 设计稿复核

- **安全表述诚实。** 设计稿明确“高安全 + 高压缩”是目标不是现状，未有 G3/G4/G5、未有外部审计、T64-2 不进数据路径（[设计:4–6](design/CANTONG-7Z-DESIGN.md#L4-L6)、[设计:14](design/CANTONG-7Z-DESIGN.md#L14)、[设计:253](design/CANTONG-7Z-DESIGN.md#L253)、[设计:444–446](design/CANTONG-7Z-DESIGN.md#L444-L446)）；实现报告也有“未经审计、不是生产或已证明安全”限制（[PROTOTYPE.md:3](PROTOTYPE.md#L3)、[PROTOTYPE.md:276](PROTOTYPE.md#L276)）。未发现“高安全已实现/抗量子/军用级/已审计”的过度声称。
- **UOS 架构说法有可核对来源，未发现错误。** 本次读取了设计稿引用的 [Go PortingPolicy](https://go.dev/wiki/PortingPolicy)（first-class 列表含 linux/amd64、linux/arm64，不含 loong64/mips64le）、[Go MinimumRequirements](https://go.dev/wiki/MinimumRequirements)（mips64le 4.1 已知失败/4.8 可用；loong64 内核 5.19+）、[Loongnix Golang FAQ](https://docs.loongnix.cn/golang/faq.html)（上游二进制 ABI 2.0，ABI 1.0 面向旧 4.19 UOS/麒麟等，需对应工具链）以及 [统信 V25 FAQ](https://faq.uniontech.com/desktopv25/e27f/1261)（列 AMD64/ARM64/LoongArch/SW64，并给 mips64el/loongarch64 选包说明）。本机 `go tool dist list` 也没有 `linux/sw64`，有 `linux/loong64`、`linux/mips64le`、`linux/riscv64`。设计稿已明确把 loong64/mips64le 列为条件验收、sw64 不发布，并说未做 UOS 真机测试（[设计:5–6](design/CANTONG-7Z-DESIGN.md#L5-L6)、[设计:287–297](design/CANTONG-7Z-DESIGN.md#L287-L297)）；这一边界与来源一致。**这些是公开资料与本机交叉编译核对，不是 UOS 实机兼容性结论。**
- **7z/LZMA2/BCJ 未发现过度承诺。** 设计稿把 LZMA2 当第一阶段 P0、BCJ 当需净收益与真机证据的可选后续、BCJ2/Delta/PPMd 等排除，并把 xz 纯 Go 实现与原生 `xz -6` 的性能/字节数明确区分（[设计:43–57](design/CANTONG-7Z-DESIGN.md#L43-L57)、[设计:148–152](design/CANTONG-7Z-DESIGN.md#L148-L152)、[设计:307–408](design/CANTONG-7Z-DESIGN.md#L307-L408)）。x86 BCJ −3.15% 与合成 PCM Delta +0.88% 只称局部探针，未外推到 ARM64/V4 默认或实际产品；未发现恶意夸大。本次未重新逐条核验 7z 的所有细节或复算原生 xz 探针。
- **首次复核的主要设计问题是状态/规格漂移（F-02），不是安全宣称。** 其中 CTP1 字段边界和默认资源值若复制到其他实现会产生实质歧义，应在冻结 v0.1 前统一。**复核后已由设计稿头部对齐说明处理，见 F-02 状态与 §6.2。**

## 5. 发布意见与复核边界

**建议处置顺序：**

1. 发布前：修 F-01 或把“认证优先”的承诺改准确，并保留回归用例；统一 F-02 的单一规范来源，至少修正 CTP1 字段表与默认值。**（复核后：两项均已处理，见 §6）**
2. 若要对外引用压缩收益：补 F-03 的输入清单/原始结果（或把数字明确降为不可外部复核的探索性观察）。
3. 继续维持“reference/prototype、未审计、未 UOS 实机、无高安全认证”的定位。当前证据支持做实验性原型分发，不支持生产、安全认证或“UOS 全架构支持”发布。

**本次覆盖限制：** 只读了列出的实现/相关 A2、XZ reader、privatefs rename、测试与设计文档，不等于对整个仓库逐行审计；没有 git 基线，不能证明工作区其他文件未被历史改动；未做独立密码学审计；未在 Linux/UOS 运行任何发布二进制；未复现 BinaryTree 上游缺陷或原型基准的精确数值；不声称已覆盖所有恶意 tar/xz 语法或所有资源耗尽情形。

## 6. 复核后更新：F-01 修复复测与 F-02 文档对齐（2026-12-26 后续）

### 6.1 F-01 修复核对与复测

- **代码处置与范围：** `unpackStream` 在解包器提前返回错误后不再对读端 `CloseWithError`，而是 `io.Copy(io.Discard, pr)` 排空剩余 opaque 明文，让 A2Open 正常到达 Footer/EOF 的认证路径；随后 `combineUnpackErrors` 优先返回 `ErrAuthentication`，保留原本的安全/本地错误分类（[unpack.go:172–250](../argoseal/internal/cantong/unpack.go#L172-L250)）。排空只消费 A2 已认证的 opaque 字节，受既有 `A2Open.MaxOutputBytes` 限制，不新增解压/解析路径，也不改变最终目录只在成功验证后提交的顺序。若 A2 自己先因 opaque 限额/截断停止，则没有可用的 Footer 认证结果；此时保留原来的策略或 A2 资源/结构错误，不误报认证成功或失败。
- **新增回归：** [error_precedence_test.go:43–196](../argoseal/internal/cantong/error_precedence_test.go#L43-L196) 覆盖有效控制组、提前策略拒绝、坏 CTP1、坏 xz、达到输出限额五类，每类同时测 Footer 完好保留原退出码与 Footer 篡改升为 exit 3；[error_precedence_test.go:198–253](../argoseal/internal/cantong/error_precedence_test.go#L198-L253) 直接固定错误优先级，包括认证优先于策略/格式/限额，以及非认证时保留策略/本地 CLI 错误。
- **本次重跑 `go test -mod=vendor -count=1 -v ./cmd/cantong`：** exit 0，**15 个顶层 PASS、129 个 PASS 事件、0 FAIL**，10.044 s；新增两个顶层测试 `TestEarlyExtractorFailuresSurfaceFooterAuthentication`、`TestCombineUnpackErrors` 均 PASS。见 [after-f01 测试日志](design/review-scripts/go-test-cantong-after-f01.log)。
- **本次重跑全仓 `go test -mod=vendor -count=1 ./...`：** exit 0（`argoseal` 14.749 s、`cmd/argoseal` 3.237 s、`cmd/cantong` 9.808 s、`internal/privatefs` 0.027 s）。**`go vet -mod=vendor ./...`：** exit 0。见 [全仓日志](design/review-scripts/go-test-all-after-f01.log)、[vet 日志](design/review-scripts/go-vet-after-f01.log)。
- **本次用更新后的发布 Windows 二进制重跑原独立夹具**（[repro-auth-precedence.ps1](design/review-scripts/repro-auth-precedence.ps1)，随机噪声每次不同，仅退出分类有意义）：[after-f01 日志](design/review-scripts/repro-auth-precedence-after-f01.log)：

```text
tar=2099712 payload=2098786 archive=2100210 footer-tamper-offset=2100203
unsafe-good-footer: exit=6 outExists=False
unsafe-bad-footer: exit=3 outExists=False
```

即首次 F-01 的失败场景（恶意 tar 提前被拒 + Footer 篡改）现在正确归因为认证失败；Footer 完好时仍按不安全 tar 拒绝，两种均无最终目录，脚本退出 0。**F-01 关闭。**

### 6.2 F-02 状态与修复后发布物

- 已重读 [设计稿头部第 7 行](design/CANTONG-7Z-DESIGN.md#L7)：显著声明研究稿未冻结、以 [PROTOTYPE.md](PROTOTYPE.md) 为准，并明确列明 CTP1、默认字典/匹配器/校验和、读端上限、`--max-output`、未交付功能、NFC 策略和 v4 未实现等差异。下方首次复核的差异事实仍成立，但**已不再是无说明的规格冲突，F-02 按文档对齐关闭**。若将来冻结 v0.1，仍建议把 CTP1 等规范收敛为一份独立规范；这不阻塞当前研究原型。
- **修复后 5 个发布物与 `SHA256SUMS-cantong.txt` 一致，长度与修复前相同；哈希全部更新如下：**

| 修复后产物 | 当前 SHA-256 |
|---|---|
| `cantong-windows-amd64.exe` | `c0efe0ac97acd0d74529093ff7450656bdcef91c112a715ef9b98427461bc1d3` |
| `cantong-linux-amd64` | `c3b227e7b7d3c24a14d18f2691a97c54aabff0c54545cd053b5c45499a4e97f3` |
| `cantong-linux-arm64` | `3f2d106ca8f9fcf6467be198e9001bb616da110f08fdd0b9e4974de54f828ec5` |
| `cantong-linux-loong64` | `efae12d738755bcbd2dbd435c778f240e42fac30fb768744512e258224051f5b` |
| `cantong-linux-mips64le` | `73a132ea0b3ecf8ffb893f4281b41078181c9fb0be636d8847c12207cf3f4369` |

  （首次复核的旧哈希保留在 §2.4，仅作历史对照；本次未再次独立重建五个新产物，已核对文件大小、清单及 Windows 新产物的实际复测行为。）
- **修复后结论：** 未关闭的只剩 **Low F-03（原型基准原始证据缺口）** 与 **Info F-04（mtime 措辞）**；无 Blocker/High/Medium。可作为内部/实验性发布原型；仍不是生产产品、未经外部审计，也没有 UOS/Linux 实机运行证据。此前列出的覆盖限制继续适用。
