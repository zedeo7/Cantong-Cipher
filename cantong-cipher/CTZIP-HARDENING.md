# CTZIP P0 M-2 / M-3 资源上限加固报告

日期：2026-12-26。实现者：ctzip-hardening。范围：`argoseal/cmd/ctzip` 的 ZIP/7z
读取适配、本地 sevenzip fork 及相关回归测试。未修改 `main.go`、`gui*`、`gui_assets/`、
`README`/`ROADMAP`、design 文档，也未修改或重建任何旧 `cantong-*` 二进制。

## 1. 结论

| 项目 | 本轮结果 | 是否关闭 |
|---|---|---|
| M-2 7z 字典/KDF/内存/CPU 无硬上限 | LZMA/LZMA2 字典按 coder 设 64 MiB 上限并在分配前拒绝；AES 7z KDF 的每 derivation `2^24` 上限在 v1.6.5 已存在，本轮确认未改。 | **部分缓解，未关闭**：PPMd、其它方法、7z 头部解析、solid 流/CPU 总量、多个 coder/folder 的合计内存仍无硬上限。 |
| M-3 AES ZIP 认证前整段密文缓冲 | 进入 yeka/zip 之前按中央目录声明压缩大小做固定 256 MiB/成员预检；通用 yeka `extract` 和 `verifyPortableZIP` 所用的 layout 校验都覆盖。超限 exit 7，不写 staging、不提交。 | **有界化/部分缓解，未关闭**：仍保留整段缓冲，只是单成员声明大小有上限；没有流式重写，没有全 ZIP 总压缩量或全局进程内存上限。 |

没有新增 CLI flag，没有升级七个第三方库的版本，也没有改变正常归档的格式或成功路径。
仓库内现有 Go 互操作回归全部通过（含同一组 9 文件夹具）；独立 Python 探针的
22/22 计数本轮未重跑（见 §5）。ctzip-gui 已在 03:25–03:26 用包含本任务最终生产
文件的源码重建了 5 个 `ctzip-*` 二进制并更新校验和清单（详见 §7）；本任务自身没有
写任何发布二进制。

## 2. M-3：AES ZIP 认证前密文缓冲

### 2.1 固定上限与理由

`maxEncryptedZIPMemberCompressedBytes = 256 << 20`（256 MiB，268,435,456 字节），
语义是**单个 ZIP 成员由中央目录声明的压缩大小**。超限拒绝而不是截断读取。

- 选择 256 MiB 而非 128 MiB：这是 P0 实验原型的缓解上限，既要显著压低原先约 1 GiB
  成员即可撑爆进程的内存面，也要给 `export-portable` 的较大但正常成员留出余量；
  128 MiB 会更紧，但更容易让大文件导出在自检阶段失败。256 MiB 仍不是“安全内存预算”。
- 与 `--max-output` 独立：`--max-output` 只限制最终写入/解码后的普通文件内容总量；
  一个归档可以声明很小的明文却包含更大的压缩密文，`--max-output` 不能阻止 yeka
  先缓冲它。本轮用压缩大小上限单独约束这一步；没有改动 `--max-output` 的语义。
- 只是**每成员**上限，不是全 ZIP 总压缩大小上限，也不是 yeka 缓冲的全局内存安全证明。

### 2.2 落点

1. `argoseal/cmd/ctzip/verify_zip_layout.go`
   - 新增常量 `maxEncryptedZIPMemberCompressedBytes` 与 `checkZIPEntryCompressedSize`。
   - `validatePortableZIPLayout` 在 `stdzip.OpenReader` 得到中央目录后、读取本地头/描述符
     与任何成员数据之前，遍历 `cr.File` 检查 `CompressedSize64`；超限返回
     `wrappedResource`（exit 7）。
   - `verifyPortableZIP` 第一步就调用 `validatePortableZIPLayout`（`portable.go` 无需改动，
     因此本轮未写该文件）；`export-portable` 的自检和 `key-unlock --portable` 的校验
     都走这条路径。
2. `argoseal/cmd/ctzip/extract_zip.go`
   - 通用 `extract` 的加密 ZIP/yeka 分支：在既有混合加密/明文检查之后、**第一次
     `f.Open()` 之前**，单独预扫所有加密普通成员并检查 `CompressedSize64`；超限在
     任何 staging 写入之前返回 `wrappedResource`（exit 7）。
   - 普通未加密 ZIP 仍走 `archive/zip`，不经过 yeka 缓冲，不受此上限影响。
   - 未启用 `DeferAuth`；先 HMAC 后放出明文的顺序不变。

### 2.3 头部说谎与边界

- 上限读的是中央目录声明值。yeka 的 `newDecryptionReader` 用这个值计算
  `dataLen` 并用 `io.SectionReader` 限制读取，实际进入 `io.Copy(a.buf, a.data)` 的字节
  不会超过声明长度。因此把中央目录压缩大小改小不会绕过缓冲上限。
- 声明值小于真实成员长度时，yeka 只认证声明的长度，HMAC 对不上就失败。回归测试
  把一个 79 字节密文成员的声明值改为 78：`extract` 非 0 失败、无输出目录、无 staging
  残留（`TestExtractRejectsOversizedDeclaredAESZIPMember` 的后半段）。
- 声明值大于实际数据时，读取/认证会失败；预检在读取前就拒绝，更不会分配该大小。
- 因为预检在所有成员打开之前执行，过大的成员会让整个归档以资源错误失败，而不是
  先写入前面成员再中途失败。

## 3. M-2：7z 字典 / KDF / 内存 / CPU

### 3.1 采用可复现的本地 replace，而不是只改 vendor

`vendor/github.com/bodgit/sevenzip` 是 `go mod vendor` 生成物，直接改会被覆盖。本轮把
上游 `github.com/bodgit/sevenzip@v1.6.5`（commit
`dcfc72a0ee9f527c55521f44ffdf1c31b732e256`，module sum
`h1:7H7BxgmeX0j6UX42lH+KXQ92WgMQJ49DoocFdfHbCng=`）完整复制到
`argoseal/third_party/sevenzip`，加最小修改，并在 `argoseal/go.mod` 增加：

```text
replace github.com/bodgit/sevenzip => ./third_party/sevenzip
```

随后运行 `go mod tidy` 与 `go mod vendor` 同步 `go.sum`、`vendor/modules.txt` 及
`vendor/github.com/bodgit/sevenzip`。`go mod tidy -diff` 为 exit 0，`go mod verify`
为 `all modules verified`；vendor 与 fork 的 28 个非测试 Go 源文件哈希一致。

补丁、复现和还原步骤见
`argoseal/third_party/sevenzip/HARDENING.md` 与 `HARDENING.patch`。修改的 fork 文件：

- `internal/dictcap/dictcap.go`（新增）：64 MiB 常量与 `ErrDictionaryTooLarge`。
- `internal/lzma2/reader.go`：`DictionarySize` 用 `uint64` 解码属性；超过 64 MiB
  在构造 `lzma.Reader2Config` **之前**返回可 `errors.Is` 的错误。
- `internal/lzma/reader.go`：先解析 5 字节 classic LZMA 属性里的 little-endian
  `uint32` 字典；超限返回同一 sentinel。构造时使用
  `lzma.ReaderConfig{DictCap: 64 MiB}.NewReader(...)`。
- `hardening.go`（新增）：重导出 `MaxDictionarySize`、`ErrDictionaryTooLarge` 及两个
  属性解码辅助函数，供 CTZIP 分类错误和测试使用。
- `internal/lzma/hardening_test.go`、`internal/lzma2/hardening_test.go`（新增）：
  边界解码与构造器拒绝（不分配大字典）。

没有修改或升级上游版本；`internal/aes7z/key.go` 保持 v1.6.5 原样。

### 3.2 上限与 `DictCap` 语义

固定上限选择 **64 MiB / 每个 LZMA 或 LZMA2 coder**。

- LZMA2：属性字节 28 解码为恰好 64 MiB（允许）；29 为 96 MiB、40 为 4 GiB（拒绝）。
  这个检查在 `Reader2Config` 构造前完成，因此不会按超限值分配。
- LZMA1：经典 LZMA 属性为 1 字节属性 + 4 字节小端字典大小。`ulikunitz/xz v0.5.18`
  的 `lzma.ReaderConfig.DictCap` 是**上限**：`NewReader` 读取流头后，若编码字典
  大于 `DictCap` 会返回 `*lzma.ErrDictSize`，不会缩小字典继续解；未超限时按流头
  声明的字典（或更小的流大小）解码。因此本地 fork 既先给出明确 sentinel，又用
  xz 的检查作为第二道保险，避免“悄悄缩小 `DictCap` 解出错误数据”。
- 重复/分层的 coder 各自最多 64 MiB；该上限是“每 coder 字典分配”，不是每归档、
  每进程或每文件夹的总内存。
- 旧 `7z l -slt` 抽查显示现有明文/仅数据加密 7z 夹具使用 `LZMA2:12` 或 `Copy`，
  远低于 64 MiB；所有现有夹具回归通过，未改动正常归档兼容性。

### 3.3 KDF 与错误分类

- 上游 v1.6.5 的 `internal/aes7z/key.go` 已有 `maxCyclesPower = 24`；`cycles > 24`
  返回 `errCyclesPowerTooLarge`，`0x3f` 为 raw 模式。该上限原始 vendor 就存在，
  不是本轮新增，也未被本轮修改。它是**每次推导**上限，不是整个归档的 KDF/CPU 总预算。
- `argoseal/cmd/ctzip/extract_7z_rar.go` 的 `sevenZipReadError` 在解读
  `ReadError.Encrypted` 之前先识别 `sevenzip.ErrDictionaryTooLarge`，包装为
  `wrappedResource`（exit 7）。因此即使超大字典 coder 位于 AES 层之后，也报告
  资源上限而不是“口令错误”。
- 没有改变正常口令路径、CRC32 复核、条目名/类型检查或 `--max-output`。

## 4. 新测试与夹具

新增 `argoseal/cmd/ctzip/p0_hardening_test.go`：

1. `TestSevenZipDictionaryLimitHelpers`：LZMA2 属性 28（64 MiB，允许）、29（96 MiB）、
   40（4 GiB）；LZMA1 64 MiB（允许）、64 MiB+1、`0xffffffff`；非法/过短属性仍为
   普通格式错误而不是资源 sentinel。仅做算术，不分配大字典。
2. `TestExtractRejectsOversizedSevenZipDictionaries`：用 7-Zip 21.07 生成的两个真实
   小归档 `testdata/hardening/lzma2_dict96m.7z`（10,282 B，逻辑展开 66 MiB，
   coder 声明 `LZMA2:96m`）和 `lzma1_dict66m.7z`（9,962 B，逻辑展开 66 MiB，
   coder 声明 `LZMA:66m`）。`ctzip extract` 均 exit 7，诊断含“资源上限”“字典”
   和声明字节数，不创建输出目录、不残留 staging。夹具只含高度可压缩数据，
   测试在解码前因属性被拒绝，不会实际分配 96/66 MiB 字典。
3. `TestExtractRejectsOversizedDeclaredAESZIPMember`：把现有 AES-256 ZIP 首个加密
   成员的中央目录 `CompressedSize64` 改成 `256 MiB + 1`（其余字节不动），
   有正确 `--password-file` 时 `extract` 仍 exit 7，无输出、无 staging。
   同一测试还会把 79 字节成员声明改为 78，确认“头部说小”不能绕过认证，仍非 0
   失败且不提交。
4. `TestPortableVerifyRejectsOversizedDeclaredCompressedMember`：真实
   `export-portable` 后，把便携 ZIP 首个加密成员中央目录压缩大小改成
   `256 MiB + 1`；`key-unlock --portable ... --reveal` exit 7，不泄露 Bridge Key。
   这覆盖 `verifyPortableZIP -> validatePortableZIPLayout -> yeka.OpenReader` 的顺序。
5. fork 内包的单元测试还直接调用 `lzma2.NewReader` / `lzma.NewReader` 的超限属性，
   断言返回 `*ReadError` 之前的 sentinel，证明构造器在分配前拒绝。

没有为了测试分配 96/256 MiB 的缓冲区；AES ZIP 用例只修改一个 4 字节声明字段。

## 5. 验证结果

环境：Windows amd64、Go 1.27.5（`..\_go-toolchain\go\bin\go.exe`）、
`-mod=vendor`、工作区内 TEMP/TMP 与独立 hardening 缓存。以下最终复跑结果已落盘到
`_tmp-hardening/hardening-*.log`（临时验证目录，不属于交付）：

| 命令 | 结果 |
|---|---|
| `go test -mod=vendor -count=1 ./...`（argoseal） | **exit 0**；`argoseal`、`cmd/argoseal`、`cmd/ctzip`、`internal/cantong`、`internal/privatefs` 全部 ok，其它包无测试。 |
| `go vet -mod=vendor ./...` | **exit 0**，无诊断。 |
| `go test -mod=vendor -count=1 -run TestExtractPublicInteropFixtures -v ./cmd/ctzip` | **exit 0**；10 个正向格式子测试全部 PASS：plain/BCJ-LZMA2 7z、AES 数据/头加密 7z、7-Zip 与 WinRAR AES ZIP、plain/RAR5 等；ZipCrypto 负向仍按原测试拒绝。 |
| `go test -count=1 -v ./internal/lzma ./internal/lzma2`（在 `third_party/sevenzip` 模块内） | **exit 0**；新增字典边界/构造器拒绝测试均 PASS（另含上游 lzma2 `TestNewReader`）。 |
| `go mod tidy -diff`（argoseal） | **exit 0**；`go mod verify` 为 `all modules verified`。 |

说明：共享的 `design/ctzip-interop-fixtures/_work` 当时有并发占用，本轮没有重跑
独立 Python `candidate_probe.py`；同一批 9 文件夹具已通过上面的 Go 互操作回归。
没有做真实 WinRAR/UOS 真机、fuzz、墙钟/RSS 压测，也未声称完成这些。

## 6. 仍未解决的资源风险（不得声称 M-2/M-3 已完全关闭）

### M-3

- 仍是先整段缓冲再认证（这是保留先验签后释放的 P0 设计），没有改成流式 HMAC +
  私有 staging 后提交。256 MiB 只是让单成员不再无上限；一次非法/恶意归档仍可让
  进程申请数百 MiB。
- 这是**声明压缩大小**的上限，不是全 ZIP 总压缩字节、解压 CPU、磁盘 I/O 或
  wall-clock 上限；拥有很多成员的归档仍可逐个花费 256 MiB 以内的缓冲与大量时间。
- 不是全局内存安全：`bytes.Buffer` 增长时可能短暂同时持有旧/新底层数组，Go
  堆/GC 保留的高水位、运行时和其它并发工作（含同进程 GUI）都不在该上限内。
- `export-portable` 对单个压缩成员超过 256 MiB 的可信源现在会在自检阶段以 exit 7
  失败并回滚（这是有界化的代价）；文档/`--help` 如提及“可导任意大文件”需注明此限制。
- 本次只在两处 yeka 缓冲入口设置上限：通用加密 `extract` 与 `verifyPortableZIP`/
  layout；未发现其它读取加密 ZIP 的入口，但未做全仓 fuzz 或未来新入口的自动拦截。

### M-2

- 仅有 LZMA/LZMA2 的**每 coder 字典** 64 MiB 上限。PPMd 内存、其它 codec 的
  内部内存、7z 头部解析（大量条目/流/folder、头部解码缓冲）、多 coder/多 folder
  合计分配仍没有 CTZIP 自己的硬上限；`Extractor` 的已有条目/输出预算在解析之后
  才生效，不能覆盖这些分配。
- `--max-output` 只计实际写入的普通文件字节；solid 流为到达目标成员仍可能解码
  前面数据，7z 解码 CPU、墙钟时间和总压缩输入大小没有硬上限，也没有超时/进程隔离。
- AES KDF 的 `2^24` 是每次推导上限；多个不同 salt/成员可重复推导，LRU 缓存只有
  10 项，所以聚合 KDF CPU 仍无归档级上限。RAR 的 32 MiB 字典上限是既有行为，
  本轮未改，RAR KDF/CPU 也不在本次加固内。
- 结论仍是：**不要把通用 `extract` 当作可抗恶意 7z/AES ZIP 的资源隔离沙箱**。
  发布前仍需 fuzz、私有 worker + 内存/CPU/墙钟限额、或改为真正的流式认证。

## 7. 修改文件与重建清单

本轮写入/生成的交付文件：

- `argoseal/cmd/ctzip/extract_zip.go`、`extract_7z_rar.go`、`verify_zip_layout.go`
- `argoseal/cmd/ctzip/p0_hardening_test.go`
- `argoseal/cmd/ctzip/testdata/hardening/lzma2_dict96m.7z`、`lzma1_dict66m.7z`
- `argoseal/third_party/sevenzip/` 的 fork 文件、`HARDENING.patch`、`HARDENING.md`
  及测试；`argoseal/go.mod` 的 replace；由 `go mod tidy`/`go mod vendor` 同步的
  `go.sum`、`vendor/modules.txt`、`vendor/github.com/bodgit/sevenzip/**`
- 本报告 `cantong-cipher/CTZIP-HARDENING.md`

**二进制重建状态**（4 个 Linux ELF + 1 个 Windows PE；旧 `cantong-*` 不动）：

```text
cantong-cipher/bin/ctzip-windows-amd64.exe
cantong-cipher/bin/ctzip-linux-amd64
cantong-cipher/bin/ctzip-linux-arm64
cantong-cipher/bin/ctzip-linux-loong64
cantong-cipher/bin/ctzip-linux-mips64le
```

ctzip-gui 报告并已由本任务核验：上述 5 个产物构建于 2026-12-26
03:25:30–03:26:02，晚于本任务生产 Go 文件的最后修改时间（`verify_zip_layout.go`
03:23:22；`extract_zip.go` 03:19:59；`extract_7z_rar.go` 03:21:07），因此包含本任务
的最终加固代码；`bin/SHA256SUMS-ctzip.txt` 中五条 SHA-256 与现有文件逐一用
`Get-FileHash` 复核，**0 个不一致**。这些产物同时包含 ctzip-gui 的 GUI 分派/资源
变更。**本任务之后未再修改 `cmd/ctzip` 生产 Go 文件，lead 无需仅因本任务再次重建**；
若随后还有生产源码修改，仍需重新构建并更新校验和。交付后还需 lead 请独立复核者
复评；review 报告未被本任务修改。
