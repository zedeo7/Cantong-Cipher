# 02 T1 压缩层：纯 Go 方案调研、实测与格式建议

> 角色：高压缩后端工程（compression-engineer）。日期：2026-12-25。
> 环境：AMD Ryzen 9 5900X（12C24T）、Windows 10 19045、Go 1.20.14 windows/amd64；单进程、串行测量、无并行压缩参数。
> 范围：只读 `argoseal/README.md`、`docs/SPEC.md` 及同目录 01/03 草稿；**未改 A1 生产代码、go.mod 或现有文档**。所有实验代码与结果在 `argoseal/lab-t1/`。
> 关联：`design-t1/01-tensor-design.md` §5.4/§5.5、`design-t1/03-redteam.md` §2。01/03 目前主张“1 MiB 记录、仅 raw/raw-DEFLATE”。本文数据支持其“逐帧认证后再解压”的边界，但表明只上 DEFLATE 会损失相当多的压缩率；是否引入 zstd 见 §6 的明确取舍。

## 0. 结论摘要

1. **Go 1.20 可用的候选**：`github.com/klauspost/compress v1.17.9`（zstd）、`github.com/ulikunitz/xz v0.5.18`（xz/LZMA2）、`github.com/andybalholm/brotli v1.1.1`、标准库 `compress/flate` 均在 Go 1.20.14 下成功编译并通过往返。`go.mod` 直接 `require` 这三个模块即可（见 §2.5）。
2. **压缩率排序（本语料总体，40 个样本字节求和）**：brotli-11 0.4454 最高；xz-0 0.4686、xz-6 0.4805、brotli-9 0.4858、zstd-19 0.5007、flate-9 0.5024、zstd-9 0.5145、zstd-3 0.5379 依次（`xz-9≈xz-6`）。耗时大体相反：zstd-19 总 3.9 s、flate-9 2.3 s、xz-0 11.2 s、brotli-11 205 s。**zstd-19 是“接近高压缩率 + 解码很快 + 内存可控”的折中点；brotli-11 不值得默认启用；xz-0（小字典）出乎意料地优于 xz-6/xz-9，不能假设字典越大越好。**具体见 §4。
3. **`auto` 选码器值得与否取决于候选集和边界**：每块尝试 `{raw, zstd-19, xz-6, brotli-9}` 并选最小，在**该候选集内**不会更差，随机/已压缩数据由 `raw` 回退；但它会输给候选集外的 xz-0 / brotli-11（如 8 MiB `lowrank` auto-whole 0.8581 vs xz-0 0.8000；`image` 0.6938 vs brotli-11 0.6032）。代价是编码端要对每块做完所有候选，随机数据也要跑完才回退 raw。**解码端绝不按内容猜测或失败回退**，只按已认证的 codec id 选唯一解码器。
4. **解码器不可信**：实测 brotli-9 对少 1 字节的流返回 `nil` 错误且少解 1 字节；flate-9 对尾随 4 个零字节、拼接第二个流都返回成功；zstd-19 自动拼接两帧并返回 2 倍明文；zstd/brotli 对翻转 1 字节可以“成功”或报普通错误。**结论：压缩器自带的 CRC 不是认证；必须 AEAD 认证 → 检查 `decoded_len` 恰好 → 检查消费完/单帧 → 才释放明文。** 旧式“解码器没报错就算成功”的设计全部不合格。
5. **资源控制差异很大**：zstd 可用 `WithDecoderMaxWindow`，xz 可用 `ReaderConfig.DictCap`，flate 固定 32 KiB 窗口；**brotli v1.1.1 解码器没有任何调用者窗口/内存上限**，源码还接受 30-bit 大窗口（最大 1 GiB 环形缓冲）。因此 brotli 只适合作为显式、受控的“最大压缩”选项，不能进入默认自动集合，除非锁定并审计一条限制窗口的实现路径。
6. **格式推荐（详见 §6）**：
   - **C2（推荐与 01/03 融合）**：保持 T1 的 1 MiB 原始块与“先认证、再解压”；每帧认证明文内放 `Frame = version || codec_id || flags || decoded_len || payload`；默认 `balanced = auto{raw, DEFLATE-9, zstd-19}`（按认证帧大小选最小，平局 raw→DEFLATE→zstd）。不改变 KDF、nonce、链式 tag、Footer 语义；只把压缩后的表示放进帧。
   - **C1（最保守）**：同结构，但只允许 `raw` 与 raw DEFLATE（01/03 现稿）；实现面/依赖最小，压缩率损失见 §4 的 flate 列。
   - **C3（最大压缩，暂不作为默认）**：8 MiB 独立压缩块、`auto{raw, zstd-19, xz-0, brotli-11}`（需要先给 brotli 加窗口上限 wrapper；实测显示 xz-0/brotli-11 才是更高上限，xz-6/brotli-9 不是），需要扩大认证记录或跨多条记录持有一个压缩块；比 C2 高若干个百分点，但内存、每帧语义和实现复杂度上升。
7. **不建议**：整文件只用一个压缩器后套 A1 的 1 MiB 加密记录作为默认（改动小但 auto 需整文件多遍压缩、首字节延迟和内存/流式回退都差）；不要引入张量低秩/差分预处理作为默认压缩器（§5 的小实验只对合成平滑数据略有效，对通用数据和随机/已压缩数据无保证，且增加新的、可被恶意构造的变换面）。

## 1. 从 A1 读到的约束（压缩层必须继承）

从 `README.md` 与 `docs/SPEC.md` 摘录并对 T1 的直接影响：

| A1 事实 | 对 T1 压缩层的约束 |
|---|---|
| Header 固定 134 字节；`chunk_size=1,048,576` 固定；`flags=0`；`chunk_size` 等进入 KCTX 与 Header 认证 | T1 若引入压缩参数，必须是新 version/suite 的固定或认证字段；不得改 A1 解析器；未知 codec/字段一律拒绝，不 TLV/不忽略 |
| 数据记录：非末记录恰好 1 MiB 明文，末记录 1..1 MiB 或恰好满；空明文直接 Footer；`i < 2^62`；累加不得溢出 | 压缩不得破坏“非末块必须满”“末块定位”“记录计数”的不变量；解码后的长度才是块长，压缩后的长度只用于线上 framing |
| `AAD[i]=L_CHUNK||R[i]||H||BE64(i)||prevTag`；`prevTag` 链；Footer 含 `n`、`total_len`、EOF 标签 | T1 必须把 codec/长度等帧元数据放进**已被 AEAD 覆盖**的明文，或放进 AAD，但只保留一份权威来源（见 03 §2.1）；`total_len` 定义为**解码后**明文总长，编码后总长若统计须单独认证 |
| 解密：`DecryptReader.Read` 只返回已认证完整记录的明文；Footer 后严格 EOF（零尾随即 `ErrTrailingData`）；CLI 必须写 staging、完整认证后不替换重命名 | 压缩块同样只能在整帧认证+解码+长度检查成功后释放；任何解压错误都要走 staging 清理；解密完成前不得提交最终路径 |
| 流式：1 MiB 缓冲，不把整个输入/归档读入内存；`Seal` 在 writer 成功后失败必须 Abort，不得写 Footer | 只能做**独立块**压缩（每块自包含）；跨记录字典/历史会破坏逐帧验证与固定内存。未知长度输入需按块缓冲，满块即可写出；Footer 只能在真正 EOF 后写 |
| `seal` 可加任意文件（含 zip/7z/tar.gz）；`pack` 不压缩，只生成 tar 流 | 对已压缩容器压缩通常无收益，必须允许 raw 回退或显式 `--compress none`；`pack` 若加压缩，应在 tar 流层按帧做，不要动 tar 格式本身 |
| 资源限额在分配/KDF 前检查；不可信头不得造成巨额分配；staging 保证原子提交 | 压缩头声明的窗口、字典、`decoded_len`、`encoded_len` 都要先过硬界；解码器内存预算固定，不能由流内声明任意放大 |

安全边界：A1 的 `chunk_size` 固定使每条数据记录密文长度只泄露最后一帧的明文余数；**压缩后长度与明文可压缩性相关**，会额外泄露内容结构/部分明文信息（CRIME/BREACH 类，需要攻击者能注入并观察长度）。T1 文档与 CLI 必须写明；面向静态归档可接受，交互式/多租户/可注入明文场景要求关闭压缩；不能写“压缩不影响机密性”。

## 2. 候选库、API、级别、流式、内存与确定性

### 2.1 总表

| 库 / 版本（go.mod） | 编码 API 与级别 | 流式 | 解码内存控制 | 自带完整性 | 主要陷阱 |
|---|---|---|---|---|---|
| `github.com/klauspost/compress v1.17.9`（zstd） | `zstd.NewWriter(w, zstd.WithEncoderLevel(zstd.EncoderLevelFromZstd(n)), zstd.WithEncoderConcurrency(1), zstd.WithEncoderCRC(true))` | `Encoder.Write/Flush/Close`、`Decoder.Read` | `zstd.NewReader(r, zstd.WithDecoderMaxWindow(≤块上限), zstd.WithDecoderMaxMemory(...), zstd.WithDecoderConcurrency(1), zstd.WithDecoderLowmem(bool))`；默认窗口上限是 512 MiB，**必须收紧** | 可选 CRC32（默认开；实测能发现中间位翻转） | 编码默认并发=GOMAXPROCS，不确定且吃内存；解码 `Read` 会拼接多个 frame；zstd“level 19”在本库不是 libzstd 19 的等价物（见 2.2） |
| `github.com/ulikunitz/xz v0.5.18`（xz/LZMA2） | `(xz.WriterConfig{DictCap, Matcher, BufSize, BlockSize, CheckSum}).NewWriter(w)`；`xz.NewWriter` 默认 DictCap=8 MiB、Matcher=HashTable4 | `Writer.Write/Close`、`Reader` 实现 `io.Reader` | `(xz.ReaderConfig{DictCap: 本地上限, SingleStream: true}).NewReader(r)`；超过声明字典会返回 `*lzma.ErrDictSize` | 默认 CRC64（可用 CheckSum 改）；实测截断/尾随/换字节均失败 | **无 xz-utils 预设 API**，只能按字典大小近似；`Matcher=BinaryTree` 在 v0.5.18 有 bug（见 2.3），不得使用；解码字典若按 64 MiB 编码，本地上限也必须允许该值（或干脆只用 8 MiB 字典） |
| `github.com/andybalholm/brotli v1.1.1` | `brotli.NewWriterOptions(w, brotli.WriterOptions{Quality: q, LGWin: 22})`，q=0..11，LGWin=10..24（**固定 LGWin 以保证可复现**） | `Writer.Write/Close`、`Reader.Read` | **无解码选项**；源码 `decode.go` 的 `calculateRingBufferSize` 按 window 分配，并接受 `stateLargeWindowBits`/`largeMaxWbits=30`（最大 2^30 窗口）。没有调用者上限 | 无 | 截断 1 字节可返回 `nil` 错误并少 1 字节输出（实测），绝不能只靠 `Read` 返回的错误；不设窗口上限时对恶意流有内存 DoS 面 |
| 标准库 `compress/flate` | `flate.NewWriter(w, level)`，level=0..9（-1=默认 6）；窗口固定 32 KiB | `Writer.Write/Close`、`flate.NewReader(r)` | 窗口固定 32 KiB，无更多可调项 | 无（仅格式，无校验和） | 实测尾随零字节与第二成员均被忽略且返回成功；翻转位可得到错误明文而无错误；只作兼容/极小开销选项，且必须外层 AEAD + 长度校验 |

四者都为纯 Go 生态（klauspost/compress 在 amd64 有可选汇编快路径，无 cgo），无 C 库、无外部可执行文件，适合 `CGO_ENABLED=0` 的发布构建。版本均满足 `go 1.20`；实际用 Go 1.20.14 编译运行。

### 2.2 zstd 级别映射（v1.17.9 源码 `zstd/encoder_options.go`）

`EncoderLevelFromZstd(level)`：`<3`→SpeedFastest；`3..5`→SpeedDefault；`6..9`→SpeedBetterCompression；其余（≥10）→SpeedBestCompression。因此本基准的 `zstd-3`、`zstd-9`、`zstd-19` 分别对应库的 default / better / best；**`zstd-19` 与 `SpeedBestCompression`（“best”）是同一条路径，输出相同**，不必再测一个“best”。库不暴露逐级 1..22 的调参接口，只有这四档。`WithWindowSize(n)` 可强制 2 的幂窗口；不设置时默认按级别且最大 8 MiB。`WithEncoderConcurrency(1)` 关闭异步，是确定性和可测内存的前提。

**窗口实测（`cmd/winprobe`）**：用上述 1 MiB 块、zstd-19/并发 1，解码 `WithDecoderMaxWindow` 设 1/2/4 MiB 均报 `window size exceeded`，设 8 MiB 才成功；4 KiB 块四个上限均成功。即 v1.17.9 的 best 档对小输入也可能声明 8 MiB 窗口。C2 解码预算写 8 MiB（要更小必须在编码端显式 `WithWindowSize(1<<20)` 并重测，不可只把解码上限调小）。

### 2.3 xz “预设”的现实

xz-utils 的 `-0..-9` 同时改字典、匹配器、nice_len、depth；`ulikunitz/xz` 的 `WriterConfig` 只暴露 `DictCap`、`Matcher`、`BufSize`，不暴露 nice_len/depth，所以本文只能给出**近似档位**，不能宣称与 `xz -6` 字节等价：

| 本基准名 | DictCap | Matcher | 说明 |
|---|---:|---|---|
| `xz-0` | 256 KiB | HashTable4 | 近似小字典快速档；编码头中字典是精确值，不一定是 xz-utils 的 256 KiB 取整方式 |
| `xz-3` | 4 MiB | HashTable4 | 中等字典 |
| `xz-6` | 8 MiB | HashTable4 | 适合 8 MiB 块；与库默认字典相同 |
| `xz-9` | 64 MiB | HashTable4 | 对 ≤8 MiB 输入几乎不涨压缩率，只放大内存；不建议默认 |

**发现的库缺陷（可复现）**：`cmd/probe` 在 Go 1.20.14 + xz v0.5.18 下，`DictCap=256 KiB/8 MiB、Matcher=BinaryTree` 压缩 4096 字节全零得到 92 字节，但解码报 `writeMatch: distance out of range`，输出 0 字节；1 MiB 全零的 BinaryTree 编码在探针中 2 分钟仍未返回（被终止）。默认 `HashTable4` 全部通过。**T1 禁用 `lzma.BinaryTree`；这是选 xz 作为默认候选的实质减分项**，需向上游报告/加回归测试。

### 2.4 解码器严格性实测（`results/strictness.csv`）

输入为 1 MiB `text` 语料；每种压缩器用其自身流，对异构输入逐一解码（`bench -mode strict`）。`consumed` 是解码器从计数 reader 实际拉走的字节数；`err` 原文；`equal` 表示输出与原始 1 MiB 完全相等。

| codec | 场景 | 解码输出字节 | 错误 | 等于原文 | consumed/输入 |
|---|---|---:|---|---|---|
| flate-9 | valid | 1048576 | — | true | 361175/361175 |
| flate-9 | truncated_1 | 1048576 | `unexpected EOF` | false | 361174/361174 |
| flate-9 | append_zeros_4 | 1048576 | — | true | 361179/361179 |
| flate-9 | append_second_member | 1048576 | — | true | 364544/722350 |
| flate-9 | flip_middle_byte | 1048576 | — | **false** | 361175/361175 |
| zstd-19 | valid | 1048576 | — | true | 334176/334176 |
| zstd-19 | truncated_1 | 1048576 | `unexpected EOF` | false | 334175/334175 |
| zstd-19 | append_zeros_4 | 1048576 | `invalid input: magic number mismatch` | false | 334180/334180 |
| zstd-19 | append_second_member | **2097152** | — | false | 668352/668352 |
| zstd-19 | flip_middle_byte | 1048576 | `CRC check failed` | false | 334176/334176 |
| brotli-9 | valid | 1048576 | — | true | 323910/323910 |
| brotli-9 | truncated_1 | **1048575** | — | false | 323909/323909 |
| brotli-9 | append_zeros_4 | 1048576 | `brotli: excessive input` | false | 323914/323914 |
| brotli-9 | append_second_member | 1048576 | `brotli: excessive input` | false | 327680/647820 |
| brotli-9 | flip_middle_byte | 1048576 | — | **false** | 323910/323910 |
| xz-6 | valid | 1048576 | — | true | 612228/612228 |
| xz-6 | truncated_1 | 1048576 | `unexpected EOF` | false | 612227/612227 |
| xz-6 | append_zeros_4 | 1048576 | `xz: unexpected data after stream` | false | 612229/612232 |
| xz-6 | append_second_member | 1048576 | `xz: unexpected data after stream` | false | 612229/1224456 |
| xz-6 | flip_middle_byte | 450500 | `writeMatch: distance out of range` | false | 306146/612228 |

解读与必须的 T1 对策：

- **错误/截断必须以“恰好解出 `decoded_len` 字节”为成功条件**：brotli 截断 1 字节不报错；xz/flate 截断后仍输出部分字节；zstd 截断可能已输出完整长度但返回错误。
- **多帧/尾随必须以“只消费一个成员且正好消费完 `encoded_len`”为条件**：zstd 自动拼接第二帧且无错（输出 2 MiB）；flate 忽略尾随零与第二成员；brotli 靠自身报错但不可依赖；xz 的 `SingleStream` 是正确方向。解码循环必须在 `decoded_len` 处有硬上限并多读 1 字节探测额外输出。
- **CRC 不是认证**：flate/brotli 无校验；zstd CRC 与 xz CRC64 只在“另有 AEAD 保护”的前提下作为额外格式检查，且其失败可能发生在已输出部分数据之后，所以整帧缓冲、解码失败即丢弃。
- 上表不是对所有畸形流的证明；T1 需要对每个被启用的 codec 做“截断每个前缀、翻转位、拼接成员、尾随垃圾、超大声明窗口/字典、zip 炸弹”的 fuzz/回归测试。

### 2.5 依赖（lab 的 go.mod；**未改生产 go.mod**）

```go
require (
    github.com/andybalholm/brotli v1.1.1
    github.com/klauspost/compress v1.17.9
    github.com/ulikunitz/xz v0.5.18
)
```

`go 1.20`，`go mod tidy` 未增加间接依赖；`go.sum` 见 `argoseal/lab-t1/go.sum`。`CGO_ENABLED=0` 构建验证见 §7。若按 C2 推荐，T1 生产只需新增 `github.com/klauspost/compress v1.17.9`（zstd）；若按 C1，则零新增依赖。

## 3. 基准方法（可复现）

- **脚本/程序**：`argoseal/lab-t1/cmd/bench/main.go`（单文件、同一进程内编码+解码+校验+计时）；`analyze.py` 只做 CSV→Markdown 汇总；`cmd/probe` 复现 xz BinaryTree 缺陷。默认参数均 `go 1.20` 兼容。
- **语料**（全部由固定 seed 程序生成，不依赖外部文件；名称为 CSV 的 `corpus` 列）：
  - `zeros`：全零；
  - `text`：200 余个英文常用词拼成的散文式文本（含标点、数字、换行）；
  - `source`：伪 Go 源码（函数/错误处理/循环/注释模板）；
  - `json`：重复键名的记录式 JSON（id/name/email/score/tags/created_at/note）；
  - `logs`：带递增毫秒时间戳、request_id、路径、状态码、延迟的重复日志；
  - `random`：固定 xorshift 流（不可压缩）；
  - `floats`：1024 宽二维网格上的平滑 float64（sin/cos，量化到 0.001，含 ±0.001 噪声，little-endian）；
  - `lowrank`：256 列、4 个基函数线性组合 + 小噪声的 float32 矩阵（little-endian）；
  - `image`：768 列 RGB 平滑渐变+圆环样式 + ±1 噪声；
  - `precompressed`：对 4×+1 MiB 的 `text` 做 zstd-3 后的前 n 字节（已压缩数据，作为比 random 更贴近“已压缩文件”的样本）。
- **尺寸**：4096、65536、1048576、8388608 字节（4 KiB / 64 KiB / 1 MiB / 8 MiB），精确截断。共 10×4=40 个样本、每个样本 13 个单码器 + auto-whole + 3 个 auto-block 尺寸 = 17 个方法（合计 680 行压缩结果）。
- **单码器**：`raw`、`flate-6`、`flate-9`、`zstd-3`、`zstd-9`、`zstd-19`、`brotli-6`、`brotli-9`、`brotli-11`、`xz-0`、`xz-3`、`xz-6`、`xz-9`（定义见 §2；brotli 固定 LGWin=22，xz 仅 HashTable4，zstd 并发=1+CRC）。
- **auto 组合**：`auto-whole` = 对完整输入尝试 `{raw, zstd-19, xz-6, brotli-9}` 选最小，用同一个码器编码整个流；`auto-block-4MiB/8MiB/16MiB` = 按原始输入切成这些大小的**独立块**，每块都尝试上述 4 个候选并选帧总字节最小者；平局顺序 `raw → zstd-19 → xz-6 → brotli-9`。每个块自包含，**无跨块字典/历史**。
- **线上 framing 模型**（为公平比较而模拟，生产格式待定）：单码器/auto-whole 的 `comp_bytes` = 16 字节外层帧头 + 码流；块 auto 的 `comp_bytes` = 每块 `1(codec_id)+uvarint(raw_len)+uvarint(comp_len)+payload`。因此 `raw` 也不是 0 开销；比值 = comp_bytes / raw_bytes。块头的语义与 C2 的认证帧头相近，但生产格式还必须加 AEAD tag（所有方法同样加，故不改变相对比较）。`auto` 的选择按含块头的总长比较，不是仅码流长度。
- **计时**：`time.Now`/`time.Since` 只包住压缩或解码调用；`comp_ms` 对 auto 是**所有候选编码尝试之和**（编码端真实成本），`decomp_ms` 只解码被选中的码器。包含 GC 运行时的自然波动，不是 CPU 时间；单次测量，不接受为跨机器承诺。小尺寸（4 KiB）计时抖动大，应以 1 MiB/8 MiB 为主。
- **峰值内存**：每个操作前 `runtime.GC()`；一个 goroutine 每 1 ms 读 `runtime.MemStats.HeapAlloc` 取最大值；`peak_heap_mib` 是编码峰值与解码峰值的较大者（含该次输入/输出在工作集中的存活字节；**不是 RSS/虚拟内存/非 Go 内存，也不捕获采样间隙内的瞬时峰值**）。绝对值只作数量级与相对比较；生产预算必须另做受控分配/限额。`auto` 的峰值包含依次尝试候选期间的峰值分配（不保持所有候选）。
- **确定性**：`bench -mode det` 对 text/json/random/image 四个 1 MiB 样本把每个单码器和 auto-block 各编码两遍比较字节（结果见 §4.4）。
- **命令**（在 `argoseal/lab-t1` 下；工具链与缓存均为工作区内本地路径）：

```powershell
$lab = (Resolve-Path '.').Path
$go = 'C:\Users\Administrator\AppData\Local\Temp\dsh-pH6O6H\argoseal-toolchain\go\bin\go.exe'
$env:GOMODCACHE="$lab\modcache"; $env:GOCACHE="$lab\gocache"; $env:GOPATH="$lab\gopath"
$env:GOPROXY='https://proxy.golang.org,direct'; $env:GOSUMDB='sum.golang.org'; $env:GOFLAGS='-mod=mod'
& $go build -o "$lab\bench.exe" ./cmd/bench
& "$lab\bench.exe" -mode matrix -out "$lab\results\matrix.csv" 2> "$lab\results\matrix.log"
& "$lab\bench.exe" -mode det    -out "$lab\results\determinism.csv"
& "$lab\bench.exe" -mode strict -out "$lab\results\strictness.csv"
# 可选（本次未运行）: -mode blocks -blocks 1 -sizes 8388608 -out results/blocks-1MiB.csv
```

## 4. 实测结果（10 语料 × 4 尺寸，共 680 行）

原始数据：`argoseal/lab-t1/results/matrix.csv`（每行含 corpus/size/method/raw_bytes/comp_bytes/ratio/comp_ms/decomp_ms/peak_heap_mib/roundtrip/selected）；运行日志 `matrix.log`；确定性 `determinism.csv`；严格性 `strictness.csv`。所有 `roundtrip` 校验通过（680/680 true）。

### 4.1 总览（40 个样本的字节/时间求和；比值 = 总压缩后/总原始）

下表含所有单码器与 auto 方法，`wins among single` 是该方法在 40 个样本中取得单码器最小 `comp_bytes` 的次数（含并列）。**总体比值受全零、随机/已压缩样本影响很大**，不能代替按语料看的表。

| 方法 | 总压缩比（comp/raw） | 压缩总耗时 ms | 解压总耗时 ms | 单次最大峰值 heap MiB | 单码器最小次数 |
|---|---:|---:|---:|---:|---:|
| raw | 1.0000 | 0 | 4 | 0.0 | 8 |
| flate-6 | 0.5045 | 1889 | 320 | 43.7 | 0 |
| flate-9 | 0.5024 | 2327 | 317 | 43.7 | 0 |
| zstd-3 | 0.5379 | 361 | 118 | 72.5 | 0 |
| zstd-9 | 0.5145 | 740 | 170 | 72.6 | 0 |
| zstd-19 | 0.5007 | 3903 | 152 | 85.6 | 0 |
| brotli-6 | 0.4946 | 4550 | 401 | 110.8 | 4 |
| brotli-9 | 0.4858 | 12340 | 416 | 140.5 | 4 |
| brotli-11 | **0.4454** | 204763 | 475 | 190.5 | 23 |
| xz-0 | 0.4686 | 11161 | 2472 | 46.0 | 7 |
| xz-3 | 0.4795 | 19052 | 2453 | 77.4 | 3 |
| xz-6 | 0.4805 | 23234 | 2464 | 100.8 | 3 |
| xz-9 | 0.4805 | 25252 | 2427 | 329.4 | 3 |
| auto-whole | 0.4654 | 39162 | 1803 | 162.0 | — |
| auto-block-4MiB | **0.4623** | 30390 | 1810 | 159.1 | — |
| auto-block-8MiB | 0.4654 | 39448 | 1838 | 162.0 | — |
| auto-block-16MiB | 0.4654 | 39360 | 1843 | 162.0 | — |

### 4.2 压缩率（comp/raw，越小越好）

**1 MiB 输入**（相当于一个 1 MiB 帧的逐帧结果；不含 16 字节/块帧头以看清码流差异）：

| corpus | raw | flate-9 | zstd-3 | zstd-9 | zstd-19 | brotli-9 | brotli-11 | xz-0 | xz-3 | xz-6 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| zeros | 1.0000 | 0.0010 | 0.0001 | 0.0001 | 0.0001 | 0.0000 | 0.0000 | 0.0003 | 0.0003 | 0.0003 |
| text | 1.0000 | 0.3445 | 0.3493 | 0.3354 | 0.3187 | 0.3089 | 0.2897 | 0.3563 | 0.3564 | 0.3564 |
| source | 1.0000 | 0.1462 | 0.1610 | 0.1431 | 0.1358 | 0.1249 | 0.1079 | 0.1603 | 0.1605 | 0.1605 |
| json | 1.0000 | 0.1607 | 0.1954 | 0.1799 | 0.1725 | 0.1469 | 0.1301 | 0.1769 | 0.1759 | 0.1759 |
| logs | 1.0000 | 0.1565 | 0.1965 | 0.1750 | 0.1744 | 0.1591 | 0.1376 | 0.1847 | 0.1860 | 0.1860 |
| random | 1.0000 | 1.0003 | 1.0001 | 1.0001 | 1.0001 | 1.0000 | 1.0000 | 1.0001 | 1.0001 | 1.0001 |
| floats | 1.0000 | 0.4726 | 0.4835 | 0.5139 | 0.4609 | 0.4438 | 0.3820 | 0.3783 | 0.3823 | 0.3823 |
| lowrank | 1.0000 | 0.9119 | 1.0001 | 0.9188 | 0.9188 | 0.9094 | 0.8405 | 0.7976 | 0.8070 | 0.8070 |
| image | 1.0000 | 0.8521 | 1.0001 | 0.8938 | 0.8476 | 0.7831 | 0.6015 | 0.6786 | 0.6870 | 0.6870 |
| precompressed | 1.0000 | 1.0003 | 1.0001 | 1.0001 | 1.0001 | 1.0000 | 1.0000 | 1.0001 | 1.0001 | 1.0001 |

**8 MiB 输入**（整段单流；`xz-9` 与 `xz-6` 在 ≤8 MiB 输入上压缩率相同，只是字典/内存更大）：

| corpus | raw | flate-9 | zstd-3 | zstd-9 | zstd-19 | brotli-9 | brotli-11 | xz-0 | xz-3 | xz-6 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| zeros | 1.0000 | 0.0010 | 0.0001 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0002 | 0.0002 | 0.0002 |
| text | 1.0000 | 0.3432 | 0.3457 | 0.3228 | 0.3058 | 0.3026 | 0.2780 | 0.3554 | 0.3557 | 0.3558 |
| source | 1.0000 | 0.1452 | 0.1592 | 0.1420 | 0.1332 | 0.1187 | 0.0922 | 0.1597 | 0.1602 | 0.1602 |
| json | 1.0000 | 0.1598 | 0.1943 | 0.1745 | 0.1649 | 0.1408 | 0.1224 | 0.1761 | 0.1724 | 0.1724 |
| logs | 1.0000 | 0.1559 | 0.1967 | 0.1789 | 0.1769 | 0.1596 | 0.1360 | 0.1843 | 0.1864 | 0.1863 |
| random | 1.0000 | 1.0003 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0001 | 1.0001 | 1.0001 |
| floats | 1.0000 | 0.4743 | 0.4852 | 0.5196 | 0.4647 | 0.4418 | 0.3796 | 0.3788 | 0.3834 | 0.3841 |
| lowrank | 1.0000 | 0.9124 | 1.0000 | 0.9194 | 0.9194 | 0.9106 | 0.8369 | 0.8000 | 0.8549 | 0.8581 |
| image | 1.0000 | 0.8281 | 0.9961 | 0.8840 | 0.8377 | 0.7803 | 0.6032 | 0.6241 | 0.6863 | 0.6938 |
| precompressed | 1.0000 | 1.0003 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0001 | 1.0001 | 1.0001 |

### 4.3 压缩耗时（ms，8 MiB 输入；单次测量，GC/调度有波动）

| corpus | flate-9 | zstd-3 | zstd-9 | zstd-19 | brotli-9 | brotli-11 | xz-0 | xz-6 | auto-block-4MiB |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| zeros | 20 | 3 | 4 | 6 | 10 | 547 | — | 74 | 103 |
| text | 448 | 72 | 90 | 501 | 1846 | 17000 | 661 | 681 | 2839 |
| source | 251 | 32 | 54 | 187 | 658 | 16852 | 329 | 342 | 1105 |
| json | 230 | 43 | 77 | 272 | 727 | 16687 | 365 | 440 | 1307 |
| logs | 284 | 39 | 80 | 317 | 762 | 15304 | 407 | 591 | 1506 |
| random | 127 | 7 | 11 | 42 | 205 | 6611 | 1880 | 4647 | 2786 |
| floats | 262 | 82 | 137 | 683 | 2138 | 16049 | 822 | 1387 | 3717 |
| lowrank | 141 | 7 | 31 | 126 | 625 | 30172 | 1831 | 5011 | 3220 |
| image | 146 | 6 | 71 | 1049 | 4219 | 55716 | 1649 | 3584 | 7221 |
| precompressed | 134 | 14 | 12 | 48 | 226 | 8870 | 1902 | 4978 | 3506 |

（`zstd-19` 的列即 zstd 的 best 档；8 MiB 上 `xz-9` 更慢且吃内存，未单独列出。解码耗时：zstd-19 在 8 MiB 各语料约 8–21 ms、flate-9 约 5–57 ms、brotli-9 约 6–78 ms、xz-0 约 9–637 ms；完整逐语料表见 CSV 的 `decomp_ms`。）

### 4.4 `auto` / 块大小对比（8 MiB；单元格 = 压缩比 / 压缩 ms / 峰值 MiB）

`auto` 候选固定为 `{raw, zstd-19, xz-6, brotli-9}`；`auto-whole` 与 `block-8/16` 在 8 MiB 输入上是同一整块，所以数值相同。`picks 8MiB` 是 auto-block-8MiB 的逐块码器选择（多块时按顺序压缩相邻同名）。

| corpus | auto-whole | block-4MiB | block-8MiB | block-16MiB | zstd-19（单码器） | 单码器最优（压缩比） | picks 8MiB |
|---|---|---|---|---|---|---|---|
| zeros | 0.0000 / 94 / 63 | 0.0000 / 103 / 117 | 0.0000 / 92 / 106 | 0.0000 / 94 / 106 | 0.0000 / 6 / 50 | brotli-6 0.0000 | brotli-9 |
| text | 0.3026 / 3086 / 133 | 0.3037 / 2839 / 134 | 0.3026 / 3021 / 133 | 0.3026 / 3038 / 133 | 0.3058 / 501 / 66 | brotli-11 0.2780 | brotli-9 |
| source | 0.1187 / 1149 / 95 | 0.1199 / 1105 / 107 | 0.1187 / 1169 / 120 | 0.1187 / 1166 / 120 | 0.1332 / 187 / 62 | brotli-11 0.0922 | brotli-9 |
| json | 0.1408 / 1475 / 95 | 0.1427 / 1307 / 108 | 0.1408 / 1421 / 120 | 0.1408 / 1417 / 120 | 0.1649 / 272 / 62 | brotli-11 0.1224 | brotli-9 |
| logs | 0.1596 / 1709 / 96 | 0.1597 / 1506 / 106 | 0.1596 / 1653 / 120 | 0.1596 / 1615 / 120 | 0.1769 / 317 / 62 | brotli-11 0.1360 | brotli-9 |
| random | 1.0000 / 4871 / 97 | 1.0000 / 2786 / 118 | 1.0000 / 4998 / 106 | 1.0000 / 4732 / 84 | 1.0000 / 42 / 76 | raw 1.0000 | raw |
| floats | 0.3841 / 4181 / 162 | 0.3830 / 3717 / 138 | 0.3841 / 4397 / 162 | 0.3841 / 4256 / 162 | 0.4647 / 683 / 68 | xz-0 0.3788 | xz-6 |
| lowrank | 0.8581 / 5108 / 106 | 0.8425 / 3220 / 128 | 0.8581 / 4856 / 114 | 0.8581 / 4981 / 117 | 0.9194 / 126 / 74 | xz-0 0.8000 | xz-6 |
| image | 0.6938 / 9099 / 109 | 0.6714 / 7221 / 126 | 0.6938 / 9361 / 121 | 0.6938 / 9519 / 149 | 0.8377 / 1049 / 73 | brotli-11 0.6032 | xz-6 |
| precompressed | 1.0000 / 5191 / 82 | 1.0000 / 3506 / 119 | 1.0000 / 5425 / 106 | 1.0000 / 5460 / 116 | 1.0000 / 48 / 76 | raw 1.0000 | raw |

### 4.5 读数与结论（对应 §0 摘要，重要修正）

- **最高压缩率是 brotli-11，但代价极端**：总体 0.4454、40 个样本压缩合计约 205 s；zstd-19 为 0.5007 / 3.9 s，xz-0 为 0.4686 / 11.2 s。8 MiB `text`：brotli-11 0.2780 / 17.0 s，xz-0 0.3554 / 0.66 s，zstd-19 0.3058 / 0.50 s，flate-9 0.3432 / 0.45 s；8 MiB `source`：brotli-11 0.0922 / 16.9 s，zstd-19 0.1332 / 0.19 s。**zstd-19 是压缩率/速度/内存三者最均衡者；brotli-11 不值得默认启用**。解码端 brotli-11 反而不慢（本机约 5–116 ms / 8 MiB），慢的是编码。
- **不是字典越大越好（本库重要发现）**：`xz-0`（256 KiB 字典）总体 0.4686，优于 `xz-6` 的 0.4805、`xz-3` 的 0.4795；且 xz-0 压缩总耗时 11.2 s < xz-6 的 23.2 s，峰值 46 vs 101 MiB。8 MiB `lowrank` xz-0 0.8000 vs xz-6 0.8581；`image` 0.6241 vs 0.6938；`floats` 0.3788 vs 0.3841。这与 xz-utils 的直觉不同，原因可能是本库在更大字典下的匹配实现/参数；无论原因，**若用 xz，应把 xz-0 纳入候选而不是想当然用 xz-6/xz-9**，并固定所用库版本。
- **auto 候选集决定上限**：本实验的 auto（`{raw,zstd-19,xz-6,brotli-9}`）在多数文本类语料接近最优，但在数值/图像语料上输给候选集外的 xz-0 / brotli-11：8 MiB `lowrank` auto-whole 0.8581 vs xz-0 0.8000；`image` 0.6938 vs brotli-11 0.6032；`floats` 0.3841 vs xz-0 0.3788。所以“auto 不差于任何单码器”只在**候选集内**成立，不能写成全局最优；若要提高 auto 上限需要把 xz-0 / brotli-11 加入候选并承担相应 CPU/风险。
- **块大小**：在 8 MiB 输入上 8/16 MiB 块就是整段（仅一个块），因此 `auto-block-8MiB == auto-block-16MiB == auto-whole`；4 MiB 块在 text/source/json/logs 上略差（如 text 0.3037 vs 0.3026；json 0.1427 vs 0.1408），在数值/图像样本上反而更好（lowrank 0.8425 vs 0.8581、image 0.6714 vs 0.6938、floats 0.3830 vs 0.3841），总体 0.4623 还低于 auto-whole 0.4654。检查 `selected` 可见这些都是 xz-6：**同样的 xz-6 对两个 4 MiB 独立块比对单个 8 MiB 块更小**（LZMA2/xz 块边界与编码器参数效应），不是“跨块共享历史”带来的收益。故“4 MiB 块一定比整段差”在本库不成立；对 >8 MiB 输入跨块长程相关的损失本次**没有实测**，不能外推。
- **DEFLATE 仍有用**：在 JSON/logs 上 flate-9 反而优于 zstd-19（8 MiB json 0.1598 vs 0.1649；logs 0.1559 vs 0.1769；1 MiB 同样如此），说明 C2 的 `{raw, flate-9, zstd-19}` 逐帧 auto 有实际意义；但 text/source 上 zstd-19 稳定优于 flate-9（1 MiB text 0.3187 vs 0.3445），总体 zstd-19 0.5007 vs flate-9 0.5024（几乎持平）。
- **随机/已压缩**：`random`、`precompressed` 上所有压缩码器比值约 1.0000–1.0003；auto 选择 `raw`，`ratio=1.0000`（只剩 framing 向上取整）。zstd-19 对随机 8 MiB 仍花约 42 ms、xz-6 约 4.6 s——**auto 对不可压数据仍要跑完所有候选才选 raw**，这是编码 CPU DoS/劣化点；可选优化：先 zstd-3 快速探测或固定阈值提前回退 raw（须不改变格式，且不能牺牲已有收益）。
- **峰值内存**：40 个样本里最大单次 Go heap 峰值：brotli-11 190.5 MiB、xz-9 329.4 MiB、auto-block-4MiB 159.1 MiB、auto-whole 162.0 MiB、zstd-19 85.6 MiB、xz-0 46.0 MiB、flate 43.7 MiB。8 MiB 样本下 xz-6 约 63–101 MiB、xz-9 约 287–329 MiB（字典 64 MiB 的整块缓冲），auto 是逐个候选的峰值（不是所有候选同时保留），但这些仍是**采样值**；brotli 解码器的潜在大窗口内存不在该采样范围内（见 §2）。
- **确定性**：`results/determinism.csv` 对 text/json/random/image 四个 1 MiB 样本，13 个单码器 + 3 个 auto-block 各编码两遍，**64/64 全部字节相同**（`identical=true`）。前提：固定库版本、zstd 并发=1、brotli 固定 LGWin=22、固定语料 seed。没有测试跨架构/跨版本字节一致，不应承诺。
- **小尺寸**：4 KiB/64 KiB 的计时抖动大；压缩率趋势与 1 MiB 相似，但 4 KiB 时 framing 固定 16 字节占比可达 0.4%，生产格式需把帧头开销算入选择。CSV 中保留全部尺寸。

## 5. 可选：低秩/差分预处理再压缩

任务只要求“可选、简单实验、不要夸大”，本节给边界结论而不是把它作为 T1 特性。

- **低秩**：整数/浮点网格若由少数基向量线性生成且存储精度固定，差值/残差会使高位字节高度重复，从而让 zstd/xz 的熵编码获得收益；但若基向量本身是稠密随机浮点（低秩不等于“位模式稀疏”），每个 f32 的符号/指数/尾数仍近似满熵，收益消失。另外“低秩近似”不是无损压缩：要无损就必须保留残差，残差往往是最不可压的部分。本次**没有跑单独的“低秩/差分预处理后再压缩”对照实验**（时间约束），只测了合成 `lowrank` 语料上通用码器的表现：8 MiB 时 xz-0 0.8000、brotli-11 0.8369、zstd-19 0.9194；这仅说明通用码器能利用其字节重复，不能证明额外预处理的收益。
- **差分/预测**：对平滑网格（`floats`）用固定预测器（如前值/线性外推）取 float64/float32 位模式异或或整数差，再做 zstd/brotli，可能比直接压缩好；对文本、JSON、随机、已压缩数据通常无效甚至更差。
- **是否采用**：不建议进入 T1 默认路径。若做实验，只能作为**编码端可选、独立 codec id、自描述的可逆预处理**（解码端不猜），必须对预处理后大小 + 原数据往返做 fuzz；必须和 raw 回退、auto 候选同台比较；不改变密码学边界，也不得宣传“低秩压缩更安全”。在没有额外实测和评审前，T1 只保留通用压缩器。

## 6. 三个候选方案与明确推荐

### C1 — 保守基线（与 01/03 现稿一致）：“1 MiB 记录 + raw/DEFLATE”

- 结构：保持 01 §5.4 的 `Frame_i = version || codec_id || flags || reserved || decoded_len || payload`，放进 A1 式 AEAD 明文；`codec_id=0` 为恒等 raw，`codec_id=1` 为 raw DEFLATE（RFC 1951，无 zlib/gzip 壳、无预设字典、32 KiB 窗口）。每帧只尝试 raw 与 flate-9，平局 raw；只有 `len(deflate) < len(raw)` 才用 flate。
- 优点：零新增依赖、最小攻击面、整帧 1 MiB 输出上界易证明；Footer/链式 tag/`total_len`/streaming 与 A1 同构。
- 缺点：压缩率在本基准中显著落后；flate 无校验，且解码器对尾随/多成员“返回成功”，必须自己实现严格消费检查（§2.4）。若没有足够测试，严格 flate 解码也不省心。
- 适用：发布排期/审计资源很紧，只需要“比不压缩好且不引入新解码器”的 T1 最小可用版本。

### C2 — 推荐：1 MiB 记录 + 逐帧 auto，候选 `{raw, DEFLATE-9, zstd-19}`

- 结构同 C1（继承 01/03 的 1 MiB 帧与“先认证再解释”），只是帧头 `codec_id` 白名单扩为 `{0=raw, 1=raw DEFLATE-9, 2=zstd-19}`，编码端对每个完整原始帧尝试前三个候选，按**含 frame header 的总长度**选最小；平局顺序 `raw → DEFLATE-9 → zstd-19`。选择结果放进帧内（已认证），解码端按 id 唯一解码，**失败不回退**。
- 为什么不是更激进的 C3：1 MiB 帧在当前 01/03 设计中已把每帧上限、certification chain、流式释放和 staging 边界钉死；为了几个百分点的压缩率把块放大到 8 MiB 会改变每帧输出上限、内存、测试面和“解码成功才释放”的粒度。数据（§4）显示 4 MiB 块相对 1 MiB 块能省一些（尤其 text/logs），但这不是免费收益，详见 C3。
- 默认与覆盖：CLI 默认 `--compress auto` 就是上述三个候选；`--compress zstd|deflate|none` 直接指定单码器（none=raw）；`--level` 在该 profile 内选择，**不允许把任意库级别/参数写进头**。默认 `balanced` 用 zstd-19；`fast` 可用 zstd-3 或只 raw/flate（需冻结为独立 suite flag，不改变解码头）。`--compress brotli|xz` 不进入 C2 默认；若产品需要“最大压缩”，用 C3 的扩展或显式 `--codec brotli-11` 且接受其资源约束。
- 配额：每帧 `decoded_len ≤ 1 MiB` 硬上限；`encoded_len ≤ 1 MiB + frame_overhead`（zstd 对不可压数据至多略增，超限就选 raw）；解码器 zstd 用 `WithDecoderMaxWindow(8 MiB)`（§2.2 实测：1/2/4 MiB 上限都会被 zstd-19 的默认 8 MiB 窗口拒绝，8 MiB 通过；或者编码端显式 `WithWindowSize(1 MiB)` 并重新验证）、`WithDecoderMaxMemory` 固定上限（例如 128 MiB）、`WithDecoderConcurrency(1)`；xz/brotli 在 C2 不启用。zstd 字典不引入（固定无字典）。
- 关键收益：相比 C1，zstd-19 在文本/JSON/日志/源码上通常大幅优于 flate（翻倍以上的无损压缩率或显著更小体积，见 §4），解码速度仍是 GB/s 级/每帧毫秒以下；整体只多一个解码器依赖。

### C3 — 最大压缩（非默认/后续版本）：8 MiB 独立块 + `{raw, zstd-19, xz-0, brotli-11}` auto

- 结构：保持 AEAD/链式 tag/Footer 语义，但把认证记录的原始明文上限从 1 MiB 提高到 8 MiB（或定义受认证的压缩块跨多条记录，但必须全部认证后才解压，流式与释放逻辑复杂度显著上升）。每个 8 MiB 原始块独立尝试 `raw, zstd-19, xz-0, brotli-11`，按含帧头总长选最小；T1 头固定 `compression_block_size=8 MiB` 与允许 codec 集合。**注意：§4 的 auto 实测候选是 `{raw,zstd-19,xz-6,brotli-9}`，没有直接测过 C3 这组更重候选在 8 MiB 下的整体耗时；启用前必须重跑。**若需折中，可用 `{raw,zstd-19,xz-0,brotli-9}`（xz-0 在数值/图像上明显好于 xz-6，brotli-11 太慢）。
- 收益：本基准 8 MiB 样本上，块从 1 MiB 放大到 4/8/16 MiB 的比例见 §4；块越大越接近整文件，但 zstd-19 的默认窗口是 8 MiB、xz-0 字典只有 256 KiB、brotli 固定 LGWin=22 只有 4 MiB，16 MiB 块不会得到这几者的长程收益，却增加缓冲与内存。因此**若走 C3，8 MiB 是比 16 MiB 更合理的块大小**。
- 代价/风险：brotli 解码器无窗口上限（§2 源码）；xz 的 BinaryTree bug 限制了其使用；8 MiB 块的解码输出上限、内存峰值、编码尝试总耗时、测试字节量都显著上升；这不再是 01/03 已评审的 1 MiB 帧结构，需要独立设计、评审与 fuzz。**不应在 T1 v1 默认启用**；可以作为 `--compress max` 的受控实验层或下一版。

### 明确推荐

**采用 C2，放弃“只 raw+DEFLATE”作为唯一压缩能力，但保留 raw 恒等回退。** 理由按优先级：
1. 安全结构不变：仍是 1 MiB 独立原始块、先 AEAD 认证后解压、整帧成功才释放明文、Footer/EOF/staging 全部照 A1/01/03；只增加一个经过实测的 zstd 解码器与受认证的 codec 字段。
2. 高压缩：zstd-19 接近 brotli/xz 的实际压缩率，明显优于 DEFLATE；在随机/已压缩数据上 raw 回退保证不膨胀（仅块头几字节）。自动候选里不放 brotli/xz 主要出于解码器资源控制（brotli 无窗口上限、xz Matcher 缺陷/依赖更大），而非压缩率。
3. 可解释、可回退：`--compress none` 可关闭全部压缩；`auto` 的选择只看块内容和固定规则，不依赖密钥/口令；默认对静态文件归档可接受其长度泄漏，交互式场景必须宣传关闭。
4. 如果 lead 决定坚持 01/03 的“仅 DEFLATE”冻结范围，那应选 **C1** 而不是 C2，并在文档中承认压缩率差距；这是产品/审计取舍，不是数据问题。**无论 C1/C2，都绝不允许无认证解压、失败回退、忽略尾随或只按流内 `decoded_len` 分配。**

### 6.1 建议冻结的 T1 压缩层行为（C2）

- **套件/版本**：新 version/suite（例如 `T1`），不修改 A1 解析器；Header 固定字段声明 `compression_block_size=1 MiB`、allow-list codec ids `{0,1,2}`、`compression_flags`（bit0=auto-on-encode 仅编码器策略，不改变解码）；全部进认证 Header 与 KDF 域。
- **帧**（放在 AEAD 的明文里，或全部进 AAD；建议像 03 §2.1 那样放明文帧头并保持单一权威来源）：`frame_version(1) || codec_id(1) || flags(1) || reserved(1) || decoded_len(u32 BE) || payload`；`decoded_len` 是原始块长度，非末块恰为 1 MiB，末块 1..1 MiB，空输入无数据帧；`encoded_len` 由外记录体长度推出。任何字段/保留位非法 → `ErrUnsupported`/`ErrFormat`。
- **AAD**：新 suite 的 `AAD_i` 继续绑定完整 Header 摘要/记录头/记录序号/prevTag，并覆盖整个帧（含 codec 与长度）。不复用 A1 的 `L_CHUNK`，用新域标签 `ARGOSEAL-T1/frame/v1` 等；不改 A1 域分隔。
- **编码**：读取最多 1 MiB 原始数据；完整满块可立即压缩、加密、写出，不必等 EOF；只有真正 EOF 才写 Footer；空输入不产生数据帧。每帧独立；不共享字典/历史；`auto` 只在完整帧上尝试候选；只有严格更小才替换当前最优，平局按固定顺序。
- **解码顺序**：检查 frame 外层长度硬界 → 认证（tag）→ 在已认证帧头中取 codec/`decoded_len` 并检查硬界 → 用该 codec 唯一解码 → 输出不超过 `decoded_len`，实际必须恰好等于 → 该成员恰好结束且输入恰好消费完（zstd 只允许一帧；brotli 用输出长度/额外读探测；flate 若启用必须自定义严格计数 reader）→ 整帧成功才交给调用者；任何失败丢弃整帧并走 staging 清理。Footer 通过并 EOF 后才提交。
- **资源限额**（建议默认值；均可由调用者收紧，不可由不可信头放宽）：每帧解码输出 1 MiB；每帧输入 ≤ `1 MiB + 64 KiB`（压缩最坏情况小于该值，超出即拒绝）；解码器固定 zstd `WithDecoderMaxWindow(1<<20)`（若库的最小接受窗口限制导致实际需要 2 MiB，则固定 2 MiB 并在头中写明）与 `WithDecoderMaxMemory(128 MiB)`；解码并发 1；总解码输出默认上限 `MaxPlaintextBytes`（例如 64 GiB，与 A1 `unpack` 的总量上限对齐；`seal` 可按调用者设置，零值用默认）；累计用 `uint64` 溢出检查；Frame/记录数 < 2^62（沿用 A1）。压缩字典窗口/历史由 codec 固定参数决定，不读流内动态值。
- **CLI/库**：`--compress auto|none|deflate|zstd`（默认 auto）；`--level fast|balanced|max` 或在选定 codec 下给有限档位，默认 `balanced` = zstd-19；始终提供 `--compress none` 且不与口令/密钥混在一起；`inspect` 只报“是否压缩/编码大小/压缩算法 id”，不得在未认证前把不可信长度用于分配；错误码沿用 A1 语义（格式/不支持/限额/认证）。库提供 `Compress`/`DecompressFrame`（或等价内部接口）并强制调用者传限额结构；不暴露“任意 codec 插件”。
- **流式未知长度**：按 1 MiB 块读取，满块就压缩并写出；块状态只保留一个压缩输出与一个输入缓冲（外加库工作内存），Footer 最后写。禁止先 `io.ReadAll` 整个输入以选择“最佳整体 codec”；整文件单码器（C3 的 whole 模式）不在 C2 内。对 `pack`：把 tar 作为普通流交给同一逐帧压缩器；不把 tar 改成压缩 tar。
- **回退/已压缩数据**：每帧 raw 是候选且开销最小，选择规则使已压缩数据通常保留 raw；也可 `--compress none` 强制。解码端不因 payload 长得像压缩文件而改选 raw。
- **长度泄漏声明**：必须在 README/威胁模型写明“压缩会泄露明文可压缩性/长度模式，密文长度不再是固定块；静态归档以外应关闭”；不能宣称“高安全”包含抗压缩预言机；若要抗此威胁，应提供不压缩路径/填充设计（填充不等价解决所有注入攻击）。

## 7. 复现命令、保留文件与清理

### 保留（基准资产，约几 MB 文本 + 结果）

- `argoseal/lab-t1/cmd/bench/main.go`：基准与严格性/确定性/块模式；`cmd/probe/main.go`：xz BinaryTree 缺陷复现；`cmd/winprobe/main.go`：zstd 解码窗口上限探针；`analyze.py`：CSV 汇总；`go.mod`、`go.sum`；`results/matrix.csv`、`matrix.log`、`determinism.csv`、`strictness.csv`；本文件 `design-t1/02-compression.md`。
- `bench.exe` 不一定要保留（可重新 `go build`）；保留也可直接复跑。

### 临时缓存（**交付/提交前应删除**，不要进版本库）

- `argoseal/lab-t1/modcache/`、`gocache/`、`gopath/`：本地 Go 模块/构建缓存（含下载的 zip 与编译对象，数百 MB）；删除后需按 §3 的环境变量重新下载依赖。
- 若重新生成，`results/*.log` 可保留为运行证据（小）；`bench.exe` 可删。

### 一键复跑

见 §3 的 PowerShell 片段；`analyze.py` 用法：`python analyze.py summary`、`python analyze.py ratio 8388608`、`python analyze.py auto 8388608`、`python analyze.py time 8388608 zstd-19,xz-6,brotli-9,auto-block-8MiB`、`python analyze.py peak 8388608`。`bench -mode blocks -blocks 1 -sizes 8388608` 的“1 MiB 块在 8 MiB 输入上的 auto 对比”本次**没有运行**（lead 要求按时收尾），不要把它当作已有证据。

## 8. 未解决问题 / 需要 lead 或实现者决定

1. **C1 vs C2 的冻结取舍**：本文推荐 C2，但 01/03 现稿只写了 raw/DEFLATE。需要 lead 决定是否在 T1 v1 白名单里加入 zstd-19（引入 1 个解码器依赖与版本冻结/审计责任）。若暂不加入，本文的 §4 数据即 C1 的量化基线。
2. **zstd 版本与复现性**：v1.17.9 的“best”映射与未来版本可能变；格式标准（RFC 8878）解码兼容，但 T1 规范应声明“编码用 v1.17.9 + SpeedBestCompression；解码器按标准支持帧”，不要承诺跨版本输出字节一致（本报告只承诺同版本同参数可复现）。
3. **解码器严格性实现**：flate 若纳入，需要自定义严格 reader 证明“只消费本成员”；zstd 需证明拒绝多帧/尾随（`Read` 会拼接）；brotli 若纳入必须先用冻结 wrapper 限窗/限内存。§2.4 是实测，不是穷尽证明，需 fuzz。
4. **xz 上游**：BinaryTree 缺陷应报上游并加回归；在修复前 T1 不使用 BinaryTree，xz 不能作为默认 high-ratio 码器；若要用 xz-6 需接受 dict 8 MiB 的解码内存与 `ReaderConfig.DictCap` 必须恰好允许 8 MiB（不能只按压缩帧写死过小的上限）。
5. **峰值内存数据是 Go heap 采样**（1 ms，HeapAlloc），不是 RSS；生产预算需在目标平台用 `ProcessMemoryInfo`/容器 cgroup 再测；brotli 的潜在大窗口内存风险在采样里可能看不到。
6. **真实语料**：本基准是合成/可复现语料（文本、源码、JSON、日志等），没有覆盖用户真实文件、预训练模型权重、加密 zip/rar、压缩多文件混合 tar 的所有分布；上线前应用自己的文件做 A/B（保留 raw 回退即可保证不膨胀，但 CPU 可能白费）。
7. **auto 的 CPU 成本**：每块需跑 3 个码器（如启用 C2 的 raw/flate/zstd 或 C3 的 4 个），编码端最坏耗时是单码器的数倍；是否给 `auto` 设最大文件大小阈值/快路径（例如先 zstd-3 探测不可压则直接 raw）需产品决定，且快路径不得改变格式或解码。
