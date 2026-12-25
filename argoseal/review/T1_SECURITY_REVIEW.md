# ArgoSeal-T1/T1X（软件 2.0.0）独立安全评审

评审日期：2026-12-25  
评审对象：当前工作区 `argoseal` 模块（不是 Git 提交）  
基线：`docs/SPEC-T1.md`（v2.0 冻结版）、`docs/SPEC.md`（A1）、`design-t1/01–03`（仅作背景，不把草案差异当缺陷）

## 1. 结论

**未发现 Blocker、High 或 Medium 级问题。** T1/T1X 的格式、KDF 域、记录链、压缩认证顺序、严格解码、T64 算术、tar 路径防线、CLI 实验门与 A1 隔离，未发现可以实际利用的认证绕过、路径穿越、解压越界、覆盖已有目标或默认路径污染。

T1 新增的通过概率性 fuzz/变异探针、以及逐行审查，没有发现需要立即阻止发布的问题。报告只有 **1 项 Low（条件性残留，未能在本环境复现）** 和若干 Info/加固说明：

| 编号 | 级别 | 摘要 | 复现状态 |
|---|---|---|---|
| L1 | Low | 非根目录的卷别名（Unix bind mount、Windows 驱动器映射等）仍可绕过 pack 输出/源树重叠检查；staging 可能被写入源内 | Windows DOS 映射探针被环境拒绝，未复现；由身份比较范围静态确认 |
| I1 | Info | T1X `--experimental` 是 CLI 门，不是库的访问控制门；库调用者必须自行执行实验提示 | 设计如此 |
| I2 | Info | `ExtractLimits` 已统一为“等于上限允许”，与 A1 SPEC 中“达到/超过”的旧措辞存在文档口径不一致；不是安全缺陷 | 静态确认 |

结论不构成对 Argon2id、XChaCha20-Poly1305、HKDF、zstd/DEFLATE 或 T64-1 的密码学证明；未做外部正式审计、侧信道测量或长时间覆盖引导 fuzz。T64-1 仍只有可逆性与算术一致性证据，没有新增安全声明。

## 2. 范围和方法

完整阅读：

- 规范与背景：`docs/SPEC-T1.md`、`docs/SPEC.md`、`design-t1/01-tensor-design.md`、`02-compression.md`、`03-redteam.md`、`docs/vectors-t1.json`
- 库实现：`t1_format.go`、`t1_kdf.go`、`t1_codec.go`、`t1_stream.go`、`t1_archive.go`、`t1_tensor.go`、`t1_selftest.go`
- 测试：`t1_codec_test.go`、`t1_format_test.go`、`t1_stream_test.go`、`t1_archive_test.go`、`t1_tensor_test.go`、`t1x_test.go`、`cmd/argoseal/t1_main_test.go`
- CLI/兼容：`cmd/argoseal/t1_commands.go`、改动后的 `main.go`/`commands.go`、根包共享 tar/KDF 辅助代码及 A1 的关键回归路径
- 依赖：`go.mod`、`go.sum`、`vendor/modules.txt`、vendored zstd 的来源/许可证、`internal/privatefs`（staging 私有创建）

没有修改生产代码、SPEC、vendor 或既有测试；仅在 `review/t1checks/` 下临时创建探针，完成后已删除该目录的全部探针和缓存。

## 3. 实际运行结果

环境：Go 1.20.14，Windows x64；`GOPROXY=off`、`GOSUMDB=off`、`GOFLAGS=-mod=vendor`，使用独立缓存。

| 命令 | 结果 |
|---|---|
| `go test ./...` | 退出 0；`argoseal` 16.724s、`argoseal/cmd/argoseal` 3.393s、`argoseal/internal/privatefs` 0.050s，全部通过 |
| `go vet ./...` | 退出 0 |
| `go build -o review/t1checks/argoseal-review.exe ./cmd/argoseal` | 退出 0；随后已删除二进制 |
| `argoseal-review.exe --version` | `argoseal 2.0.0`，退出 0 |
| `argoseal-review.exe selftest` | 输出 A1 KAT/往返/篡改与 T1/T1X KDF KAT、严格帧解码、T64 往返与篡改通过；退出 0 |
| `GOOS=linux GOARCH=amd64 go build ./...` | 退出 0（只构建，未运行 Linux 二进制） |
| `GOOS=darwin GOARCH=amd64 go build ./...` | 退出 0（只构建，未运行 macOS 二进制） |

额外的白盒探针通过 `go test -overlay` 临时挂入根包，未在模块根留下测试文件：

- 对 `zstdFrameExtent`/`decodeT1Frame` 喂入 30,000 组随机字节，并对两个语料生成的合法 DEFLATE、zstd 帧做逐字节位翻转与截断；无 panic，未观察到“错误成功”。
- 使用同一 vendored zstd 库的流式编码器（未知内容长度、显式 1 MiB 窗口、CRC 开启）生成 1 B、1,000 B、1 MiB−1、1 MiB 的合法非单段帧；`zstdFrameExtent` 与 `decodeZstdT1Payload` 均接受且逐字节还原。这说明严格解析并非只接受本包 `EncodeAll` 的单段输出形态。
- 尝试用 Windows DOS 设备映射把驱动器指向源目录，再从嵌套子目录路径调用 `cpack`；`DefineDosDeviceW` 在本环境返回 `Access denied`，因此没有运行到 pack，未据此误报实现漏洞。

探针是定向检查，不是完整 fuzz；不代表 zstd 上游或定制解析器已经过穷尽验证。

## 4. 发现

### L1 — 卷/挂载别名指向源目录的**非根子目录**时，pack 的“输出不得在源树内”仍可被绕过

**级别：** Low（需要本机已有或可创建的卷/挂载别名；输出路径由调用者指定）  
**位置：** `cmd/argoseal/commands.go:249-288`（尤其 `261-287` 的身份检查）；T1 调用点 `cmd/argoseal/t1_commands.go:400`、`433-435`；A1 同受影响

**原因：**

1. `checkPackOutputOutsideSource` 的词法比较使用全平台 `foldPath`，能挡住普通大小写/尾随分隔符/8.3 等路径拼写。`EvalSymlinks` 也能解析一般的符号链接/junction。
2. 但 bind mount 或 Windows `subst`/DOS 卷映射不是符号链接，`EvalSymlinks` 不会把别名路径改写为真实卷路径。代码随后只比较“输出路径的每个现存祖先”与 **`srcReal` 源根本身**是否 `os.SameFile`：

   ```go
   if os.SameFile(srcInfo, ancestorInfo) { ... }
   ```

   若别名指向的是 `src/subdir` 而不是 `src`，则 `ancestorInfo` 与 `srcInfo` 的 inode/文件索引不同，检查全部返回 false；词法路径也不以 `srcReal` 开头，检查被绕过。
3. 触发形状（Linux 需先有到嵌套目录的 bind mount；Windows 可由 `subst`/DefineDosDevice 建立驱动器别名）：设真实源为 `/data/source`，别名 `/mnt/alias` 指向 `/data/source/nested`，执行 `argoseal cpack ... /data/source -o /mnt/alias/out.aseal`。输出父目录的实体是 `source/nested`，但检查无法识别它是源根的后代。
4. `cpack` 随后会在这个实际位于源树内的父目录创建 staging 文件，并在 `T1Pack` 的遍历中可能把该 staging 文件当成源文件读入。即使未自包含，也违反“输出（包括 staging）不得位于源目录树内”的策略。

**实际影响：** 范围外进入 staging 的文件位于源树内，可能产生自包含/不断增长的输入或违反备份数据选择策略；不涉及写入源树外、覆盖已有目标或绕过解包路径校验。需要调用者/本机存在指向嵌套源目录的卷别名，故评为 Low。

**最小修复建议：** 在创建 staging 之前，对源树做一次只读目录身份遍历（不进入链接），收集 `(dev, inode)`（Windows 用 `SameFile` 对应的卷序列号+文件索引）集合；再对输出现存祖先（含每个现存父目录）与这个集合比较，而不仅是与源根比较。若无法判定现有祖先身份或遍历失败，应 fail closed。该方案覆盖 bind mount、subst 和嵌套别名；它不能消除并发替换的 TOCTOU，但能关闭确定性的嵌套别名绕过。T1/A1 共用该检查，修复一次即可覆盖两者。

**复现状态：** 未复现。Windows 驱动器映射探针在本环境被 `Access denied` 拒绝，未观察到实际绕过；上述结论由 `os.SameFile` 只比较源根这一代码事实和别名语义静态确认。无 Linux/macOS 运行环境做 bind-mount 实测。

## 5. 重点核对后的正向证据

### 5.1 格式隔离、Header 与 KDF

- `t1_format.go:111-135` 对 `Version=2`、`KDF=2`、suite 2/3、transform 0/1、flags/reserved、payload_kind、chunk_size、参数硬范围逐项校验；`parseT1HeaderBytes` 在分配或 KDF 前完成解析，`newT1DecryptReader` 在 KDF 前做本地限额检查。未知组合不会回退到 A1。
- T1 使用独立 `ARGSEAL2` magic 与独立 T1/ROM 标签；A1 的 `ARGSEAL1` 解析器和 KAT 未复用 T1 的新增域。`T1Open` 在派生之前按 suite 拒绝 A1/T1X，`T1XOpen` 拒绝 suite 2；A1 的旧解析器拒绝 `ARGSEAL2`。交叉拒绝有 Go 测试覆盖。
- `t1_kdf.go:58-130` 的预哈希、keyfile 存在标志/长度前缀、独立 T1 ROM 选择与混入、一次 `argon2id`、HKDF info 与 SPEC-T1 §3 一致。T1/T1X KDF KAT 的 P0/P1/A/KEK 硬编码值与 `docs/vectors-t1.json` 一致；测试运行通过。
- `t1_stream.go:85-147` 的 KCTX 进入 wrap AAD、完整 Header 进入 header tag 和 `H`、T64 密钥在 header tag 之后派生；数据 AAD 覆盖 T1 标签、记录头、完整 `H`、序号与前 tag，Footer 标签/计数/`total_plain` 绑定一致。

### 5.2 帧与压缩

- 解密顺序为：按已认证记录层读取并在硬界内读 body → AEAD 验证 → 可选的 T64 逆变换 → 解析 Frame → 单 codec 解码 → 检查实际输出长度与消费量 → 整帧成功后才赋给 `pending`。`T1DecryptReader.advance` 在 `aead.Open` 成功后才调用 `t64Inverse`；`T1DecryptReader.Close` 再次排空并检查 Footer/计数/尾随。
- 数据记录 `body_len` 在 `25..1,048,600`、`encoded_len=body_len-24` 在 `1..1 MiB`，并在读取前检查；没有按 Header 或 Frame 声明值做无界缓冲。
- raw 要求 `encoded_len == decoded_len`，DEFLATE/zstd 要求严格更小，未知 codec 返回 `ErrUnsupported` 且只尝试一个解码器，没有失败回退。Frame 版本、flags、reserved、decoded_len 上下界、Frame 长度与 encoded_len 一致性均检查。
- DEFLATE 使用实现 `Read`+`ReadByte` 的计数 reader，避免 `compress/flate` 的额外 bufio 预读；读取 `decoded_len+1` 上限、检查实际长度、检查计数等于 whole payload。zstd 先用受限的 RFC 8878 帧头/块边界解析检查 frame 魔数、reserved 位、窗口 ≤1 MiB、无字典、FCS、结束块与校验和位置，再要求 extent 恰好等于 payload 长度；然后才交给设置了并发 1、最大窗口 1 MiB、最大内存 64 MiB、低内存模式的解码器，并检查输出恰好 `decoded_len`、全部输入被消费。
- 现有测试覆盖两个 codec 的截断、尾随零、第二流/帧、输出少一/多一、raw 长度不等、未知 codec、窗口/reserved 位与 zstd 空第二帧；本次额外随机/位翻转与合法流式 zstd 帧探针也通过。未发现“先解压后认证”或“截断/尾随被静默接受”的路径。
- 编码策略 `auto/raw/deflate/zstd` 的候选集、严格更小平局规则和 raw 回退与 SPEC-T1 §4.2 一致；仅压缩候选严格变小才胜出，故压缩不会造成净膨胀。

### 5.3 T64-1/T1X

- `t1_tensor.go` 使用独立 `ARGSEAL2/.../tensor64/...` 标签和固定 `P=BE16(3)||BE16(1)||BE16(16)||BE16(1)`；`HKDF-Extract(DEK, H)` 后以 `TK` 为 PRK 直接 Expand 得 18 块轮材料，符合 SPEC §5.2；轮常量 SHAKE 后缀为 R/profile，未误混入 KCTX。
- GF(2^8) 乘法、AES S/I S-box、M/M⁻¹、三模态正逆顺序、π/π⁻¹ 与正逆轮顺序逐行核对；T64 KAT、正逆往返、尾部长度、块独立、密钥清零与 T1X 篡改测试均通过。T64 不作用于 Header、Footer、tag 或 wrapped DEK，反向只在 AEAD 成功后进入。
- 库的 `T1X*` 函数都带实验性文档标记；默认 `T1*`/A1 路径不调用 T64，suite 2/3 的 transform 必须匹配，T1X 不会因读入 T1/A1 而进入默认套件。
- T64 直接查表会带来缓存/时序风险已在源码中如实标注，报告不把它重复当新发现，也不把“可逆”表述为机密性或安全性增益。

### 5.4 T1 pack/unpack、CLI 与依赖

- `t1_archive.go` 采用与修复后的 A1 相同的 `filepath.Clean`、根 `Lstat`/reparse 和 `WalkDir` 根对象身份复核；tar 名规则、PAX/扩展拒绝、碰撞/隐式父目录、独占创建、staging 私有创建、完整认证后不替换重命名均复用 A1 规则。T1Unpack 在创建 staging 前拒绝 `payload_kind!=2`。
- `T1OpenOptions.MaxOutputBytes`/`T1UnpackOptions.MaxOutputBytes` 用无溢出的 `add > limit || total > limit-add` 做累计检查，零值取 64 GiB；每帧解码硬上限 1 MiB，Footer 校验实际 record 数/解码总字节。边界“等于允许、超过拒绝”测试通过。
- CLI `cseal/copen/cpack/cunpack` 默认 auto 压缩、`none/deflate/zstd` 映射正确；`x*` 缺少 `--experimental` 在读取输入/创建 staging 前退出 2，带门成功时输出 EXPERIMENTAL/实验 stderr 提示，help/JSON/文本 inspect 均有实验标识。`inspect` 只读首部并按 magic 分派，A1 JSON 字段保持原样；三类格式的 JSON `authenticated:false`、`experimental`、suite/transform 标识与数值未认证声明已由 CLI 测试覆盖。
- `copen`/`xopen` 不提供 `--compress`，解码不依赖编码策略；`--compress` 仅作为编码候选，不会写入未认证 Header 作为解码开关。
- `go.mod` 只新增直接依赖 `github.com/klauspost/compress v1.17.9`；`go.sum` 对应新增两项，`vendor/modules.txt` 标明 explicit 及 zstd 所需子包，vendor 内保留上游 LICENSE。使用 `-mod=vendor`、`GOPROXY=off` 的完整测试和当前 CLI 构建均通过；未发现额外依赖、版本漂移或联网需求。

## 6. 非阻断观察与后续工作

- **I1（Info）：** `T1XSeal/T1XOpen/...` 库 API 不会在运行时强制要求一个 `--experimental` 参数；这是规范要求 CLI 显式门、库以文档警告的边界，不是漏洞。集成方不得在默认 UI/工作流中无提示地暴露这些 API；可在后续版本提供单独的显式实验选项类型或独立构建标签，使误用更难发生。
- **I2（Info，文档口径）：** `docs/SPEC.md §6.3` 仍使用“达到/超过上限”字样，而当前实现、`format.go` 注释和测试把 `ExtractLimits` 明确为 inclusive maximum（例如 `MaxFileBytes=8 GiB−1` 的默认值本身要求允许等于）。这不影响 T1 安全结论，但建议在下一版规范校订中统一措辞，避免集成方对边界行为产生不同预期。
- **持续加固：** `zstdFrameExtent` 是新增的自定义不可信字节解析层，虽然本次未见可接受非法帧或拒绝合法帧的缺陷，建议将其纳入覆盖引导 fuzz 的长期语料，并跟踪 `klauspost/compress` 的安全修复；固定版本不等于承诺无 CVE。
- **未做:** 未运行真实 Linux/macOS CLI、跨账户 ACL、字节级确定性跨平台、压缩预言机测量或 T64 计时侧信道实验；不据本次通过宣称这些性质。

## 7. 最终判断

在本次范围、工具链与可见代码下，T1 的实现质量足以作为“可运行的生产候选、仍未经外部密码学审计”继续推进；T1X 保持实验、默认关闭和显著提示的边界是正确的。未发现 Blocker/High/Medium；唯一 Low 是跨平台别名路径的共享 pack 策略残留，且未能在当前受限环境完成动态复现。它与 T1 的密码学核心、压缩认证边界和 T1X 隔离无关，但若安全声明包含“任意卷别名的输出都绝不在源树”，应在修复后再作无条件表述。
