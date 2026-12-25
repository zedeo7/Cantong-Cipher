# Cantong 7z 压缩研究与极简加密压缩软件设计

> 设计稿 / 研究笔记，2026-12-26。目标读者：Cantong 原型实现者、协议评审与发布工程负责人。
> **状态：只做了文献核对和本机外部工具测量；未实现本设计的 Go 代码，未在 UOS 真机测试，未做外部密码学审计。**
> 本文的“高安全 + 高压缩”是目标与可检验的路线，不是目前的安全结论。T64-2 是实验候选，不进入本设计的任何数据路径。

> **与已实现原型的对齐说明（2026-12-26 独立复核后补充，发布前请读）**：本文是**研究设计稿**，不是已冻结规范。后续实现的 `cantong 0.1.0-prototype` 以 [PROTOTYPE.md](../PROTOTYPE.md) 为准，和本文若干**提案值**不同：实际 CTP1 为 `flags u8 + reserved[3]`（合法全零字节相同但字段边界不同）；默认 `--level 5` 为 16 MiB 字典、HashTable4、CRC64，读端 DictCap 32 MiB；默认 `--max-output` 为 8 GiB；原型未交付本文建议的 `--compress none`、inspect、selftest，且强制 NFC 名称。本文 v4 草案（CANTONG4 等）未实现、未冻结。两篇不能合并当作同一个已冻结规范；任何参数/格式变更须另立兼容与评审。

## 0. 结论先行

1. **第一版不做新容器。** 用稳定 Cantong-S / A2-S（suite 4）的既有 X-Wing、Vault、AK、XChaCha20-Poly1305 封装整个 `xz(tar)` 字节流为 **opaque payload (payload_kind=1)**。压缩器跨越 tar 内所有文件，外层仍是逐 1 MiB AEAD 记录；这同时保留稳定信封和跨文件 solid 字典。现有 A2 字节布局、KDF、记录、Footer 一律不动。
2. **不要叫它 7z、`.7z` 或 v4。** 新 CLI 可叫 `cantong`，包建议扩展名 `.ctar`；真正的格式是既有 `ARGSEAL3` suite 4。它不是 7-Zip 兼容格式，不读取或产生 7z AES、7z Header 或 7z 的 AES 口令 KDF。
3. **7z 值得学的是压缩工程，而不是整套容器。** 第一优先是 LZMA2 的跨文件 solid 字典。raw/DEFLATE/zstd 已有稳定实现；BCJ 只在可执行文件语料证明净收益后以可选过滤器引入；BCJ2、PPMd、BZip2、Delta 不进入首个 v4；不采用 7z 加密。
4. **第二阶段才设计 v4。** 新 magic/version、独立的标签域、加密 manifest、块内方法 ID 与字典参数、每块 AEAD、独立 Footer、独立限额；不把一个新 codec ID 或新的帧语义塞进 A2 的 suite 4。v4 只是草案，未经实现前不分配发布格式号或提供互操作承诺。
5. **安全表述以证据为界。** 压缩必须在 AEAD 内；逐记录认证后才把该段交给解码器；最终目录只在完整全流、Footer、限额和尾随检查成功后提交。但流式解压不是“整个归档在零解压前已全部认证”。当前没有 G3/G4/G5 的完成证据，更无外部审计；不能说“真正高安全已实现”。
6. **可移植性的捷径是纯 Go、无 CGO、运行时不调用 `xz`/`zstd`/`7z`。** UOS 常见 amd64、arm64、loongarch64、mips64el，另有 sw64。Go 上游支持前四种对应 GOARCH，但只有 amd64/arm64 是一线端口；loong64 还有新版 ABI 2.0 与旧 UOS/Loongnix 的 ABI 1.0 之分，sw64 不在上游 Go 列表。发布必须按真实架构/ABI 分开验收，不能用 QEMU 冒充实机证据。
7. **初步实测只支持“值得做 solid 原型”，不是产品性能承诺。** 本机原生 `xz -6` 的 whole-tar 输出在 source/binary/mixed 上比逐 1 MiB 独立 xz 代理明显更小；zstd 也显示相同方向。x86 BCJ 在这个 x86-64 可执行文件样本上使压缩字节减少 3.15%；一个合成 PCM 样本上 Delta 反而增大 0.88%。详见 §8 与 `research/bench/`。

## 1. 既有基线与不能悄悄改变的东西

已核对 [Cantong README](../README.md)、[ROADMAP](../ROADMAP.md)、[预印本 §2.3、§4、§9](../papers/Cantong-Cipher-Preprint-2026-12-26.md)、[ArgoSeal README](../../argoseal/README.md)、[SPEC-A2](../../argoseal/docs/SPEC-A2.md)、[`t1_codec.go`](../../argoseal/t1_codec.go)、[`t1_archive.go`](../../argoseal/t1_archive.go) 及 [`a2_archive.go`](../../argoseal/a2_archive.go)。

- **稳定线是 A2-S / suite 4。** 口令只解锁本地 Vault（Argon2id 一次）；每归档随机 32 B AK；接收者槽用固定版本 X-Wing 封装 AK；`K_aead=HKDF-SHA-256(AK, nonce_prefix, "aead-key"||H_full)`；数据用 XChaCha20-Poly1305，AAD 把记录头、完整 Header 哈希、索引和前一 tag 串起来。A2-X / suite 5 的 T64-2 有 G3 OPEN、NO-GO for G4 的明确边界，因此这里不使用、不探测、不派生其密钥。
- **A2-S 不是通用的整体压缩归档容器。** 稳定 A2 的压缩发生在每个 ≤1 MiB 明文的 Frame 内：`frame_version=1 || codec_id || flags || reserved || decoded_len(u32)|| payload`；codec 0 raw、1 raw DEFLATE、2 zstd。每条记录单独压缩/选择，所以字典和统计建模在每个 1 MiB 边界重置；同一文件跨帧、不同文件之间的冗余不能共享字典。
- **A2-S 的不透明载荷是逃生口，也是第一阶段的关键。** `payload_kind=1` 接受任意字节，既有的 `A2Seal/A2Open` API 不需要知道这些字节内部是一个 xz 流。`payload_kind=2` 才要求规范 tar；`a2unpack` 不应用于 kind=1。
- **A2 Footer 是链尾，不是可忽略的提示。** 非末数据记录必须为 1 MiB 明文，短帧后只能 Footer，Footer 验证明文计数、tag 和 EOF 后才算完整成功；任何不合法组合失败。新 CLI 必须继承“先检查、私有 staging、成功后提交、不覆盖”的外部行为，而不是用 `tarfile`/`unzip` 式便利默认覆盖安全属性。
- 预印本和 README 已明确：压缩长度侧信道、Vault 单点、静态归档无前向保密、无发送者认证、X-Wing 仍是 Internet-Draft、内部测试不等于外部审计。本设计不新增“抗量子”“绝对安全”“军用级”等结论。

## 2. 7-Zip 压缩方法梳理与取舍

### 2.1 先把四层拆开

7z 页面把 **archive container、压缩方法、预处理过滤器、AES-256 加密**放在一起宣传；设计时必须拆开：

| 层 | 7z 的做法 | Cantong 的选择 |
|---|---|---|
| 容器 | 7z Header/Start Header、EncodedHeader、StreamsInfo/FilesInfo、coded 数据流，方法可组合为 coder 图；支持 solid、Unicode 名、压缩 Header | 第一阶段不改 A2 容器；v4 是另一套明确版本化的记录容器，不实现 7z 解析兼容 |
| 压缩 | LZMA、LZMA2（后来为 7z 默认）、PPMd、BZip2、Copy；7z 可装多方法 | 可用 raw/DEFLATE/zstd/LZMA2；第一阶段只用 LZMA2；其他按收益严格筛选 |
| 过滤 | x86 BCJ、BCJ2、ARM/ARMT/ARM64、PowerPC、SPARC、IA64、Delta、Swap 等 | BCJ 是可选预处理，不是加密或独立压缩；先 x86，ARM64 需 PoC 和真机；不做 BCJ2、Swap、Delta 的初期实现 |
| 加密 | 7z AES-256，口令经 SHA-256 迭代派生密钥；可加密数据、Header，分支为标准 7z 特性 | **完全不用**。只用稳定 A2-S 的 Vault/X-Wing/XChaCha20-Poly1305；新 v4 用独立标签重新派生，绝不复用 7z 的 KDF |

来源：7-Zip 官方 [7z Format](https://www.7-zip.org/7z.html)、[LZMA SDK](https://www.7-zip.org/sdk.html)；官方 7z 页面明确把 AES 与压缩方法分开，并说明 LZMA 的变长字典与解码内存取决于 DictionarySize。A2 的密钥层级见 [SPEC-A2 §2–§4](../../argoseal/docs/SPEC-A2.md)。

### 2.2 压缩方法逐项判断

| 方法 | 机制与适合负载 | 主要代价 / 对 Cantong 的风险 | 本路线处置 |
|---|---|---|---|
| **LZMA** | LZ77 类字典匹配 + 区间编码；对文本、源码、重复结构有高压缩率；字面量上下文与匹配/rep 模型让建模强于 DEFLATE。传统 7z 默认方法，后来为 LZMA2 | 编码器 CPU/内存较大；解码至少需要字典量级内存；原生 LZMA2 的 flush/独立块支持比 LZMA1 更适合流式。直接拿一个匿名 `LZMA` 字节流与 `xz` 混称会造成格式歧义 | 不单独接 LZMA1；用 **xz 容器中的 LZMA2** 做第一阶段；v4 草案用 raw LZMA2，需另做严格解码器 |
| **LZMA2** | LZMA 的续作：支持按块 flush、未压缩 chunk、更易于状态化实现/多线程；是 xz 规格中唯一允许的 LZMA 类末过滤器 | 压缩参数、多线程、块大小会改变内存；解码上限必须由格式/认证参数约束，不能信“文件不大”。纯 Go 实现的吞吐、RSS 与原生 liblzma 不可等同 | **P0**：第一阶段单一 xz/LZMA2 solid 流；v4 在 strict decoder 与基准过关后作为块方法 |
| **BCJ x86 / ARM / ARM64 等** | 把调用/跳转/分支的相对地址转为绝对地址，提升同架构可执行代码的冗余；**不是一个完整的压缩器**，必须后接压缩器。xz 有 x86、ARM、ARM64 等注册过滤器，各自对齐要求不同 | 对非代码/混合字节或错误对齐可能有害；不同 ISA、代码段起始对齐、PE/ELF 边界需处理。解码回归必须逐字节一致 | **P2**：只作为 v4 可选过滤器；先 x86，再 ARM64；不进入第一阶段，不做全局盲开 |
| **BCJ2** | 7-Zip 特有的 x86 分支转换器，多为四路流（主/相对调用/跳转/选择器），压缩器可分别处理再还原；属方法图的一部分 | 多输入多输出、依赖控制流、实现/测试复杂；不是 xz 的 BCJ，与纯 Go 极简目标不匹配 | **不做**，明确不把 BCJ 与 BCJ2 混为一谈。BCJ2 的资料见 [p7zip 旧手册 method](https://sources.debian.org/src/p7zip/16.02%2bdfsg-8/DOC/MANUAL/cmdline/switches/method.htm) |
| **Delta** | 对当前字节与前面固定距离字节作差；可帮助未压缩位图、PCM 等相邻样本相关性高的数据 | 距离 1…256 需按类型选；对文本/已压缩数据可能无益。本机合成 PCM 样本上 `dist=2` 反而增大 0.88%，说明“有过滤器”不等于“必然更小” | **暂缓**；先做有真实负载收益的 v4 数据和资源证据，不因 7z 有它就加层 |
| **PPMd** | 基于上下文的符号预测/统计模型，PPMdH 小改型；通常擅长文本。7z 内置 PPMd | 模型阶数/内存影响大；纯 Go 可审计实现不现成，解码器与资源炸弹面增加；与 LZMA2 的文本收益重叠 | **不进 v4 第一版**；除非公开语料上相对 LZMA2 有稳定、值得维护的增益且能提供受限纯 Go 解码器 |
| **BZip2** | Burrows–Wheeler 变换 + 游程/MTF + Huffman；对文本/源码中等压缩率 | 块变换/排序的 CPU 与内存；现有多数格式中已有 zstd/LZMA2。Go 中通常需额外 C 或第三方实现，可能引入 CGO/分发差异 | **不进 v4**；若未来需要，只能作为独立方法 ID 经基准批准，不塞进“auto 候选大杂烩” |
| **DEFLATE** | LZ77（最长 258、32 KiB 窗口）+ 每块 Huffman；RFC 1951。极普及、解码快、内存小 | 压缩率明显弱于 LZMA2/zstd 高档；不是安全校验，DEFLATE 的规则解析必须严格 | 已有 raw DEFLATE 稳定路径；**保留**为低资源/兼容候选，v4 可选 codec 1；第一版不重写 |
| **Zstd** | 帧/块结构，FSE/Huffman/匹配序列；有明确的窗口和可选字典 ID；RFC 8878。fast 档速度/内存很好，高档可接近高压缩率 | 可被恶意帧声明大 window / 多 frame / skippable / 字典依赖；解码器须只接受已认证的受限单帧。20+ 高档很慢；它是 RFC 信息类标准而非 Standards Track，不是“加密标准” | **P0/P1 保留**；第一阶段外层仍是 zstd+DEFLATE 现有帧，v4 块候选 raw/zstd（+DEFLATE）；只允许无外置字典的普通单帧 |

Docs：[xz File Format v1.2.1 §5.3](https://tukaani.org/xz/xz-file-format.txt)、[xz(1) Filters](https://tukaani.org/xz/man/xz.1.html)、[RFC 1951](https://www.rfc-editor.org/rfc/rfc1951.txt)、[RFC 8878](https://www.rfc-editor.org/rfc/rfc8878.html)。RFC 8878 说明 frame 独立、block 之间可依赖历史，且有 window/dictionary 字段；不能把任意多帧拼接当成我们协议的一个压缩单元。

### 2.3 字典、字面量/匹配与 solid 的准确含义

- **字典（window / DictionarySize）** 是可回指的最大历史字节数。LZMA2 的 xz 属性可编码 4 KiB 到 4 GiB 的字典；zstd 的 Window_Size 决定解码窗口下界；DEFLATE 的固定 32 KiB 距离窗口不等于它自己的 header 可调参数。字典越大，跨文件/长距离匹配的潜力越大，**不代表每个输入都会改进**，并直接增大解码工作集。
- LZMA 的字面量不是裸字节：编码器用 `(lc,lp,pb)` 等上下文对字面量建模，再结合字典匹配、重复距离/长度等；所以它能利用上下文概率而不是仅“查重”。语义来自 LZMA SDK；本报告不把内部编码细节当作自定义算法，也不自行写 LZMA 熵编码器。
- **solid 压缩**指多个文件在同一个连续压缩上下文中编码，后文件可引用前文件仍在字典内的内容，并使统计模型跨文件延续；不是“一次压缩后加密”这句的同义词，也不是新的密码原语。7z 把文件分入 solid blocks，以 RAR/7z 类归档减少每文件冷启动/重置与字典损失；代价是读一个文件可能要从它所在块的起点解码，不能把它当成随机访问的独立文件。
- **单流但多块**是 xz 正常语义：同一 stream 可以有多个 block，每个 block 可独立解压，后面 block 不继承前面字典；文件索引与尾字典在 stream footer/index。**一个 xz stream 不等于一个 xz block**，文档和测试不能混用这两个词。v4 的“独立块”是应用层记录边界，不等同于 xz 的 block。

### 2.4 7z AES 为什么不能照搬

7z 的 AES 口令直接派生数据加密密钥、使用 7z 自身 header/方法参数，安全边界和执行路径都与 Cantong 不同。Cantong 的稳定组合是：口令只对 Vault 做一次 Argon2id；每个归档独立 AK；X-Wing 把 AK 封装给 1–256 接收者；HKDF 用 header 哈希把记录绑定；XChaCha20-Poly1305 加密与认证。**不在归档上再做密码栈，不引入 7z 的 AES 派生/非标准 KDF 对照，不为了“像 7z”复制它的未知字段。** 新 v4 可以复用同一类库和 Vault，但所有标签/密钥派生必须独立版本化。

### 2.5 优先级总表

| 优先级 | 项 | 进入条件 | 失败/停止条件 |
|---|---|---|---|
| P0 | 单一 xz/LZMA2 包整个 tar；A2-S 不透明载荷；`--compress none` | 第一阶段封装器可完成、安全/resource 测试过、公开语料相对 `a2pack` 有净收益 | 为接入必须改 A2 或核心解码不可受限：停，只保留报告 |
| P0 | raw 回退、zstd/DEFLATE 稳定帧继续可用 | 不破坏旧归档 | 新 wrapper 不得强制覆盖旧 `argoseal` 命令 |
| P2 | v4 块级 raw/zstd/DEFLATE，后续 raw LZMA2 | 第一阶段性能和证据证明块重置值得工程成本；纯 Go strict decoder 有界 | 仅靠 CGO 或库不满足内存/严格性：不发布该 codec，不强塞 |
| P2 | x86 再 ARM64 BCJ | 每种 ISA/目标有净收益、对齐规则、KAT/fuzz、可选关闭 | 无稳定收益/无真机：不合并自动路径 |
| 不做 | BCJ2、PPMd、BZip2、Swap、Delta 默认、外置 zstd 字典、T64-2 | 需要新立项、公开数据和维护证据 | 不无限加方法，不把“更多算法”当安全或压缩进展 |

## 3. 极简软件：CLI、扩展名与 A2-S 的关系

### 3.1 对外形态

软件名用 **Cantong**，可执行文件 `cantong`。第一阶段仅一个 CLI，不做守护进程、网络服务、GUI、自动更新、云同步或密钥托管。代码建议由独立小包/命令调用稳定 `argoseal` 库；发布前解决合法模块/命令命名，不重命名现有魔数/旧命令。

推荐扩展名 **`.ctar`**（Cantong archive），例如 `team-docs.ctar`。它是应用约定，不是安全边界：**识别必须看魔数/结构化解析，扩展名不能触发信任**。不采用 `.7z`，以免被 Explorer、7-Zip 或用户当成 7z；不把原型命名 `v4`，不宣称可被 7-Zip/WinRAR 打开。`.ctar` 同时可承载未来的 v4 文件，由文件内部 magic/version 区分，不由扩展名/文件名猜。

### 3.2 最小但完整的命令面

```text
cantong vault init  -o VAULT [--profile fast|balanced|paranoid] [--passphrase-file FILE]
cantong vault pub   -i VAULT -o RECIPIENT [--passphrase-file FILE]
cantong pack        -o OUT.ctar --to RECIPIENT [--to RECIPIENT ...] [--compress xz|none] DIR
cantong unpack      -i ARCHIVE.ctar -o NEWDIR --vault VAULT [--max-output BYTES] [--passphrase-file FILE]
cantong inspect     ARCHIVE.ctar [--json]
cantong selftest
```

- 第一阶段先做目录 pack；任意普通文件的 `seal/open`（把单个文件作为 opaque 输入）可在同一封装器上追加，但不为它再设计新格式。暂不接受不可信 tar 作为输入自动解包（避免把“用户给的 tar”与“产品生成 canonical tar”混淆）；若支持后续明确 `--input-tar` 并走同一限额。
- `--to` 可重复、至少一个；`--vault` 只在打开时解锁。Vault/recipient 文件仍严格按现有 A2 解析（普通文件、大小/字段/尾部 JSON 限制），不添加口令 fallback、自动搜索密钥或静默默认身份。
- `pack` 默认 `--compress xz`（单 xz/LZMA2 solid）；`--compress none` 是重要逃生口，用于交互式/可注入秘密、已有压缩、时间/内存极端受限或要诊断长度侧信道。两种模式共享同一 canonical tar、同一 A2-S 加密、同一限额和同一原子提交。`none` 不摘掉 tar 元数据，也不等于隐藏总长度。
- `inspect` 只报告公开 A2 Header 与结构（未认证），不读取/打印正文、文件名、压缩码流，不调用 Argon2id/KEM；若带 `--vault` 做认证后的详细查看，应是另一个明确命名的能力，首版可不做。
- 不提供 `--force` 覆盖已有目标；不提供清空/删除原目录；退出码与错误类别沿用稳定 A2 语义（错误 Vault/口令/认证失败统一退出 3，参数 2，资源限额/格式等按现有映射，具体以已发布稳定 CLI 为准）。源/输出/Vault 重叠时拒绝。

### 3.3 第一阶段不透明的应用内层：`CTP1`

如果直接把 xz 字节流放进 `A2Seal(payload_kind=1)`，`a2open` 只能得到 xz 字节，无法区分“原本就是任意二进制”与“Cantong tar 包”。因此建议在 A2 的**密文内部**加极小的、固定 10 B 的 pack profile 头，完全不改 A2：

```text
CTP1 明文（将成为 A2 opaque plaintext 的前缀，全部在 AEAD 内）
  magic[4] = "CTP1"
  version   u8 = 1
  codec     u8 = 0 raw-tar | 1 xz-lzma2
  flags     u16 BE = 0
  reserved  u16 BE = 0
  payload   canonical tar 字节，若 codec=0
            或恰好一个 xz stream 的字节，若 codec=1
```

这只是应用封装，不是 A2 Header 的 field、不是新 suite、不是 v4。A2 Header 仍为 suite 4、version 3、payload_kind=1，整个 CTP1+payload 属于 A2 的不透明明文并受外层逐帧 AEAD 保护。`cantong unpack` 必须认证 A2、严格解析 CTP1 的版本/codec/flags/reserved 后选唯一解码路径；未知 codec 报“不支持”，不探测/回退。`a2open` 得到的是 CTP1+xz 字节，不是原始 tar，这应写入 README 防误用。

若并行原型先实现“无 CTP1、直接封 xz”的预版本，可以保留作短命实验，但发布/互操作测试前必须冻结 CTP1 或等价显式 profile；不能靠后缀、sniff 魔数或“试 xz 失败就当 tar”来识别，因为 authenticated 不代表发送者可信，错误回退会扩大解析器攻击面。

### 3.4 数据流与边界

```text
pack:
  DIR -> 既有安全遍历/规范 tar（PAX、仅普通文件/目录、固定元数据）
      -> [CTP1 codec=1]
      -> 单一 xz stream：LZMA2、8 MiB 字典、一块/整个流
      -> A2Seal（suite 4, kind 1）：每 1 MiB 密文记录，逐记录独立 tag
      -> OUT.ctar

unpack:
  OUT.ctar -> A2 Header/槽/KEM/header_tag 验证（认证前不触碰载荷）
           -> A2Open：每记录 tag 成功后才释放该记录明文
           -> 严格 CTP1 -> 严格单 xz stream（DictCap 上限、单 stream、精确 EOF、输出计数）
           -> 既有安全 tar 解包到私有 staging（条目/单文件/总计/路径/类型限制）
           -> 全流+Footer+无尾随+限额全部成功后原子改名提交
```

**注意措辞。** `A2Open` 逐帧认证后流式把 xz 明文交给解压器，因此不是“任何解压前整个归档都认证完了”。对攻击者伪造/篡改，未认证的 xz 字节不会进入解码器；但一个合法公钥加密的恶意 xz 输入仍要靠资源限额与严格解析挡住。最终明文目录直到完整链尾验证成功才出现，失败时只清理 staging。

## 4. 第一阶段原型实施规格（低风险）

### 4.1 依赖、编码器与解码器

- 纯 Go 候选：`github.com/ulikunitz/xz`。本次核对的最新文档/源为 **v0.5.18**；正式接入必须固定精确版本、保留 license/NOTICE、vendor 离线并记录校验和，不能 `@latest`。`pkg.go.dev` 注明该包为 BSD-3-Clause、完全 Go 无 C 依赖、实现 xz 1.0.4 且不含非 LZMA2 过滤器；其 README 也坦率说明压缩比/速度不能与原生 xz 工具等同。**它不是已由本报告审计过的安全解码器**，需 fuzz/负向测试与依赖升级政策。
- v0.5.18 的 `xz.WriterConfig` 零值填充为：LZMA2、`DictCap=8 MiB`、`BufSize=4096`、`BlockSize=math.MaxInt64`（默认单 block）、CRC64、默认 LZMA2 properties `(lc=3,lp=0,pb=2)`。原型显式固定 DictCap=8 MiB、BlockSize=MaxInt64、CheckSum=CRC32（CRC 只是外层认证之内的损坏检测，不是 MAC；也可选 CRC64，代价 4 B/块）。实际库 API 以锁定版本为准。不要对外称“与原生 xz -6 字节完全相同”；纯 Go 编码器不承诺位级复现。
- v0.5.18 `ReaderConfig{DictCap, SingleStream}`：**零值 `DictCap` 是每块 128 MiB，对本项目默认过大**；`SingleStream=false` 会接受多 stream 与 padding。原型必须 `SingleStream:true` 并在 pin 的版本上验证：额外 stream/padding/尾随被拒绝，不能照搬 CLI `xz --single-stream` 的“忽略尾随”语义。`DictCap` 限制的是每个 xz block 声明的字典，不是解压输出；值需考虑库对写出字典的舍入/属性编码，并用负测试确认不误拒我们自己的流。
- 建议第一阶段解码硬参数：声明字典上限 **16 MiB**，允许已校验的整流字典/内存峰值显著低于 256 MiB；若实际纯 Go 库的额外缓冲接近或超过该预算，先降默认而非放宽到 128 MiB/GB。外部 `xz -6` 的 11.8 MiB 解码 RSS 不能直接套给纯 Go。
- 单一 xz 层不实现 BCJ/Delta、多 filter chain、多线程、字典文件或外部命令；`xz`/`zstd` 仅在研究测量中使用，不能成为 `cantong` 的运行依赖。第一版无需 zstd CLI；已有稳定 zstd/DEFLATE 码仍供原 `argoseal` 命令使用。
- 压缩输出在写端可流式生成；若结构需要先写 CTP1 头再写 xz，包头是固定字节，不必把整个 tar 缓存在内存。若要 `codec=0 raw-tar`，同样可直接流 tar。任何多趟/临时文件都只能落在私有 0600 临时区，结束后清理，不把秘密写到可预测临时路径。

### 4.2 为什么它得到跨文件 solid，而不改 T1 帧

设规范 tar 流 `T = T_0 || T_1 || ... || T_{k-1}`（每段是外层 1 MiB 记录切片）。原型是 `Enc_A2 ⊗ xz(T)`，**不是** `Enc_A2 ⊗ xz(T_0) || ... || xz(T_{k-1})`。xz/LZMA2 的编码器状态看到整个 T，后一个 1 MiB 切片即使落在不同文件也能引用此前文件仍在字典里的字节；外层只把已经生成的压缩字节切段加密，绝不重置内层编码器。

| 属性 | 当前 A1/T1/A2-S 帧（raw/DEFLATE/zstd 逐帧） | 第一阶段 xz-solid 原型 |
|---|---|---|
| 压缩上下文 | 每 1 MiB 重新开始、最多 1 MiB zstd window 候选；文件边界无效，但帧边界有效 | 一个 LZMA2 流/字典（原型 8 MiB）贯穿整个 tar；跨帧、跨文件命中 |
| solid / 随机访问 | 每帧可独立解码，位置 i 可单独处理；短帧规则便于 chain | 要读后段必须从 xz 起点解压到那里；没有文件级随机访问，整体重排/改一处通常要重压缩 |
| 解码资源上界 | 每帧硬上限 1 MiB，最容易按帧做 O(1) 诊断和并行 | 输出全流总量受限额；字典固定 8–16 MiB；解码到目标前的累计 CPU/磁盘/输出更大 |
| 元数据与格式 | T1 Frame header 每帧 8 B + A2 record 24 B + tag；规范 tar；兼容旧命令 | 外层不变；内层额外 xz headers/index/footer 与大块状态。A2 Header/大小、Footer、逐帧 tag 仍可见/可验 |
| 不压缩逃生 | `a2pack --compress none`（raw 帧） | `cantong pack --compress none`（CTP1 raw-tar；可比较同一信封的压缩净收益） |

**它不把 A2 的 1 MiB 输出限制扩大。** “压缩器跨帧”和“AEAD/解码输出仍分帧”是两件事：内层字典跨记录，外层记录链仍每次只接收/认证 1 MiB；整个 xz 的累计 tar 输出必须另设硬计数（见 §5.3），不能把 A2 `MaxOutputBytes` 对 opaque 密文的应用误当成对解压后 tar 的限制。

## 5. 后续 Cantong v4 容器草案（未冻结，不实现前不作兼容承诺）

### 5.1 为何是新版本，以及复用什么

v4 目标不是“再把 T64 放到帧里”，而是解决 xz 单流无法按需重置、压缩方法固定、大文件流式内存和选择性解压的矛盾。它应是 **新文件格式家族**：新 magic `CANTONG4`、version 4、suite 6（仅稳定原语，无 T64），独立标签 `CANTONG4/.../v1\0`；复用的是 **实现与协议思想**（Vault、同一固定版本 X-Wing 及接收者 bundle、XChaCha20-Poly1305、HKDF、私有 staging、安全 tar 经验），不能直接复用 A2 的 suite 4 记录解析/密钥域。一个 A2 读取器看到新 magic 必须直接拒绝，一个 v4 读取器也只认 v4，不把 suite 5 当 v4。

**何时必须升版本：** 新 magic/新 suite/新 KDF label；帧或记录头布局、AAD 覆盖范围、nonce/AAD 语义、Footer 字段/认证方式、manifest 编码、限额含义、路径/元数据语义改变，或新增默认/新变换改变旧读者对同一字节的解释——都必须新 version/major，不偷改 A2。新增一个**纯可选**压缩 method ID 若旧读者明确以 `ErrUnsupported` 拒绝、且不改变旧字节语义，可在同一 v4 容器版本中作为已登记扩展；但一旦发布，method 的 ID/字节语法/精确限额也冻结。发布前最后可调整，发布后不能把“试验 codec 3”无声换成另一种算法。

### 5.2 公开 Header 与密钥

v4 草案复用与 A2 同型的公开前缀+接收者槽：

| 字段 | 草案宽度 | 规则 |
|---|---:|---|
| magic/version/suite | 8+2+2 B | `CANTONG4`、4、6；其他拒绝 |
| flags / payload_kind / transform | 2+1+1 B | flags=0；kind=1：manifest+内容流；transform=0；不定义 T64 值 |
| header_len | u32 BE | `48 + 1208*N + 16`，N∈[1,256] |
| block_limit | u32 BE | 逻辑块最大明文字节，建议 ∈{4,8,16,32} MiB，默认 16 MiB；不是 AEAD chunk 的明文限制混称 |
| nonce_prefix | 16 B | 每归档 CSPRNG |
| slot_count / reserved | u16/u16/u32 | 1..256；保留必须 0 |
| slots | 每槽 1208 B | 同 A2 的 hint(16)、slot_nonce(24)、X-Wing ct(1120)、wrapped AK(48) 的公开形状；所有派生标签改为 C4 域 |
| header_tag | 16 B | AK 对完整 prefix+slots（含 wrapped AK）的认证；不同标签域 |

`H_full=SHA-256(完整 v4 Header)`；`K_slot` 和包 AK 的 XChaCha 认证使用 `CANTONG4/slot-key/v1`、`CANTONG4/slot-aad/v1` 等全新域；`K_aead`、manifest、blocks、Footer 的 HKDF 标签全部使用 `CANTONG4/...`，不从 A2 的 `ARGSEAL3/...` 派生。接收者 hint 可继续用既有公钥包；Vault 格式仍 `ARGVAULT`（口令/身份根共享，不引入新 KDF/二套口令）。任何 header/slot/header_tag 失败在进入记录解析前统一认证失败。**以下是协议草案字段，final byte offsets、标签串、长度上界须形成独立 SPEC 和 KAT 后才可编码互通。**

### 5.3 Manifest 全加密与逻辑内容

v4 不再必须把 tar 当最终明文。逻辑内容流 `D` 是按 manifest 顺序拼接的所有普通文件原始字节；目录/空文件在 manifest 里表达，不需要 tar 头。`Manifest` 是第 0 条记录、在 AEAD 内，先于任何文件名/大小解释：

```text
Record 0 plaintext（encrypted/authenticated）:
  C4M1[4] | manifest_version u8=1 | flags u8=0 | reserved u16=0
  entry_count u32 BE | total_content_bytes u64 BE
  entries...（按路径原始 UTF-8 字节排序，不重复）
Entry:
  type u8: 1 regular, 2 directory
  flags u8=0 | reserved u16=0
  size u64 BE          # 文件字节数；目录为 0；总和不溢出
  path_len u32 BE      # 1..4096 B；每分量长度/OS 限制另验
  path[path_len]       # 相对、UTF-8、'/' 分隔；无 NUL/空分量/'.'/'..'；不保留盘符、反斜杠或绝对路径
```

建议限额：manifest 明文 ≤16 MiB、entry_count ≤100 000、路径≤4096 B；首版只普通文件/目录，**不保留符号链接、硬链接、设备/FIFO、扩展属性、setuid、UID/GID、原始 mtime**；文件 mode 规范为 0600、目录 0700，防止不可信归档写可执行/特殊权限。若未来要保留更多元数据，必须扩展 manifest version/明确安全策略，不改变旧解释。大小/路径/总数超限在认证 manifest 后、分配/创建文件前拒绝。`total_content_bytes` 只是认证声明，仍要与实际解码累计独立核对。

加密文件名的保证来自整条 manifest 在 AEAD 内；v4 公开 Header/记录长度/数量仍可被看见，**不隐藏文件名长度和文件数对内层记录长度的统计影响**。错误消息不要向无关日志回显路径；本地解包者当然会看到自己的文件名。

### 5.4 块记录、方法/参数与流式 AEAD

每条数据记录解封后是一个 `BlockHeader || encoded_payload`，外层 `type/flags/reserved/body_len` 为 AAD 的一部分。草案 BlockHeader 16 B（字段可再评审）：

| 字段 | 宽度 | 规则 |
|---|---:|---|
| block_version / codec / filter / flags | 1+1+1+1 B | block_version=1；flags=0；未知组合拒绝 |
| dict_log2 | u8 | 字典/窗口参数指数；raw/DEFLATE 必须 0 |
| reserved | 3 B | 必须 0 |
| decoded_len | u32 BE | 1..block_limit；非末块必须恰好 block_limit，末块为余数；`total_content_bytes=0` 时无数据块 |
| encoded_len | u32 BE | 必须等于实际 encoded payload 长，且由 AEAD body_len 交叉核对 |

建议 codec ID（**草案，不是已实现互操作号**）：`0 raw`、`1 raw DEFLATE`、`2 zstd`（普通单个 frame，无字典 ID/无 skippable）、`3 raw LZMA2`（待严格纯 Go 解码器，含 EOS 精确结束检查）。`filter_id=0 none、1 x86 BCJ、2 ARM64 BCJ`，仅在已认证参数满足时可逆还原。BCJ 只能作为 codec 3 前的可选预处理（先不扩大支持矩阵），必须记录段起始 alignment/offset；x86 alignment=1，ARM64 alignment=4 且最佳 4096，使用 BCJ 时仅对确认是目标 ISA 可执行范围处理的块启用，错用/非对齐要由编码器避免并在解码器验证，绝不能对任意 tar 的文本/已压缩区“盲开”。解码顺序：AEAD 验证 → 读已认证 BlockHeader → 解压得 filter 后字节 → 逆 filter（如有）→ 得原始内容并核对 decoded_len → 写入对应 logical content 范围。BCJ 不改变长度，仍保留错误回退禁止。

参数上限草案：

- `block_limit` 公共头固定 {4,8,16,32} MiB，默认 16 MiB。块长决定一次压缩/解码的工作集；zstd 默认 `window_log=min(23,log2(block_limit))`（≤8 MiB），上限 `min(log2(block_limit), 25)`；LZMA2 `dict_log2` 取 20..25 且声明字典≤block_limit；默认字典=block_limit。DEFLATE 固定 32 KiB、参数 0；raw 不用字典。计算/编码器必须使用合法 xz/LZMA2 属性可表达值，解码时规范化校验，禁止 4 GiB 字典等未批准值。
- 首版编码器建议 `fast`: raw/zstd fast；`balanced`: raw/DEFLATE-9/zstd 适当档；`max`: 在可用且已测的 LZMA2 与 zstd 高档中选最小，**不把未证明可移植的库或 BCJ 默认开启**。候选用严格更小者，伪头/参数计入大小；相同大小优先 raw，其次固定优先级（如 raw→DEFLATE→zstd→LZMA2），不允许 tie 随机化。级别/压缩速度不是解码格式字段，解码只由已认证 codec/params 决定，永不 raw fallback。
- 若编码后 payload≥原文长度，必须落 raw；因此 AEAD 压缩块被限制为 encoded_len≤decoded_len≤block_limit，record body 上界可预付：`block_limit+16 B BlockHeader+16 B tag`。解码器先按长度上界检查再分配；任何压缩器输出膨胀都回退 raw。
- **流式 AEAD 块**用现有每记录一次 XChaCha20-Poly1305 的方式实现，不发明新 AEAD：写出器每凑够一块，压缩并 seal 完整记录，record 号 i 从 1 开始；nonce=`nonce_prefix||BE64(0x4000000000000000+i-1)`；AAD=`CANTONG4/block/v1\0 || R_i || H_full || BE64(i) || prevTag`，manifest 用 `0x6000…` 域、Footer 用 `0x8000…`，Header tag 用 `0xC000…`；所有域/域前缀互斥。manifest 的 prevTag 初始 16 个 0；随后 prevTag 是上一完整记录 tag；AK 每归档随机且域分离，绝不跨标签复用 nonce。这里给的是草案常量，SPEC 冻结时用完整 16 B 域标签消歧并写 KAT。
- 接收端**先验整条记录 tag**，再读取该条内 BlockHeader 与选择解码器；不在 tag 成功前解压/解析文件名/分配字典。每次只保留当前记录（也可双缓冲用于并行，但内存计入预算），输出流式进 staging 或映射到 manifest 文件偏移；不允许一个块输出超过 decoded_len（`LimitReader(n+1)` 风格）或少于 n，解码器必须消耗恰好 encoded_len（无第二个成员/尾随/隐藏未用字节）。错误后停止处理后续块，绝不切换 codec。

### 5.5 Footer、尾随和错误

记录序列为 `Manifest(0), Block(1..n), Footer`；Footer 自身也是独立 AEAD 记录，含 `C4EOF` label、`n`、`total_content_bytes`、manifest长度/摘要与 `prevTag` 绑定，nonce 在 Footer 域；AAD 还包含 Footer record header、H_full、n、total 和最后数据/ manifest 的 prevTag。验证后要求：计数与 manifest/实际累计一致、n 与所有块对应、所有应出现块都在、Footer 后 EOF 无任何字节、无第二个文件/成员。**Footer 是认证链的一部分，不只是未认证尾部计数。**

错误分层：公开 header 的结构错误可在 KDF 前报格式/不支持；认证域失败（错误 Vault、槽不匹配、header tag、manifest/block/footer tag、截断造成的提前 EOF）对外统一 `authentication failed` 类，不区分“第几字节错”“口令错”或 padding 细节。已成功认证之后的长度/方法/限额/结构错误分别报统一格式/不支持/资源限额，但不能成为对未持有 AK 的攻击者的解密 oracle；所有退出路径不留最终明文、删除 staging/临时文件，不同时覆盖原目标。`inspect` 永远标未认证。诊断日志不做明文转储；崩溃/核心转储不在保证范围。

### 5.6 v4 暂不承诺的能力

v4 首轮不做：按内容定义分块去重、跨块 solid 字典、文件级随机访问/索引 API（需要后续定义独立 block index/校验且可能升 manifest version）、多卷/续写/追加、原地改密、增量同步、并行多线程解码默认、网络字典。后续若要增强，先证明当前上限真的阻塞用户，再写新版本/扩展，不能靠偷改现有块语义。

## 6. 安全论证边界、攻击面与资源测试

### 6.1 可以论证的条件性边界

**可在“稳定原语和组合假设成立”的条件命题内说：** 压缩字节在 XChaCha20-Poly1305 认证覆盖之下；攻击者无 AK 时改动压缩比特应导致记录/链尾验证失败；在逐条记录先验 tag 的约束下，未认证密文不作为解压/解析输入；manifest、文件名、块方法 ID 不暴露在公开 Header；哈希/记录链/Footer 绑定检测截断、重排、错误密钥等（具体要由负测试证明，不能只靠设计文字）。

**不能说：** “压缩后不可破解”“压缩加密码得到叠加安全位数”“T64-2 是后量子/已证明安全”“G3–G5 通过”“已外部审计”“RFC/标准原语等于零实现漏洞”。A2-S 自己的 README 也说全部实现尚无外部正式密码学审计；新的 wrapper、v4 manifest/记录组合、纯 Go xz 解码器都要各自有证据，**复用 A2 代码不等于复用它的评审结论**。G3/G4/G5/G6 的门槛与 T64-2 OPEN 状态见 [ROADMAP](../ROADMAP.md)，本设计没有新增任何 G3/G4/G5 证据。

### 6.2 先认证、后解释的精确含义

1. Header 的 magic/version/suite/flags/length 先做结构验证，不合法立即拒绝；不得用未校验的 `header_len/chunk_size` 先分配巨量内存或跑 KDF。
2. Vault/口令、槽 KEM、header tag 验证成功前不进入载荷；`inspect` 不认证、不泄漏明文名。
3. 每记录认证成功后才把**已认证的字节**交给解码器；record AAD/链尾/索引确保重排/删改在完整验证后失败。流式语义允许先前已认证记录先解码进私有 staging，不宣称“整个归档全部 tag 通过后才第一次调用解压”。
4. 最终结果只在 Footer、完整索引、manifest 总长度、tar/资源限额和 EOF/尾随全部通过后提交；错误路径不留下最终目录/文件，不覆盖。

### 6.3 解码资源炸弹与边界清单

| 威胁 | 第一阶段必须做 | v4 / 产品验收 |
|---|---|---|
| **LZMA 字典炸弹**：xz header 声称巨大 dict，尚未解出就申请 | 锁 pin 的 xz Reader，显式小 `DictCap`（非零默认 128 MiB）；只允 LZMA2 filter；先在无状态/受控验证中伪造 dict 声明并断言在分配前拒；记录解码器实际峰值 | v4 `dict_log2` 上限与总内存预算先检查，声明值来自已认证 BlockHeader；不接受的属性立即拒，不能尝试缩小错误码后继续 |
| **解压输出炸弹 / CPU DoS**：高压缩比、海量重复、多 block、深链 | xz `DictCap` **不**限制总输出；独立 counter 给解压后的 tar 输出设硬上限 ≤配置的 `--max-output`（默认沿用稳定线 64 GiB、显式可调小），每次 Read 累计而非只信 header；最终 tar 解包仍受默认 MaxEntries=100000、MaxFileBytes=8 GiB−1、MaxTotalBytes=64 GiB 与用户限额；超出立即停 | v4 每块 decoded_len≤block_limit、非末必须满块、累计≤manifest total 和配置上限；小 `block_limit`/单线程优先限制放大；不开放 filter chain/可无限并行的自动线程 |
| **多 stream / padding / 尾随** | 纯 Go `SingleStream:true` 与精确读尽验证；拒绝第二 stream、任意 padding、拼接数据；不把 CRC 当认证 | v4 Footer 后 EOF 精确，记录 count/索引一致；没有 xz 层可供对方塞隐式流 |
| **zstd/DEFLATE 歧义** | 稳定路径已严格单成员、无字典 ID、1 MiB 上限；继续保留 | v4 同样只认一个普通 zstd frame（无 skippable/外置字典）；DEFLATE 精确消费；未知 codec 不 fallback raw |
| **畸形压缩码流导致的库漏洞** | 依赖固定、最小 API、fuzz 解码器输入；在有界输出/CPU/内存下测；不调用 shell 外部工具 | 新解码器独立安全评审；不能因“外层 AEAD 有效”而信任恶意发送者的码流 |
| **tar/path 逃逸** | 复用 A1/T1/A2 既有 `nameTracker` 与 `unpack`：相对规范路径、拒绝绝对/`..`/NUL/可疑平台路径、符号链接/硬链接/设备等拒绝、大小写/重复名碰撞、只普通文件/目录；不跟随目标链接 | v4 manifest 自己逐项校验；仅普通文件/目录，不创建链接/设备；目录预建也只在 staging |
| **覆盖/竞态/半成品** | 私有 staging（目录 0700；文件 0600 O_EXCL；Windows protected DACL）、不覆盖、最后 no-replace rename、错误清理；pack 打开后比对 size/type，不改正在变化的文件 | 同一规则用于 v4；manifest 大小与读取时变化不符中止 |
| **长度/时间侧信道** | 明示压缩/加密后的长度、记录数、时间依赖明文；交互/可注入场景 `--compress none`；不声称隐藏流量长度 | v4 加密名字但压缩块大小/数量/时序仍泄漏；不为“安全”伪增大随机 padding 而声称解决 CRIME |
| **密钥/元数据侧面** | 不在错误/日志泄露 AK、种子、口令、文件名；Vault 文件 0600/目录 0700、备份提示；保留 A2 的 Vault 单点/无前向保密边界 | v4 新域标签、独立密钥派生 KAT、绝不会让 v4 密文被 A2 解密或反之；密文头不泄露文件名 |
| **实现/供应链** | 纯 Go 静态、固定依赖/vendor、哈希/签名、可复现构建记录；不假设纯 Go 自动无漏洞 | UOS 真机、外部代码/密码评审、审计发现修复；没有这些继续标 reference implementation |

补充：A2/第一阶段的磁盘输出是最终 tar 解出来的文件，tar 内文件大小/总字节限制是防磁盘炸弹，xz 解码累计上限是第一道墙；两个计数器不能合并，因为 opaque 的外层 `MaxOutputBytes` 量的是 xz 压缩字节。多线程 xz 可放大内存（官方 xz man 说明解压通常只需压缩内存的约 5%–20%，但 `-9` 当前解压可约 65 MiB，恶意参数可至 GB 级）；因此我们**不以多线程压榨作为第一阶段成功标准**。

### 6.4 solid 压缩收益与代价的取舍

7z 的 solid 块通过字典跨文件共享提升压缩率，但读取后部文件必须解码此前在 solid block 中的内容，错误恢复范围也更大。我们的第一阶段把整归档当一个 solid 流，代价最直接：单文件错误可能使全档不可解、解到后段需先花前段 CPU、不能并行按文件、没有按文件随机 seek；收益来自跨文件重复和一贯统计模型。v4 用 16 MiB 级独立块取得可预测内存、可并行/选择性读的边界，仍比当前 1 MiB 每帧独立拥有更大的 solid 窗口；它**不会比整个归档一个超大字典的 xz 流压得更小**，不是免费升级。合理的默认来自基准，不来自参数越多越好。

## 7. 统信 UOS / 国产 Linux 的可移植设计与发布

### 7.1 架构矩阵

官方材料核对：统信 [V25 桌面版 FAQ：软件架构不匹配](https://faq.uniontech.com/desktopv25/e27f/1261) 列 AMD64 / ARM64 / LoongArch / SW64，并给出 arm64、amd64、mips64el（龙芯 3A3000/3A4000）、loongarch64（3A5000/3A6000）选包；[UOS V25 资源中心](https://www.chinauos.com/resource/download-professional-V25)列 LoongArch64、SW64、MIPS64el 版本。Go 支持列表/端口政策来自 [Go source install](https://go.dev/doc/install/source)、[PortingPolicy](https://go.dev/wiki/PortingPolicy)、[MinimumRequirements](https://go.dev/wiki/MinimumRequirements)。**版本/发行版/CPU 的实际支持必须逐机复核；官方列 CPU 支持不等于本软件已兼容。**

| UOS 常见称呼 | Go 目标 `GOOS/GOARCH` | 上游 Go 证据等级/最低要求 | 纯 Go 构建与第一版发布建议 |
|---|---|---|---|
| x86_64 / amd64 | `linux/amd64` | 一线端口；`GOAMD64=v1` 是 x86-64 基线 | **首发主目标**。`CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOAMD64=v1`；amd64 `.deb` + tar.gz；CI+实机/兼容机（海光/兆芯/Intel/AMD）测 |
| aarch64 / arm64 | `linux/arm64` | 一线端口；`GOARM64=v8.0` 默认，别盲设 v9 扩展 | **首发主目标**。`... GOARCH=arm64 GOARM64=v8.0`；arm64 `.deb` + tar.gz；飞腾/鲲鹏或同 ABI UOS 真机测 |
| LoongArch64 | **`linux/loong64`**（UOS/deb 标签可能写 `loongarch64`，`loong64` 是 Go 名） | 上游支持但非一线；Go 1.19+；上游 MinimumRequirements 写内核 **5.19+**。Loongnix 文档指出上游二进制是 ABI 2.0，旧 4.19 内核/UOS 系 ABI 1.0 需 Loongnix 的 ABI 1.0 工具链 | **条件发布、单独验收/标签**。上游 `GOARCH=loong64 CGO_ENABLED=0` 先做 ABI2/新内核候选；给旧 UOS 的 ABI1.0 包用 Loongnix 对应 Go 工具链、核 ELF flags/加载器/真机；不能用 QEMU 结果代替。deb `Architecture` 字符串按目标 dpkg/UOS 实际值，不能擅自把 Go 名当包架构。首版可只发明确标注的 tar.gz，通过后再加 `.deb` |
| MIPS64el | **`linux/mips64le`**（注意 Go 用 le，UOS 包名常 mips64el） | 上游支持但非一线；MIPS64 小端，MIPS III+；MinimumRequirements 提到旧 4.1 内核问题，4.8 可用；`GOMIPS64` 控制 hard/soft float | **条件发布、真实 3A3000/3A4000 或目标 UOS 机必须测**。`GOARCH=mips64le CGO_ENABLED=0`，默认 hardfloat 只在 CPU/ABI 确认后；有 FPU 问题才评估 `GOMIPS64=softfloat` 变体，分别标注不能混包；先 tar.gz/后 deb |
| SW64（申威） | 上游 **没有 `linux/sw64`** | 不能用现有上游 Go 直接 `GOARCH=sw64`；本机 Go 1.27.5 对该 pair 报 unsupported（官方端口列表亦无） | **第一版不发布二进制，不写“支持 UOS 全架构”**。需要申威交叉/原生 Go 移植、C 工具链或经批准的替代构建路线、真机 CI 与安全评审；不能靠加个 GOARCH 名字、QEMU 或通用 Linux 二进制了事 |

补充：`riscv64` 等虽被 Go 支持，但本报告没有取得 UOS 该目标已发布/已验证证据，不把它列入“已支持 UOS”。LoongArch 的 ABI1/ABI2、旧内核对上游 Go 的限制见龙芯官方 [Golang FAQ 问题 4–5、9](https://docs.loongnix.cn/golang/faq.html) 与 [龙芯上的 Golang 工具链](https://www.loongnix.cn/zh/toolchain/Golang/)。`mips64le` 的包架构拼写、syscall/内核可用性最终以目标机 `uname -m`、`dpkg --print-architecture`、实际运行结果为准。本文**未做任何 UOS 真机/交叉产品构建验收**；上面的命令是构建规格，不是已通过的测试记录。

### 7.2 构建/发布建议

- 所有目标：`CGO_ENABLED=0`、固定 Go（本项目参考 Go 1.25+，工具链验证到 1.27.5；发布锁定一个一致版本并写 release notes）、`-mod=vendor -trimpath`、必要时 `-buildvcs=false`、`-ldflags` 去符号/固定 buildid 的一致策略；核对 `file`/ELF 显示静态、无动态 `liblzma`/`libzstd` 依赖。GOOS=linux、GOARCH 选上表；amd64/arm64 分别保持 v1/v8.0 基线。构建后跑 `version`、自测、打包/解包端到端、负向 tamper/limits 测试。用户态 C 库/Android NDK 差异不应成为无 CGO 的依赖，但内核对 loong/mips 的端口要求仍是真实约束。
- **不调用外部 7z/xz/zstd/tar** 是发布不变式：运行时不执行 `exec.Command` 找工具、不加载 C 库、不读取系统 locale 决定格式。开发/研究脚本的 `xz.exe`/`zstd.exe` 只生成 `research/` 证据，不能进入发行二进制。纯 Go `archive/tar`、`compress/flate`、现有 klauspost zstd、pin 的 ulikunitz xz；供应链要记录依赖 license/版本/hash，vendoring 已是对应要求，不能为省体积踩未审查动态库。
- 文件权限：Vault/私钥种子及解密暂存的敏感文件必须 0600，私有临时目录 0700，目录输出 0700、普通输出文件 0600（规范 tar mode 亦如此）；recipient 是公钥包，不是秘密。归档密文本身可 0600 默认或尊重 umask，但绝不放宽 Vault/私钥；安装二进制约 0755。Windows 已有 protected DACL/privatefs 继续用；Linux 用 `O_EXCL`/等价不覆盖，原子 rename 只在全部成功后，不用 suid/capabilities。
- 路径/Unicode：清单/规范 tar 的路径采用原始 UTF-8 字节与 `/` 分隔，不因 OS 做 Unicode normalization（规范化可能把两个不同 Linux 名字合并，带来覆盖/碰撞）。拒绝非法 UTF-8、NUL、控制字符引起终端注入的显示（可转义展示但原名字保持字节）、绝对/盘符/反斜杠/`..`/空分量/重复/大小写碰撞；避免超长组件；不创建 symlink/hardlink 或跟随目标。Vault 口令 NFC 是既有 A2 规则，不要误用到文件名。提取器用 Go API，不把名字拼进 shell 命令；所有错误文案 local-only。
- 发布最小方案：每个已验收架构的**静态二进制 tar.gz**（包含 `cantong`、README、LICENSE/NOTICE、SHA256SUMS、签名验证说明）+ 后续原生 `.deb`（`/usr/bin/cantong`、文档/man；pkg 架构与真机匹配、无 C 库运行依赖）。`.deb` 先 amd64/arm64；loong/mips 验后附；sw64 暂缺。**AppImage 不作为 MVP**：CLI 跨发行版的价值有限，还引入 FUSE/装载/ABI 复杂度；GUI 需求证实后再单独评估。源码 tarball 同样给 hash/签名；离线构建可复现记录（输入 hash、工具链、命令、生成物 hash），签名私钥不放在普通 CI 明文里。不要只发 x86 的“国产 Linux 兼容包”却宣称全架构支持。

## 8. 公开基准方案与本机初步实验

### 8.1 产品基准的受控设计

**主问题：** `cantong pack` 的单一 xz solid 是否在真实混合负载上，比现有 `a2pack` 的逐 1 MiB 自适应 zstd/DEFLATE/raw 更小，且内存/时间可接受？是否值得承担没有文件级随机访问的代价？

**语料（公开、固定 hash/版本，不把机密/个人文件纳入）：**

- `text`：本仓库公开 docs/README/预印本等 Markdown；辅以有明确许可的公开文本语料（如 Silesia 的文本成员、Canterbury）。记录原始文件列表与 hash。
- `source`：相邻 `argoseal` 仓非测试 Go 源 + `vendor` 下的公开 Go 源；扩展时用固定版本 Linux kernel/常见开源软件源码，不夹生成物/本机缓存。
- `binary`：仓库 `dist` 的 Windows PE 与 Linux ELF x86-64 可执行文件；扩展后用多架构 ELF（strip/未 strip 分开）和公开可再分发二进制。不要把 `.exe` 存在说成已测 UOS 的 ELF。
- `random`：本机用 SHA-256 计数器生成的确定性不可压流；单独标注是伪随机测试向量，不是 CSPRNG 熵源。扩展时另留小份 `os.urandom` 仅作独立对照。
- `mixed`：源码/文本/可执行/不可压数据的固定顺序混合；也可另测“自然目录顺序”，报告是否依赖排列。现实验的 mixed 复用其他类别，不是独立样本，不能做显著性外推。
- 边界集：空目录、空文件、1 B、恰好 1 MiB/字典边界、极长重复流、已压缩图片/压缩包、10 万级小文件/长 Unicode 名/碰撞路径（安全用而非仅性能）。

**指标：** 归档最终字节与对原始成员字节/参考 tar 的比；压缩和解压的墙钟、CPU time、(MiB/s)；Windows PeakWorkingSet/ Linux `getrusage` 或 cgroup 的真实峰值 RSS（不要只测堆）；输出临时磁盘峰值；错误/篡改分类通过；同样条件下每档至少 3–5 次预热后中位数+IQR、固定 CPU 亲和/负载、记录否则不可比；同时报纯 Go 库版本和原生工具版本。加密随机数使归档头/标签字节不同但长度固定；比较用同 vault/recipient、同一输入 snapshot、同一实现类别。

**第一阶段 A/B（实际计划，尚未执行 a2pack 产品基准）：**

| 组 | 命令/实现 | 测什么 |
|---|---|---|
| A1 对照上限 | 稳定 v3 `argoseal a2pack --compress none` | tar + 明文帧不压缩 + A2-S 头/记录/标签开销；如果比原型小则压缩一定没收益 |
| A2 现默认 | `argoseal a2pack --compress auto`（raw/DEFLATE/zstd 每 1 MiB 取最小） | 当前产品基线；必须用同一 commit/构建 hash，不把旧 release 与改动中源码混跑 |
| A3 单码对照 | `a2pack --compress zstd`（可选 `deflate`） | 隔离固定码与 solid 的差别；级别/版本配置通过发布 CLI 实际选项，不伪造一个“等价的 -19” |
| B1 原型压缩 | `cantong pack --compress xz`（A2-S；CTP1；全 tar 单 xz） | 主候选：大小、时间、RSS、可用性、限制/认证测试 |
| B2 原型不压缩 | `cantong pack --compress none`（CTP1 tar；同 A2-S） | 与 A1 对齐的对照，验证收益来自内层 solid，而不是头差异/意外丢文件；同时给交互场景逃生 |

每个样本记录 `(归档大小, 压缩比, pack wall, unpack wall, peak_RSS, temp_disk, sha256/round-trip, failure_class)`。安全负向：header/slot/KEM tag 的每个截断/翻转点、密文记录 tag/长度/顺序/重复、Footer 截断/尾随/额外字节、错误 Vault/口令、超大声明字典/output 炸弹、非单 stream/padding、tar 路径穿越/重复/链接/超限、源在 pack 中变化，都必须无最终目标且不进入错误解码器。成功应包含“正确输入往返 + 全部负向符合预期”，不能只比压缩率。

**初步成功/停止判据（首轮先定，之后不能看数字再加码）：**

- 硬门槛：无错误回退/认证前解码；所有负向/限额/路径/原子提交测试过；不依赖运行时空外部工具；旧 A2 回归不变。
- 压缩门槛：在固定主 `mixed` 集上 B1 总归档字节严格小于 A2 auto，且 B1 不因压缩把 random 档膨胀到不可接受（整档 xz 在 random 上仅微小固定膨胀，预期 <0.5%，实测须确认）；在 text/source 至少一个类别有可重复正收益。如果整档 xz 仅在 binary 好但主混合没净收益，则报告负面结果，**不要**立刻加多层编码器掩盖。
- 资源门槛：原型全流程峰值/耗时须能由普通 UOS 机在合理预算内完成；建议先以 256 MiB 解码工作集、单线程为设计目标（这是目标，不是已测量结果）。若纯 Go xz 速度/内存不可接受且无有界优化路线，停止扩大功能，保留 `--compress none`/A2 frame，改用 v4 的低内存 zstd 块方向需另行立项。
- 生成物记录在 `research/bench/`，脚本只放研究目录，不进入 Go 源码/go.mod/vendor；产品基准必须另用 `cantong` 与稳定 `a2pack` 实际二进制。

### 8.2 本机非加密初步对比（可复现）

环境（真实记录）：Windows x86-64；**Python 3.9.1（环境中的 `python.exe`，不是任务描述里的 3.12）**；`xz (XZ Utils) 5.6.4/liblzma 5.6.4`；`zstd CLI 1.5.7`。脚本 [research/bench.py](research/bench.py) 仅调用这两个外部工具与 Python 标准库，不用新 Go 代码。工具原始路径、命令、版本、每轮观测见 [results.json](research/bench/results.json)、[results.csv](research/bench/results.csv) 与 [corpus-manifest.json](research/bench/corpus-manifest.json)。GNU tar（GNU_FORMAT）由脚本以 mtime=0、uid/gid=0、无目录条目、644/755 模式、按公开文件名生成，**不是产品 PAX canonical tar**；语料成员和 SHA-256 在 manifest。

样本（快照成员数，之后别人编辑会改变可重现输入，manifest hash 锁定本次）：

| 样本 | 成员数 | 成员原始字节 | tar 字节（含 GNU padding） |
|---|---:|---:|---:|
| text：argoseal+cantong 的公开 `.md`（排除本研究目录/vendor） | 79 | 1,535,560 | 1,597,440 |
| source：argoseal 全 `.go`（含 vendor，不含 `design/research`） | 574 | 12,589,203 | 13,035,520 |
| binary：两个 dist 可执行文件 | 2 | 10,550,944 | 10,557,440 |
| random：SHA-256 计数器 8 MiB | 1 | 8,388,608 | 8,396,800 |
| mixed：text+source 轮转、binary、前 4 MiB random | 656 | 28,870,011 | 29,378,560 |

实跑命令原则：整档压缩 `xz -z -c -T1 -6 --check=crc32` 或 `-9`，zstd `zstd -3|-19 --single-thread --check -q -c`；解码对应 `xz -d -c -T1` / `zstd -d --single-thread -q -c`。`-T1`/`--single-thread` 固定单线程，`crc32` 是显式选择（不是安全 MAC）。每次工具退出 0，解出文件 SHA-256 与输入 tar 相同；每个档 3 次压缩+3 次解码，报中位数 wall time 与直接子进程的 Windows PeakWorkingSet 最大采样（4 ms 轮询，非全系统稳定上限）。结果：

| 样本 | 方法 | 压缩后字节 | 压缩后/tar | 压缩秒 | 解压秒 | 压缩峰值 MiB | 解压峰值 MiB |
|---|---|---:|---:|---:|---:|---:|---:|
| text | xz -6 | 465,536 | 0.2914 | 0.337 | 0.031 | 34.14 | 5.37 |
| text | xz -9 | 465,536 | 0.2914 | 0.369 | 0.030 | 81.66 | 5.37 |
| text | zstd -3 | 595,158 | 0.3726 | 0.030 | 0.015 | 7.90 | 6.55 |
| text | zstd -19 | 477,744 | 0.2991 | 0.304 | 0.015 | 39.75 | 6.39 |
| source | xz -6 | 920,504 | 0.07062 | 1.920 | 0.061 | 96.82 | 11.80 |
| source | xz -9 | 920,252 | 0.07060 | 2.035 | 0.061 | 179.13 | 16.28 |
| source | zstd -3 | 1,366,255 | 0.1048 | 0.049 | 0.030 | 8.39 | 8.29 |
| source | zstd -19 | 982,714 | 0.07539 | 2.326 | 0.030 | 94.20 | 13.70 |
| binary | xz -6 | 2,353,612 | 0.2229 | 2.155 | 0.107 | 94.46 | 11.80 |
| binary | xz -9 | 2,353,256 | 0.2229 | 2.135 | 0.109 | 159.05 | 13.91 |
| binary | zstd -3 | 4,579,947 | 0.4338 | 0.077 | 0.031 | 8.61 | 8.06 |
| binary | zstd -19 | 2,585,961 | 0.2449 | 2.204 | 0.031 | 94.47 | 14.02 |
| random | xz -6 | 8,390,004 | 0.99919 | 1.879 | 0.030 | 92.20 | 11.79 |
| random | xz -9 | 8,390,004 | 0.99919 | 1.702 | 0.031 | 140.32 | 11.86 |
| random | zstd -3 | 8,389,339 | 0.99911 | 0.122 | 0.015 | 8.86 | 8.58 |
| random | zstd -19 | 8,389,341 | 0.99911 | 1.001 | 0.015 | 94.23 | 14.31 |
| mixed | xz -6 | 7,934,844 | 0.2701 | 5.262 | 0.185 | 96.84 | 11.79 |
| mixed | xz -9 | 7,924,052 | 0.2697 | 5.258 | 0.200 | 320.61 | 31.83 |
| mixed | zstd -3 | 10,766,660 | 0.3665 | 0.108 | 0.046 | 8.86 | 8.75 |
| mixed | zstd -19 | 8,239,597 | 0.2805 | 5.510 | 0.046 | 94.61 | 14.64 |

**解读：**

- 这些是**原生 C 工具在未加密、无 A2 头/KDF/tag、无产品 tar 提取**下的压缩/解压成本，不含密码成本；不能把 5.26 s 当作 `cantong pack` 时间，也不能把 96.8 MiB 当纯 Go RSS。它们只说明工具链默认档和数据方向：zstd -3 是显著速度/内存优选，xz -6 在高压缩档相对 zstd -19 在 source/binary/mixed 优势明显（text 也有，random 都几乎原样），zstd 高档可以接近 xz 但耗 CPU。
- xz -9 相对 -6：text/random 字节相同、source 只少 252 B、binary 少 356 B、mixed 少 10,792 B（约 0.14%），却把 mixed 压缩峰值从约 96.8 增到 320.6 MiB。因此**不默认 -9**；第一阶段用 8 MiB dict/单线程足够做风险验证。
- random 档的输出比 tar **略大**（xz 大 6,804 B，zstd 大 2,539–2,541 B），是压缩容器/模型膨胀的直观例子；产品需要 raw 候选/回退，不能承诺“压缩必变小”。
- 本机未测 ARM64/LoongArch/MIPS，也未测 ARM64 等原生二进制样本；性能数字不得跨机、跨编译方式复制到 UOS。

### 8.3 1 MiB 独立帧大小代理（不是 a2pack 产品结果）

脚本把每份 tar 按原始字节切成 1 MiB 块，每块独立重新起 `xz -6 --check=crc32` 或 `zstd -19`（不保留跨块状态），只累加压缩输出字节，**不加**产品每帧 8 B T1 header、每记录 24 B 公开记录头/16 B tag、A2 Header/Footer，也不做加解密。这是“若只把内层换成独立的 1 MiB LZMA2/zstd 流，会有多少大小差”的近似；不替代真实 A2 测量。结果（原始完整表在 [results.json](research/bench/results.json) 的 `one_mib_independent_size_proxy`）：

| 样本（块数） | xz-solid -6 | 1 MiB 独立 xz -6 总和 | 独立相对 solid | zstd-solid -19 | 1 MiB 独立 zstd -19 总和 | 独立相对 solid |
|---|---:|---:|---:|---:|---:|---:|
| text（2） | 465,536 | 488,796 | +5.00% | 477,744 | 502,687 | +5.22% |
| source（13） | 920,504 | 1,079,888 | +17.31% | 982,714 | 1,152,513 | +17.28% |
| binary（11） | 2,353,612 | 3,645,472 | +54.89% | 2,585,961 | 3,951,495 | +52.81% |
| random（9） | 8,390,004 | 8,390,100 | ≈0（差 96 B） | 8,389,341 | 8,389,439 | ≈0（差 98 B） |
| mixed（29） | 7,934,844 | 9,453,872 | +19.14% | 8,239,597 | 9,850,713 | +19.55% |

**结论与局限：** 对富含跨块重复的 source/binary/mixed，solid 的方向和量级一致；random 的微小差别不是收益。text 仅 2 块、原生 LZMA2 自身 header/margin 和 zstd CLI 设置都会影响，不应拿 +5% 当所有文本的保证。代理没有 zstd 窗口显式限为 1 MiB，与现有 T1 使用的最佳压缩设置也不是同一实现；真正的结论必须用 B1 vs A1–A3 产品基准取得。此表足以排除“solid 永远无意义”的怀疑，**不足以证明产品一定更快/更小**。

### 8.4 BCJ 与 Delta 的可复现小探针

[research/probes.py](research/probes.py) 用同样 3 次重复、比对 SHA-256，数据为 [probes-results.json](research/bench/probes-results.json)；xz solid block count 由 [xz --list --verbose](research/bench/xz-list-binary.txt) 确认 binary 样本为 1 stream/1 block（其余命令相同未逐个列出，仅用于本次）。

- **x86 BCJ**：同一 10,557,440 B `binary.tar`，`xz -6 --check=crc32 --x86 --lzma2=preset=6,dict=8MiB` 输出 **2,279,460 B**，无 filter 对照 **2,353,612 B**，少 74,152 B（**−3.15%**）；压缩中位 2.143 s vs 2.077 s，解 0.119 s vs 0.107 s（单机噪声，不能声称加速）。两者往返完全相同。这是 x86-64 可执行文件的局部观察，**未测 ARM/ARM64/Thumb/BCJ2**；即使收益真实，也只证明可选 BCJ 值得第二阶段做 PoC，不把它放进第一阶段/默认。
- **Delta**：合成的 16-bit 立体声 PCM 随机游走 WAV（4 MiB 数据 + WAV 头，tar 4,198,400 B），`--delta=dist=2 --lzma2=preset=6,dict=8MiB` 输出 **3,261,232 B**，无 filter 对照 **3,232,792 B**，反而 **+0.88%**；压缩中位 0.742 s vs 0.675 s，解约 0.139 s vs 0.138 s。它不是真实音频，xz man 也说 Delta 主要适于未压缩位图/PCM 但专用音频算法可能更好。此样本结果支持“先排除 Delta 出 v4 核心”，不泛化为所有 PCM 都无效。

## 9. 实施路线、成功判据与停止规则

### 9.0 证据级别与不无限加层

当前只有本报告 + 外部工具实验；没有新 Go 实现、没有产品 A/B 结果、没有 UOS 实机、没有外部审计。先完成的最小闭环是 **“稳定信封内整个 tar 的一个 LZMA2 solid”**，不是一次引入 LZMA2+BCJ+流式新容器+多架构打包+新密码算法。每阶段只解决一个主要风险；任一阶段失败就记录数据并停止/改走更小目标，不允许用“再加一层”掩盖失败。

### 9.1 第一阶段（原型，目标最小可用闭环）

**交付：** `cantong` 独立命令/小包；复用 Vault、recipient、A2-S API；CTP1；`pack/unpack/inspect/selftest`；纯 Go `ulikunitz/xz` LZMA2 solid + `--compress none`；没有 T64 入口；不改 A2 帧/A2 Header/KDF；研究脚本只在 `design/research/`。并行原型已有实现，集成时以既有 A2-S API/回归为准，不为本设计的新 v4 改核心。

**必需测试/成功判据 S1：**

1. 目录/空目录/空文件/嵌套/Unicode/大文件跨 >1 MiB/xz 块边界的规范 tar 往返逐字节 hash 一致；`none` 与 `xz` 都可打开；`a2open` 输出 CTP1 内层的行为写入文档；旧 A2 命令/旧 KAT 不改。
2. 认证顺序与失败：错误 vault/口令/篡改 header、槽、header_tag、任意记录、Footer、截断、额外记录、xz 多 stream/padding/tail、CTP1 未知字段均按类别拒绝；不解压未认证字节；无最终目标、无残留 staging、不覆盖。
3. 资源：伪造大字典/超输出/高比例/zip-bomb tar、条目/文件/总字节/路径穿越/链接/碰撞/超长名全拒；等于上限按既有 inclusive 语义处理；`MaxOutputBytes`（外层 opaque）与独立解压 tar 上限不混淆。
4. 依赖：固定/vendor ulikunitz xz；无 CGO/运行时外部进程；offline `go test`/fuzz/回归；至少 `go vet` 与 race（目标架构 supported）清楚记录。
5. 产品 A/B 过 §8.1 的压缩/资源门槛，报告真实纯 Go 数字；若纯 Go 压缩器比本地 C xz 慢很多并不自动失败，但若不可用或需要放宽到 128 MiB/GB 字典、丢原子性/认证边界才可用，则停止此阶段，**不**为了数字偷用 CGO/外部 xz。

**第一阶段停止规则：** 若 `xz-solid` 在主混合集不优于 A2 auto、纯 Go 解码器无法给有界资源/严格结束、或必须修改 A2 才能工作，则交付负面基准和 wrapper 可用范围（`none`/旧 zstd），不进入 v4，不继续换算法碰运气。若成功，冻结第一阶段格式说明与 CTP1，旧内容可读承诺生效。

### 9.2 第二阶段（只在 S1 之后）：BCJ x86/ARM64、块级流式、v4

**触发条件：** S1 实测显示“每 1 MiB 重置/整档必须从头解”是主要瓶颈，且已有公开 A/B 数据；不是为了把路线图填满。

**交付次序（每步独立 go/no-go）：**

- **2a v4 SPEC + KAT：** 冻结 Header/域标签/manifest/块/Footer 字节布局、长度上界、错误码、golden vectors 与负向测试。先实现 manifest、raw/zstd 块、单线程链式 AEAD、限额；不把 LZMA2/BCJ 写死在 v4 能运行的前提里。用独立 Python/Go 参考向量保证域分离和字节一致性。
- **2b LZMA2 块：** 若无法得到可审计、严格、纯 Go、有界的 raw LZMA2 解码器，则 v4 的 codec 3 保持未支持；可只用 raw/zstd/DEFLATE，不能因此引入 CGO 或降低字典/输出限制。通过后接小块字典/块边界测试、相对 A2/第一阶段的比例/内存基准。
- **2c BCJ：** 先 x86，再 ARM64；只接受已证实的可执行块，KAT 覆盖对齐/起始偏移/非代码负例/往返，对 x86-64 ELF、ARM64 ELF/共享库分别测净压缩字节、时间、RSS；可选关闭。无稳定端到端收益（例如整档 <1% 或只在一个文件好）或无 ARM64 真机/证据就不进入默认，必要时仅保留研究；**BCJ2 永不纳入此第一步**。Delta/PPMd/BZip2 不因有空余时间就顺手加。

**成功判据 S2：** v4 与新 A2 互不误读；未知 method/filter 稳定报不支持不猜测；在相同公开语料上分块比 A2 1 MiB 帧有可重现大小收益，同时相对第一阶段整档 xz 的损失（若全档用 xz）在事先可接受范围；解码峰值 RSS/临时磁盘/时限在预算内；所有篡改/截断/顺序/尾随/炸弹/路径测试过；规范/KAT 可第三方实现。**停止：** 任一必需原语只能 unsafe/CGO/不受限；或引入 v4 的工程/资源收益无法量化；或测试暴露格式歧义即回 SPEC，绝不“偷改 A2 元数据/跳过检查”来赶进度。v4 到此仍是草案/候选，不是完成“高安全”。

### 9.3 第三阶段：UOS 真机、打包、外部审计、正式发布

- **实机矩阵**：amd64、arm64 各自至少 UOS 目标版本的真实/授权兼容机；loong64 分别记录内核/ABI（ABI2 与旧 ABI1 分工具链/分测试证据），mips64le 真机，sw64 无上游二进制前不作支持承诺。每架构跑 `cantong selftest`、真实目录 pack/unpack、篡改负向、资源上限、长路径/Unicode、磁盘满/中断清理、文件权限；记录 OS build、内核、CPU、工具链、hash。QEMU/容器只作开发快速反馈，不是实机替代。
- **分发**：先签名校验的静态 tar.gz，后原生 deb；对安装包做解包/控制文件/依赖/权限/卸载测试；可复现构建、SBOM/依赖许可/校验和、发布签名密钥保管；AppImage 不先做。固定支持的架构清单，不写“统信全架构通用”。
- **审计/证据门槛：** 外部密码学评审/实现审计覆盖稳定 A2-S 与新 wrapper；v4 作为新组合需自己的威胁模型/记录/测试/审计。只有真实外部报告、问题关闭与复现验证才可更新 README 的“未审计/参考实现”定位；没有审计就继续诚实标未审计。G3/G4/G5/G6 不是本压缩设计能跳过或自封的里程碑；T64-2 的 G3 OPEN 不因压缩工程完成而改变。若外部审计失败/长期无人承担，不宣称高安全已实现，按问题分级修复或停止发布。

## 10. 参考资料与本地证据

**官方/规范（本次核对或引用的原始来源）**

- 7-Zip: [7z Format](https://www.7-zip.org/7z.html), [LZMA SDK 文档/版本史](https://www.7-zip.org/sdk.html), [7-Zip history](https://www.7-zip.org/history.txt).
- XZ: [The .xz File Format v1.2.1](https://tukaani.org/xz/xz-file-format.txt), [格式介绍](https://tukaani.org/xz/format.html), [xz(1) 手册](https://tukaani.org/xz/man/xz.1.html).
- Go xz 库: [pkg.go.dev v0.5.18](https://pkg.go.dev/github.com/ulikunitz/xz@v0.5.18), [reader.go](https://raw.githubusercontent.com/ulikunitz/xz/v0.5.18/reader.go), [writer.go](https://raw.githubusercontent.com/ulikunitz/xz/v0.5.18/writer.go). 版本时效性以 pkg.go.dev/仓库为准，代码审查应在最终 pin 上重做。
- Zstandard: [RFC 8878](https://www.rfc-editor.org/rfc/rfc8878.html)；DEFLATE: [RFC 1951](https://www.rfc-editor.org/rfc/rfc1951.txt).
- 7-Zip 旧版方法手册（BCJ2 四流/过滤器描述，历史资料）：[p7zip 16.02 cmdline method](https://sources.debian.org/src/p7zip/16.02%2bdfsg-8/DOC/MANUAL/cmdline/switches/method.htm).
- Go 架构/端口：[Installing Go from source](https://go.dev/doc/install/source), [PortingPolicy](https://go.dev/wiki/PortingPolicy), [MinimumRequirements](https://go.dev/wiki/MinimumRequirements).
- UOS：[V25 软件架构不匹配 FAQ](https://faq.uniontech.com/desktopv25/e27f/1261), [UOS 桌面专业版 V25 资源中心](https://www.chinauos.com/resource/download-professional-V25), [统信服务器操作系统 V20 白皮书 PDF（处理器架构表）](https://uniontech.com/uploads/files/2024/0605/JVVUElD2AJOSZrrCSNllpHjozZGWksaJ5a64zXFj.pdf).
- LoongArch Go：[Loongnix Golang FAQ](https://docs.loongnix.cn/golang/faq.html), [龙芯上的 Golang](https://www.loongnix.cn/zh/toolchain/Golang/).

**本项目证据/产物（全部仅为研究稿，不是产品测试报告）**

- 本设计的上游依据：[Cantong 预印本](../papers/Cantong-Cipher-Preprint-2026-12-26.md)、[ROADMAP](../ROADMAP.md)、[A2 SPEC](../../argoseal/docs/SPEC-A2.md)、[T1 codec](../../argoseal/t1_codec.go)、[T1 archive](../../argoseal/t1_archive.go)。
- 测量脚本：[bench.py](research/bench.py)、[probes.py](research/probes.py)。前者重建 bench/work 的 tar、压缩并解码校验，后者需先有 binary.tar/生成合成 PCM。
- 结果/环境：[bench/results.json](research/bench/results.json)、[bench/results.csv](research/bench/results.csv)、[bench/probes-results.json](research/bench/probes-results.json)、[bench/corpus-manifest.json](research/bench/corpus-manifest.json)、[bench/xz-list-binary.txt](research/bench/xz-list-binary.txt)、[bench-run.log](research/bench-run.log)、[probes-run.log](research/probes-run.log)。
- 大体积生成物（tar/压缩临时文件）已验证可重建后清理；报告中的数据和 hash 保留在结果 JSON/manifest。所有本设计写入限制在 `cantong-cipher/design/`，未改 Go 源、go.mod、vendor、旧报告。

> **最终边界：** 这篇文档能支持的决定是“做整个 tar 的单一 xz/LZMA2 稳定 A2-S 原型，并用产品 A/B 判定是否继续 v4”；不能支持“已经可用、已经高安全、已经 UOS 全架构认证”。下一步是把设计变成可复现的测试数据，而不是把目标写成结论。
