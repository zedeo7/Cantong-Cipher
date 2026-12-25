# CTZIP 压缩 profile、v4 草案与“高压缩辅助高安全”边界

> 日期：2026-12-26。状态：**设计/评审稿；不新增已实现能力，不改代码、原型或他人文档。**
>
> 第一版沿用已实现的 `cantong 0.1.0-prototype`：A2-S 内的 CTP1 + 单 xz/LZMA2 solid。本文把该配置命名为 **CT-LZMA2 v1**，并给出迁移、基准、安全和 v4 研究草案。**CTZIP v4/CANTONG4 未实现、未冻结、无互操作承诺；CTZIP v4 不是 A2-S，不是 A2-X，也不是 T64-2。**
>
> 本文把“高安全”当作待证明的目标，不当作已有结论。现有原型只在本机 Windows/amd64 跑过；Linux 产物跨编译；没有外部密码学/实现审计，没有真实 UOS 测试，没有 fuzz harness。

## 0. 结论先行

1. **高压缩不是新的安全层。** CT-LZMA2/CT-Solid 不提供机密性或完整性，不增加 AEAD 的“安全位数”，不替代 XChaCha20-Poly1305，也不能推导出“压缩让加密更难破解”。压缩只改变表示长度、编解码成本与部分长度泄露形态。
2. **第一版不造新容器。** `.ctar` 仍是 `ARGSEAL3`、version=3、suite=4、payload_kind=1 opaque；其 opaque 明文是 `10 B CTP1 || 一个 xz stream`。`pack` 只写 CTP1 codec=1（单 LZMA2 block、CRC64、HashTable4、整 tar 一个 solid 流）；`unpack` 严格按 codec 显式选择，不嗅探、不回退。v3 不新增 BCJ、Delta、padding 或自适应多 codec。
3. **CT-LZMA2 是配置/profile 名，不是新文件格式。** 它描述现有 CTP1 codec=1；`CT-Solid` 只描述“整 tar 一个字典/一个 solid 上下文”的压缩策略。它们不应被写成新 magic、新 suite 或已冻结的独立算法标准。
4. **v4 才谈新容器。** 草案用独立文件族 `CANTONG4`/version=4、独立密钥域与标签族、加密 manifest（文件名、长度、哈希与压缩/padding 策略）、逻辑内容流、固定限额的独立块、每块先压缩后 AEAD、prevTag/序号/AAD 链、独立认证 Footer 与精确 EOF。块内可以自行选 raw/DEFLATE/zstd/LZMA2；首版不跨块继承字典。**v4 很可能不如 v3 整档 solid 压得小**，是用压缩率换资源可预测性和块边界控制。
5. **可正当称为“辅助”的只有工程性收益：** 更小的落盘/传输密文；在固定存储/时限预算下给 padding 等已定义开销腾出空间；把方法/字典/长度/文件名等放进 AEAD 内；用严格解码和硬限额缩小资源攻击面；可选粗粒度 padding 与压缩前分块/密钥域分离降低特定长度/选择输入暴露。**这些都不增加密码学强度。**
6. **攻击面真实存在。** 合法公钥加密的恶意归档仍可做 xz 字典/输出炸弹；攻击者影响明文并与秘密进入同一个 solid 流时，密文长度/桶边界可成为可压缩性 oracle；CRIME/BREACH 类交互风险不能靠“先压缩后加密”或加密文件名消除。padding 只粗化长度，不消灭侧信道。
7. **迁移必须不给旧名加新义。** `.ctar` 永远只指现有 v3 族；v4 建议使用新扩展名 `.ctz4`（仅为约定，**magic/版本才是识别依据**），旧 `cantong` 不自动读 v4，v4 入口显式且实验，不互相回退/嗅探。默认仍写 v3 CT-LZMA2，直到 v4 SPEC/KAT/实现/审计另行通过。
8. **优先级：** P0 已有 CTP1+xz/严格限额/staging/测试；P1 在不改 A2 与 CTP1 的前提下做显式 `--compress none`、CVE/模糊测试/极端资源测试、抽流跨工具校验和真实 Linux/UOS 验证；P2 才是 v4、BCJ、多 codec、自适应选择与 padding。

---

## 1. “既高压缩又辅助高安全”的严格拆解

### 1.1 压缩不提供什么

设明文为 \(M\)、压缩为 \(C(\cdot)\)、AEAD 为 \(\mathsf{Seal}_{K}\)，第一版的成文意义是：

\[
  \text{archive} = \mathsf{A2S.Seal}_{K}(\text{CTP1} \parallel C(M))
\]

不是 \(C(\mathsf{Seal}_{K}(M)\|K)\)，也不是让压缩参与密钥派生或认证标签计算。

| 属性 | 谁提供 | 压缩的作用 |
|---|---|---|
| 机密性（不看明文/元数据） | AEAD + 密钥保密/随机 nonce；A2-S 的 Header/KEM/链 | **无**。压缩后的明文仍是明文，必须由 AEAD 保护 |
| 完整性/来源绑定（持有 AK 时） | AEAD tag、记录链、Header/Footer 绑定；CRC64 不是 MAC | **无**。解码器只消费已认证明文并做严格格式检查 |
| “安全位数”/穷举成本 | 密钥空间与密码假设 | **无额外位数**。密文短不等于密钥搜索更难 |
| 抗选择密文/篡改 | 标准 AEAD 与非重放 nonce/AAD；严格失败路径 | **无**；反而新增畸形码流解析面，需限额与审计 |
| 压缩率、I/O、资源预算 | 压缩器/格式 | 有；是本文可讨论的工程收益 |
| 长度隐藏 | 可选 padding/分块策略 | 压缩通常**增加**长度相关性；padding 可粗化，不能消除 |

**禁止措辞：** “压缩提升安全位数”“高压缩让加密更强”“压缩+AEAD 双重加密”“短密文更安全”“压缩隐藏内容”“BCJ 加密代码段”“CRC64/整文件 SHA-256 提供抗篡改”。压缩后明文冗余更低，不是可以少配认证或密钥的理由；也不能把“攻击者不能直接读压缩流”归功于压缩——使其不可读的是 AEAD。

### 1.2 可以正当称为“辅助”的五件事

1. **减少实际暴露字节数。** 在相同语料上整档 solid 可减少存储、带宽、备份/复制字节，从而减少被复制、留存、扫描的数据量。它降低“以字节计的暴露面”，不是降低被攻破概率的定量安全保证，也不是“更难破解”。
2. **固定预算下的开销腾挪。** 若产品固定“归档 ≤ B 字节”或固定传输时间，压缩省下的字节可用于已定义的协议开销（例如更细的 padding 粒度）；这是预算选择，不是自动加安全。要求“更多 tag、更长 tag、密钥轮换”本身不构成安全增强，当前 A2/CTZIP 不承诺这些，更不能为它们牺牲格式简洁性。
3. **把压缩元数据放进认证保护。** 压缩方法、字典/窗口参数、过滤器和实际编码长度不写在公开头或扩展名里，而放在 AEAD 内的 manifest/BlockHeader；文件名与逻辑长度也在 AEAD 内。公开头/外层记录长度仍然是可见的，见 §6.2。
4. **严格解码与硬限额减少资源攻击面。** 单一显式 codec、拒绝多流/尾随、字典/窗口上限、解码输出计数、条目/路径预算、私有 staging、Footer 后原子提交。它们防的是资源/解析/误提交问题，不是数学意义上的 IND/INT 证明。
5. **可选的粗粒度 padding 与信任域分块。** padding 在压缩之后、AEAD 之内追加；分块/独立密钥域避免把不同来源的输入不必要地放进同一字典、同一可观察边界。它们降低特定 oracle 的分辨率与影响范围，**不提供匿名性、不隐藏全部长度/访问模式**。

### 1.3 必须讲清的侧信道与交互

- **长度是公开的。** 归档文件大小、A2 Header/slot 数量、外层记录头与 tag、密文字节数、记录条数、Footer 都可被观察；解包耗时/读盘量也可见。加密文件名不改变这一点。
- **CRIME/BREACH 类。** 当攻击者能在同一压缩上下文中放入可选择的猜测并与秘密共同压缩、且能反复观察密文长度，长度就是关于猜测是否命中/秘密是否包含某串的 oracle。典型触发是协议内交互式压缩；离线归档中若攻击者能影响“与秘密一起 pack 的内容”并反复取走/测量归档，同样成立。把压缩移到 AEAD 内只隐藏内容，不隐藏长度。
- **solid 使跨文件猜测更强。** CT-LZMA2 让所有文件共享一个字典与统计上下文；若攻击者控制文件 A 且它排在含秘密的文件 B 前面，A 中的猜测可利用与 B 的匹配改变总大小。把不同信任域放在不同归档/密钥域、不同 solid 块，或在交互场景使用 `--compress none`，是比“加密文件名”更直接的控制。当前原型没有每文件独立字典或 `--compress none` 写入口，见 P1。
- **可压缩性 oracle。** 即使不知道文件名，攻击者若知道候选集合，也可通过归档大小（或 padding 后的桶）判断某个候选/结构是否使明文更可压缩。padding 只把答案量化：若真实大小跨过桶边界，答案仍泄露；反复改变输入可逼近边界。它不能替代不压缩选择、独立归档/密钥或更高层的防泄露协议。
- **压缩—加密顺序。** 必须是“先压缩，后认证加密”，且 AEAD tag 覆盖压缩字节与相关头部/AAD。绝不能加密后再压缩（密文近似不可压，压缩器还会成为密文预言机并泄露密文统计），也不能用压缩输出生成密钥/nonce/随机数。压缩流内 CRC64 只检错，始终在 AEAD 内；不得用 CRC64、长度或整文件 SHA-256 替代 tag。
- **可压缩性不是随机性。** 压缩成功不意味着明文“更安全”；压缩后长度不直接等于熵；不要用压缩输出做随机性测试/熵估计再决定安全参数。
- **多一层不是多一重认证。** v4 每块 tag 是为了把链绑定到块边界与允许流式验证/选择块，不是叠加“安全位数”；v3 的外层 AEAD 已经保护整档。

### 1.4 威胁模型（用于后文论证）

| 角色/能力 | 在边界内？ | 说明 |
|---|---|---|
| 被动观察者，无 AK | 是 | 看公开 Header/接收者槽、归档与记录长度、可重复归档、运行耗时；不得得到明文/文件名 |
| 主动篡改者，无 AK | 是 | 截断、重排、删除/重复记录、改方法/长度、拼接归档、破坏 Footer；应认证失败且不提交 |
| 恶意发送者/被篡改的打包端 | 是（资源/解析边界内） | 能用合法接收者公钥造恶意 xz/defensive tar；AEAD 不能阻止，靠限额、严格解码、staging、审计 |
| 影响部分打包输入者 | 是 | 可做长度/可压缩性 oracle；见 §1.3，不声称 padding 完全防住 |
| AK/口令/Vault 泄露，终端完全失陷，弱口令 | 否 | 继承 A2-S 边界；压缩不补救 |
| 发送者认证、匿名接收者、前向保密、抗回滚/重放、门限 | 否 | 不是 CTZIP 新增能力；沿用 A2-S 的限制 |

---

## 2. P0：现有 CT-LZMA2 v1 profile（已实现）

### 2.1 与 A2-S/CTP1 的关系

```text
.ctar
└─ A2-S (ARGSEAL3, version=3, suite=4, transform=0, payload_kind=1 opaque)
   ├─ Header / N×接收者槽 / header_tag
   ├─ 1 MiB 链式 XChaCha20-Poly1305 记录 + Footer
   └─ opaque 明文：
        CTP1 10 B = "CTP1" | version=1 | codec | flags=0 | reserved[3]=0
        codec=1 → 恰好一个 xz stream（单 LZMA2 block，CRC64）
        codec=0 → raw canonical tar（已定义、已测；当前 pack 不产出）
```

- CTP1 在 **A2 加密之内**，不是新 A2 字段、不是新 suite。A2 Header 仍 1,272 B（单接收者）。
- `pack` 只写 codec=1；`unpack` 接受并显式选择 codec 0 或 1。未知 version/codec、非零 flags/reserved、截断或错配一律报错，**不嗅探裸 xz，不回退到 raw**（`argoseal/cmd/cantong/ctp1.go`、`unpack.go`）。
- CTP1 的 `flags`/`reserved` 是严格零字段，**不得**在 v1 上把它们解释为“padding/BCJ 标志”。要新增语义只能新 profile/新容器（下文 v4），不改旧字节含义。
- 现有固定 10 B CTP1 没有字典/过滤器/压缩后长度字段；这些由 xz block 头自描述。读端仍须用 `DictCap` 与限额约束，不因自描述而信任。

### 2.2 级别、字典、匹配器与校验

`argoseal/cmd/cantong/xz.go` 当前表（不是 xz(1) preset）：

| `--level` | DictCap（LZMA2 字典上限） | 前瞻 BufSize | 说明 |
|---:|---:|---:|---|
| 1 / 2 / 3 / 4 | 1 / 2 / 4 / 8 MiB | 4 KiB | 低内存 |
| **5（默认）** | **16 MiB** | 4 KiB | 与读端 32 MiB 上限相容 |
| 6 / 7 | 24 / 32 MiB | 4 KiB | 字典继续增大 |
| 8 / 9 | 32 / 32 MiB | 32 / 64 KiB | 只增大前瞻缓冲 |

- 所有级别：**一个 xz stream、一个 LZMA2 block、CRC64、HashTable4、默认 LZMA 属性 lc=3/lp=0/pb=2**。字典扩大不保证每个语料都更小；级别只暴露字典/前瞻两个旋钮。
- 总体架构稿 [CTZIP-DESIGN.md](CTZIP-DESIGN.md) §4.3 把未来 `ctzip` 的 `fast`/`balanced`/`max` 映射到现有原型级别 1/5/9；那里叫 `--store` 的显式不压缩选项等价于本稿 P1 的 `--compress none`/CTP1 codec=0。旧 `cantong` 目前只有 `--level`，且还没有可写的 none/store 入口。
- **实现限制（必须保留在结论中）：** 固定的 `ulikunitz/xz v0.5.18` 的 `lzma.BinaryTree` 在真实 tar 上会产生其自身解码器报 `writeMatch: distance out of range` 的流；P0 全部级别只用 `HashTable4`，不提供 BinaryTree/更高压缩匹配器选项。未来换匹配器须先解决/核实该缺陷、重新做 KAT/往返与资源基准，不能直接打开。
- 读端显式 `ReaderConfig{DictCap: 32 MiB, SingleStream: true}`；未用库的零值默认（DictCap 128 MiB，默认允许多流）。`SingleStream` 在 footer 后额外读 1 B，用于拒绝第二 xz stream/padding/尾随。
- **不声称与原生 `xz -6` 或任何 xz(1) preset 等价。** 纯 Go 编码器大小/速度/内存不可等同；当前环境没有用 xz(1) 解过从 CTP1 抽出的正式流（P1 待做）。CRC64 在 xz 层检损坏，在 AEAD 内，**不是认证**。

### 2.3 第一版为何不加 BCJ/Delta/PPMd/BZip2/多 codec

| 候选 | 判断 | 理由与证据 |
|---|---|---|
| BCJ x86 | 留待 P2/v4 的可选过滤器研究 | 只对同 ISA 可执行区有益，须记录对齐/起始 offset，非代码盲开可能变大；当前纯 Go xz 路径没有注册过滤器，CTP1 也无字段可表达。xz(1) 在 10,557,440 B 二进制的 tar 上 `--x86` 少 74,152 B（−3.15%），是**外部非加密、单样本**观察，不是产品收益/ARM64 证据 |
| BCJ ARM64 | 更后的 P2，需真机/KAT | 对齐更敏感；无 ARM64 原生语料或实机测试，不得从 x86 外推 |
| Delta | 不纳入首批/P0 | 需按数据类型选距离；合成 16-bit PCM 上 `dist=2` 反而 +0.88%；不是“有过滤器就更好” |
| PPMd | 不纳入 | 纯 Go 可审计且有界解码器不现成；模型阶数/内存/CPU 与解码攻击面大；与 LZMA2 文本收益重叠，未证净收益 |
| BZip2 | 不纳入 | BWT 排序的 CPU/内存与额外依赖；相对 LZMA2/zstd 无明确不可替代收益，不值得增大解析面 |
| BCJ2/7z AES | 原生 CTZIP 永不因本路线纳入 | BCJ2 多流方法图复杂且非 xz BCJ；原生路径的 7z AES/KDF/Header **完全不用**，只用 A2-S（或未来独立标签的 v4）的 Vault/KEM/AEAD。7z AES 仅出现在独立、显式降级的便携桥后备（§6.5），不是本 profile 或原生加密/压缩路径 |
| raw/DEFLATE/zstd | 保留在既有 A2/A2-S 帧路径；v4 可作块候选 | 现有逐 1 MiB 帧有独立方法/限额；不能为 v4 重写成无界解析器 |
| 多方法自适应 | 不属于 P0 | CTP1 codec=1 只有一个 xz/LZMA2 流；整档 solid 不能中途换方法。真正每块选最小方法需 v4 块记录（见 §4） |

7z 值得借鉴的是 solid 与“在固定方法集合中选最小”的压缩工程，不是它的容器、AES、BCJ2 或方法越多越好。v3 整档 tar 共享字典，**同一个 solid 组**可含跨文件冗余；v4 的独立块是有意的取舍（§4.8、§6.4）。

### 2.4 已实现的安全行为（边界而非“证明”）

依据 [PROTOTYPE.md](../PROTOTYPE.md) §5：

1. `unpack` 先用未认证 `A2Inspect` 检查 suite/version/transform/payload_kind；不通过即拒，随后才解锁 Vault、做 A2Open。每条数据记录先验 tag，再把**该条已认证明文**交给 CTP1/xz/tar；**不是整档全部认证完才第一次解压**。
2. 解出的 tar 只能写私有 staging；A2 Footer/EOF、xz EOF/CRC64、tar 结束、无额外字节、全部限额通过后，才 `RenameNoReplace` 提交最终目录。失败清理 staging，不覆盖已有目标。不是掉电事务，不 fsync 整树。
3. 两个计数器独立：`--max-output` 限制**解码后的 tar 字节流**（tar 头/数据/填充），默认 8 GiB；A2Open 的 `MaxOutputBytes` 限制 opaque 载荷，设为 `max-output + 10 B`。xz `DictCap` 只是字典上限，不限制总输出。
4. 错误优先级：A2 认证失败（exit 3）高于策略/格式/资源失败；早期解压失败后会排空 A2 余下已认证明文以争取验证 Footer；若在 Footer 前触发外层限额/截断，不谎报 exit 3。此行为已由 `TestEarlyExtractorFailuresSurfaceFooterAuthentication` 等覆盖。
5. 已知限制：流式 xz 解码时后面的 A2 记录/Footer 尚未验证；先在 staging 处理不等于“整档已认证”。认证错误判定依赖最终能读到 Footer。

---

## 3. 定量推理与实验计划

### 3.1 手上能引用的实测数字（含局限）

来源均为 [PROTOTYPE.md](../PROTOTYPE.md) §7（2026-12-26，本机 Windows/amd64，Go 1.27.5；单次墙钟、5 ms 采样峰值、非统计重复）：

| 语料/工具 | 归档字节 | 占源文件字节 | pack 墙钟 / 峰值 | unpack 墙钟 / 峰值 |
|---|---:|---:|---|---|
| 语料 A：6 份重复源码语料，570 文件，9,133,302 B；`cantong --level 1` | 2,812,162 | 30.8% | 0.88 s / 38.2 MB | — |
| 同 A；`cantong --level 3` | 705,454 | 7.7% | 0.47 s / 61.0 MB | — |
| 同 A；**默认 `--level 5`** | **705,454** | **7.7%** | **0.64 s / 97.9 MB** | **1.28 s / 119.5 MB** |
| 同 A；`--level 7` / `--level 9` | 705,454 | 7.7% | 0.59 / 0.50 s，约 97.8–97.9 MB | — |
| 同 A；旧 `a2pack --compress deflate` | 3,382,523 | 37.0% | 0.39 s / 17.7 MB | 1.00 s / 108.9 MB |
| 同 A；`a2pack --compress auto`（本语料等于 zstd） | 2,874,763 | 31.5% | 0.84 s / 123.7 MB | 0.92 s / 118.0 MB |
| 单份未复制源码树（语料 A 的 part-1）：95 文件，1,522,217 B；`cantong --level 5` | 476,434 | 31.3% | ~0.18 s | — |
| 同单份树；`a2pack --compress deflate` / `auto` | 564,135 / 490,241 | 37.1% / 32.2% | ~0.08 / ~0.17 s | — |

- 语料 A 是**故意重复的源码/文本**，对整档 solid 有利；不能外推到一般数据。单份树上比 deflate 小约 15.5%、比 auto 小约 2.8%，优势小得多，且 `auto` 在较小/难压树可能反超。
- 数字是含 A2 外层与 CTP1 的最终归档字节、已验证还原；时间是同机单次观测、内存是近似工作集，不保证跨机/UOS/跨编译器可复现。L3–L9 同大小仅说明 4 MiB 以上字典覆盖该语料主要重复，**不是级别越高越好的证据**。Linux 仅交叉编译；以上没有外部 xz(1) 交叉解码。
- 另有 [CANTONG-7Z-DESIGN.md](CANTONG-7Z-DESIGN.md) §8 的**原生 xz/zstd 非加密研究**：`xz -6` 与 `-9` 在混合样本上大小仅差约 0.14%，而压缩峰值约 96.8→320.6 MiB；random 上 xz 比 tar 多约 6.8 KB。这是工具上限/方向证据，不含 A2、不是 `cantong` 产品基准，不能把其秒数/RSS 当作 Go 实现承诺。
- 同报告 §8.4：x86 BCJ 单样本 −3.15%；Delta 合成 PCM 单样本 +0.88%。都只是筛选线索，不是默认开启依据。

### 3.2 level 怎么比

固定语料清单/hash、同一机器空闲状态、同一构建与参数；1..9 全档至少 5 次（先 1 次预热），报中位数/IQR，不用单次最优。语料至少：text、source、独立 binary（PE/ELF 分开）、random、mixed、已压缩媒体、小文件多、跨字典边界大文件、空/1 B/1 MiB 边界。记录：最终归档字节、相对 raw tar 的展开率、pack/unpack 墙钟+CPU、PeakWorkingSet/真实 RSS（Linux 用 `getrusage`/cgroup，非仅 Go heap）、临时磁盘峰值、逐文件 SHA-256 清单一致、错误类别。

判读规则（首轮先定，后续不改口）：

- 默认级别只有在**固定 mixed 主集**上相对默认 5 的归档大小中位数改善达到预设门槛（建议 ≥2%）且压缩/解压资源不越预算时才改；不因某个重复语料并列就升字典。
- 若高档只省固定小字节但编码峰值明显上升，保留 5 为默认；低内存档仍可手动选。
- random/已压缩输入上 xz 可能有小额固定膨胀（不是密码错误）；`--compress none` 或 raw 候选的收益应单独测，不与压缩率混为一谈。**当前 `cantong pack` 不产出 codec 0**。
- 若纯 Go 默认在目标 UOS 机上无法在时间/RSS 预算内完成，停止扩字典/加 BCJ，先报告负面结果和可用范围，不能为数字引入 CGO/外部 xz 进程或放宽解码字典到 GB 级。

### 3.3 BCJ/过滤器怎么比（当前只能做外部上界试验）

1. **现状约束：** Go 原型只接 `xz.WriterConfig` 的 LZMA2/HashTable4，没有 BCJ API 入口；CTP1 codec=1 也没有独立 filter 描述。今天不能通过改一个 CLI 参数在正式 `.ctar` 中开启 BCJ。
2. **研究第一步（不改产品代码）：** 从测试归档认证解密/解包出 canonical tar，在一次性研究中用原生 `xz --x86 --lzma2=...` 对整 tar 或按可执行文件切出的子块分别压，和同字典/同 buffer 的无 filter 对照；核对 SHA-256 恒等、净字节是否计入 filter 头开销。这只是外部上界/负面筛选，不是纯 Go 证据，不能生成可用于 `.ctar` 的 CT-LZMA2 profile。
3. **ARM64：** 需 ARM64 ELF/共享库样本和真实 UOS/ARM64 机；不能用 x86 结果代替。x86 仅先做；必须记录块起始 offset、对齐（如 ARM64 4 B 边界）和处理器指令范围，避免块边界切断指令/过滤非代码区导致变大。
4. **止/进门槛：** 仅在固定 binary 混合集上整档中位字节减少达到预设门槛（建议 ≥1%）且只在代码区开启、其余语料不退化、往返逐字节/PoC 负例全通过、内存/时间不越预算时进入 v4 候选；否则只保留实验记录。BCJ **不改变认证边界**，不称“保护代码”；Delta/PPMd/BZip2 不趁便加入。
5. BCJ 真正落地应在 v4 的 BlockHeader 内显式 `filter_id`/offset 并配独立 KAT；不得在 CTP1 v1 的保留位偷偷定义。

### 3.4 padding 怎么比

当前原型没有 padding，也不得给 `.ctar` 追加 xz 后垃圾（会被 `SingleStream`/尾随拒绝）。可先做**长度模拟**：对同批归档（相同明文、相同级别/密钥设置）记录未填充总大小 S 和固定桶表 B，计算 \(S'=\min\{B\in\mathcal B:B\ge S\}\)、开销 \((S'-S)/S\)、跨桶次数、同一明文随机 nonce 下大小是否恒定。

- 例：若桶表在 \([B,2B)\) 取下一个幂次边界，S 在该区间近似均匀时平均相对开销约 \(2\ln2-1\approx38.6\%\)（推导：\(\frac1B\int_B^{2B}\frac{2B-S}{S}dS\)）；这是示例，不是对真实分布的预测。小归档低于最小桶时可出现极高相对开销，必须设最小桶或由调用者显式选择。
- padding 只应加在压缩之后、AEAD 之内；若在压缩前填充，压缩会把它吃掉，既不能稳定桶大小，也虚增输入。加密后加填充但不改记录长度，不起作用；只改“文件名”或尾部未认证零字节会被攻击者剥离。
- 安全验证不能只看模拟大小，还须真实格式实现后的负测试：删/插/改 padding 记录、截断到桶边界、重排、复制记录、Footer 缺失、不同桶政策、manifest 声明与实际不一致，全部认证/格式失败且不产出。
- 隐私指标：同一秘密/不同攻击者猜测在固定桶下是否仍可区分（跨桶率）、重复观测能否二分定位、包裹/传输层是否仍泄露真实长度（若padding只加在归档内部，传输日志仍可见实际密文长度——桶大小就是密文长度，须让外层不另行披露未填充长度）。
- **结论上限：** 能在给定桶内做到大小相同；不能消灭“在桶边界附近泄露一比特”、条目数/块数/时间/访问模式。不能将 padding 作为 CRIME/BREACH 的通用修复。

### 3.5 统一验证门槛（P0 回归 + 后续）

1. **硬安全/正确性（先于压缩率）：** 往返逐字节；所有认证失败、错 codec/版本/字段、截断、尾随、多流、坏 CRC、重排/拼接、错误 Vault 必须按类别拒绝；无最终输出、无 staging 残留；不进入错误解码器/无 fallback；不运行外部命令/CGO。
2. **资源：** 伪造大字典/巨大 decoded_len、单块/多块炸弹、极深目录、海量小文件、名称/PAX/路径碰撞与超限，均须在分配/输出前或硬计数处拒绝；等于上限按 inclusive 语义允许，+1 拒绝；记录实际峰值内存/临时磁盘/时间，不以“用了 LimitReader”替代验证。
3. **性能/内存：** 默认 level 在固定 UOS 参考机 mixed 集上 pack/unpack 中位时间、峰值 RSS、临时磁盘有预算；P0 已有本机约 98/120 MB 观测，**不是** 32 MiB 硬上限或 UOS 数据。P1 目标建议单线程解码工作集 ≤256 MiB（目标，待实测），更严格需另立项。
4. **跨工具/跨架构：** 同一 CT-LZMA2 归档在 amd64/arm64（及条件支持的 loong64/mips64le）实机往返；抽出 xz 流用固定版本 xz(1) 解压并比 tar；确认纯 Go 写/读和 xz(1) 互操作边界。只有交叉编译不算通过。
5. **安全工程：** 依赖固定/vendor、SBOM/许可与 CVE 跟踪、fuzz、race、负向回归、外部审计。未完成就保持 reference prototype 标记，不写“高安全已实现”。

---

## 4. P2 研究：CANTONG4 / CTZIP v4 草案（未实现、未冻结）

### 4.1 定位与命名

- `CANTONG4`/version=4 是**新文件族**，不是 `.ctar` 的补丁，不改 A2-S 的 suite=4、记录、密钥标签或 Footer。占位 `suite=6`、magic、字段宽度、标签串、ID 在 SPEC+KAT 前都未分配；不能把本文草案当成已发布格式号。
- **不是 T64-2。** suite=5/A2-X/T64-2 是另一实验平面，G3 OPEN；v4 不复用它、不引用其 KDF/AEAD，默认只使用与 A2 同族的标准原语（XChaCha20-Poly1305、HKDF、SHA-256；Vault/KEM 组合需独立审查）。不得写成“suite 6=T64 升级”或“v4 更安全”。
- 本文只固定逻辑边界；字节级布局留给独立 v4 SPEC/KAT。下列 ID/长度均为草案，**不可用于生产互操作**。

### 4.2 公开头、密钥域与记录链

公开头（逻辑字段，非最终偏移）：

- `magic[8]="CANTONG4"`、`version=4`、占位 `suite=6`、`flags=0`、`transform=0`；
- 受限的 `record_body_limit`/`manifest_limit`、每归档随机 `nonce_prefix`、`slot_count`（1..256）、同 A2 形状的接收者槽（但**所有派生标签/域改为 v4 独立前缀**）、`header_len`、`header_tag`。N 个槽的公开形状和 16 B tag 不承载压缩内容。
- `H_full=SHA-256(完整公开头)`；AK 由槽解出，`K_aead=HKDF-SHA-256(AK, salt=nonce_prefix, info="CTZIP4/aead-key/v1" || H_full)`（草案示意，标签最终冻结）。v4 绝不从 A2 的 `ARGSEAL3/...` 域派生，也不复用 A2 nonce。Vault 身份格式可复用，但归档密钥域必须独立。
- 按记录类别再做域分离：manifest/meta、data、padding、footer 各有独立 HKDF 标签或互斥的 nonce 域与密钥；同一密钥下不重用 nonce。域分离限制跨类别/跨版本拼接和误用，**不是额外安全位数**。最终标签须写入 SPEC+KAT，并加“跨族密文不能被另一族解开”的负测试。

记录顺序固定为 `Manifest → Data(1..n) → [Padding] → Footer`，不能任意交错。外层公开记录头只含解析必需的类型、flags/reserved、`body_len`（建议仍为 8 B，但布局未冻结）；它不是秘密。每条记录：

```text
nonce_j      = 该类别 nonce 域 || 记录索引（同一密钥下唯一）
AAD_j        = "CTZIP4/record/v1" || 公开记录头 || H_full || BE64(物理序号 j) || prevTag
(C_j, T_j)   = XChaCha20-Poly1305.Seal(K_class, nonce_j, 明文, AAD_j)
prevTag      = T_j          // 首条 prevTag = 16 个零
```

实现可复用标准库原语，但在 v4 新域下；不自行发明 AEAD/分组密码。每条记录先验证完整 tag，再解析其明文。公开 `body_len` 在认证前用于限额/分帧，不能据此分配无界内存或进入解压。

### 4.3 加密 Manifest 与逻辑内容流

第 0 条记录 `ManifestHead` 是 AEAD 内明文，先于任何名字/长度解释。逻辑示意：

```text
C4M1 | manifest_version=1 | flags=0 | reserved=0
entry_count | total_content_bytes | compression_policy | padding_policy
entries[] 按路径原始 UTF-8 字节排序、无重复：
  type(file|directory) | flags | size(u64) | mode_class(0600/0700) | sha256[32] | path_len(u32) | path[path_len]
```

- 普通文件原始字节按 manifest 顺序拼接成**逻辑内容流 D**；目录/空文件只在 manifest 表达，不写 tar 头。`total_content_bytes = Σ file.size`，需防溢出、与实际解码累计独立核对。每个文件带全文件 SHA-256，作为 AEAD 内的完整性与流式组装检查；**它不是 MAC**，不替代 AEAD，只用来发现解码/映射错误并满足清单语义。
- 文件名、路径字节、文件数、声明大小、哈希、允许的 codec/filter/dict 集合与 padding 政策都在加密 manifest；公开头/扩展名不写方法或文件名。首版沿用 v3 的保守路径规则（合法 UTF-8、NFC、相对 `/`、无 `..`/NUL/控制字符/盘符/保留设备、段/总长度与碰撞检查；只普通文件/目录，不创建链接/设备、不恢复 owner/时间/xattr/setuid）。具体 v4 规范化规则由 SPEC 冻结，不能拿压缩需求去放宽路径安全。
- **manifest 先于内容，故不可能在 head 中预知每个块自适应选出的实际 codec/长度。** 本文不假装可以：`compression_policy` 只声明允许的方法族、字典上限、是否可用 BCJ、选择规则；每块的实际 `codec_id/filter_id/dict/decoded_len/encoded_len` 放在该块 AEAD 内的 `BlockHeader`；Footer 提交所有块头的摘要/总数。若需要集中索引，可在 Footer 前加一条独立加密的 `Index`（manifest 族、同样 AEAD/链绑定，索引字节数也受 manifest_limit 约束）；首版可不设，改由 Footer 中的 index digest + 已验块头汇总。
- 打包端需要两遍读或等价快照：第一遍校验源目录、计算文件大小/哈希与 manifest；第二遍按固定快照重读并核对大小/哈希/mtime/身份不变，变化即失败，不能发出“manifest 与内容不符”的归档。
- 建议首轮草案限额（待 SPEC 和实测调整，不是现有实现）：manifest 明文 ≤32 MiB；条目 ≤100,000（或沿用 prototype 1,000,000 的另一档，但须同时限 manifest 字节）；单路径 ≤1024 B/≤64 段/段 ≤255 B；总路径字节 ≤32 MiB；目录深度有上限。认证 manifest 后仍在创建任何最终文件前检查全部上限。

### 4.4 数据块、方法 ID 与过滤器

数据记录明文示意：

```text
BlockHeader（在 AEAD 内，草案约 24–32 B；最终字段/偏移未冻结）
  block_version=1 | codec_id | filter_id | flags=0
  dict_log2 | filter_param | reserved
  decoded_len(u32) | encoded_len(u32) | padding_len(u32)
  logical_offset(u64)                  // D 中的起始偏移；用于范围与防重排
encoded_bytes[encoded_len]             // 仅该块压缩/过滤后的字节
zero_padding[padding_len] | tag       // padding 属明文体、被同一 AEAD 保护
```

与 manifest 的 `total_content_bytes`/entry ranges 一起验证：块按 logical_offset 连续无缝覆盖 D、非末块规则固定、最后块余数、累计不超过声明与实际限额；`encoded_len` 必须精确等于 codec 消费量，`padding_len` 精确等于剩余体长，块头与 manifest 政策一致。数据块在压缩前切片，块内可含多个小文件（solid group），但**首版不把字典/统计状态带到下一块**，因此没有跨块引用。

**草案方法 ID（仅 v4，不是 CTP1 codec，也不是 7z ID）：**

| `codec_id` | 方法 | 解码约束/状态 |
|---:|---|---|
| 0 | Copy/raw（过滤后的字节） | 无压缩；编码后更大时的回退，禁止解码失败后 fallback |
| 1 | raw DEFLATE（RFC 1951） | 固定 32 KiB 窗口、单流精确结束、输出恰为 decoded_len；复用已验证实现 |
| 2 | zstd 单帧（RFC 8878） | 无外置字典/字典 ID、无 skippable frame、仅一个普通 frame；window ≤ block_limit，精确结束 |
| 3 | LZMA2 in 单 xz stream / 单 block | 复用现有纯 Go 路径作为首个候选；只允许一个 xz block/stream、CRC64、无内置 BCJ/Delta filter（过滤器只由 `filter_id` 在外部表达）；`DictCap` 与声明 dict 同时受限 |
| 4 | raw LZMA2（研究保留） | **不与 3 混淆**；需另做严格、纯 Go、有界解码器与 EOS/尾部精确检查后才可启用；未通过则报不支持 |

> 相对 [CANTONG-7Z-DESIGN.md](CANTONG-7Z-DESIGN.md) §5.4 的早期草案（把 3 直接留给 raw LZMA2），本稿把 3 暂定为可复用 P0 严格读端的单块 xz，raw LZMA2 单列 4。两者都只是未冻结提案；[CTZIP-DESIGN.md](CTZIP-DESIGN.md) §7 已采用这个先后顺序。最终 ID 以独立 v4 SPEC+KAT 为准，绝不可与 CTP1 codec 或 7z 方法号混用。

`filter_id=0 none、1 x86 BCJ、2 ARM64 BCJ` 为研究保留；本草案首轮实现只接受 `filter_id=0`。BCJ 启用须另过 §3.3：仅对目标 ISA 可执行区，记录块在文件内的起始 offset/对齐，ARM64 只按对齐边界切；首版可只允许与 codec 3 组合，其他组合显式不支持。未知 codec/filter/参数、非法对齐、BCJ 用在非代码/错 ISA 一律不猜、不 raw fallback。**不为 Delta、BCJ2、PPMd、BZip2 分配首批 ID**；那些若未来纳入须新 SPEC/版本/审计，不能悄悄复用数字。

- `dict_log2`：Copy/DEFLATE 必须 0；zstd 取 window 参数；codec 3 取该 xz block 的字典属性，须与 `dict_log2` 一致。字典/窗口 ≤ min(块上限, 批准的绝对上限)，草案建议 16/32 MiB 档；解析器先检查已认证参数与内存预算再分配。不得允许 4 GiB 字典、负值/溢出/未批准非规范值。
- **每块自适应选择（借鉴 7z）：** 编码端对同一块在 manifest 允许且已启用的候选中取“记录体+头/填充总字节最小者”；相同大小固定优先顺序（建议 Copy→DEFLATE→zstd→LZMA2），先定后跑，不许看结果加码。编码结果不短于 raw 就必须 Copy；max 档也不启用未证实的 BCJ/实验 codec。选择结果只在加密 BlockHeader/manifest 内，不公开。解码只认 ID，不重新选择或猜测。
- 多块 solid：首版块独立（固定解码内存/可单独验证，但不随机 seek）；跨块字典/状态链、哈希分块去重、跨块内容定义服务均不在首版。是否值得做“更大的 solid group”须拿 v3 整档与 v4 分块的压缩率损失对照，不默认承诺。

### 4.5 Footer、尾随与长度 padding

Footer 是独立 AEAD 记录（Footer 类别 key/nonce 域），不是未认证提示。明文示意：`C4EOF || 物理记录数 || 数据块数 || total_content_bytes || manifest_digest[32] || block_header_digest[32] || padding_policy_digest[32]`；AAD 包含 Footer 公开头、H_full、BE64(序号)、prevTag。成功条件：

1. Footer tag 验证成功且明文域标签/长度/保留字段正确；
2. 计数、总字节、manifest/块头摘要与实际已处理的一致；所有应出现块都在、无缺/多/重排/重复；
3. Footer 后精确 EOF，无第二归档/尾随字节；无“短块后还数据”；
4. 每个文件 SHA-256、manifest 总长、块 logical 覆盖、所有限额与解码/过滤完成检查通过；
5. **以上全部通过后才把 staging 提交到最终目标；任一失败不出现最终结果。**

**padding 草案（可选，默认建议 none 以不膨胀随机数据）：**

- **整档长度桶：** 编码完成得到未填充归档长度后，取固定公开桶表（示例：64 KiB 起、4 倍步进到 1 GiB；具体表/最小桶待定）中不小于它的最小 B；追加一个或多个 AEAD 内 `PAD` 记录（内容为约定零字节，经同一链认证、同样限额），使最终文件恰好为 B 字节。若剩余字节不够放最短记录，取下一桶；最大桶以上须显式拒绝/不启用 padding，不能临时改表。由编码器计算所有固定头/tag 开销，B 是最终落盘字节数，不是压缩体近似值。
- **逐块/逐 manifest 粗化：** 可另启用把每个数据块记录填充到固定块桶/固定大小，使 `body_len` 不再等于实际压缩长度；manifest 记录也可填充。只加整档桶时，逐块记录长度仍可泄露可压缩性分布，必须在文档中说明。逐块填充往往比整档桶贵得多。
- padding 字节被加密并链绑定：删/插/改/截短必让 tag/Footer/精确 EOF 失败；它不被再次压缩（必须在压缩之后），不参与 `decoded_len`，不写入文件；校验 `padding_len` 精确等于剩余体长。`PAD` 内容随机化不是安全要求；已加密的约定零字节足够，不要用“随机 padding”暗示密码增益。
- 透明度：桶边界、最终桶、记录数、可选固定块桶仍然公开；padding 政策是否公开并不影响秘密，但须写入认证 manifest 并在 Footer 绑定，解码按声明执行。对未启用 padding 的旧归档不得悄悄当已保护。

### 4.6 解码顺序与失败边界

1. 读公开头，检查 magic/version/suite/flags/长度/接收者数/record 上限；**不合法不分配巨量内存、不跑 KDF**。
2. 解锁 Vault、槽解封 AK、验证 header_tag；失败统一认证失败，绝不进入 manifest/解压。
3. 读 manifest 记录：认证后解析，验证条目/路径/哈希/总长/压缩与 padding 政策；未知版本/方法不在此时猜。
4. 每读一条记录，先完整验 tag，再解析其 BlockHeader/码流：检查 logical_offset/序号/长度/方法参数/内存/输出限额；输出必须恰为 decoded_len；消费 encoded_len 精确；过滤器逆变换后校验；增量更新文件 SHA-256。任何失败立即停止并清理 staging，不尝试另一方法。
5. Footer 按 §4.5 验证并确认 EOF；全部成功后一次性 no-replace 提交。错误信息不吐 AK/明文名/猜测细节；认证类失败外部统一，认证后格式/资源失败另按类别。未认证攻击者只能看到公开头/长度/错误类别，不能把认证后错误当成解密 oracle。
6. **不是“零解压前整档都认证”。** 每条数据块在进入解压器前该块已认证，但后续块/Footer 尚未；因此只在 staging 写，完整链/EOF/限额后才出现最终结果。若恶意发送者本身有公钥，合法 tag 不使其码流安全。

### 4.7 版本、降级与不混淆

- 新 magic/版本/密钥域/标签/记录语义/Footer 都要求新 SPEC+版本；v4 不假装 A2 读取器能读。A2 读取器看到 `CANTONG4` 在 KDF 前拒绝；v4 读取器拒绝 `ARGSEAL3`。错误版本/降级不能通过试 A2 标签或“当旧格式解”成功。
- suite 占位 6 **不是** T64-2（suite 5），不因数字相近复用其标签/参数；v4 不调用 T64-2/TEM-512。若未来要升级 suite，须独立设计/KAT/审计，不能把 v4 写成“高安全版本”。
- 认证头/AAD 覆盖 version/suite/flags 和 H_full，改版本/参数会破坏 tag；跨档混用记录/密钥域不成立。应用如果要求 v4/padding，须以 `--require-format v4` 等探针明确拒绝 `.ctar` 旧档，不能因“旧档也能打开”就降级接受。压缩不是安全等级：不能把 v3 CT-LZMA2 自动称为“不安全版”。

### 4.8 与 7z/现有设计的关系

- 借鉴：solid 概念、块内跨文件共享上下文、固定候选集中选最小（含原始回退）、显式方法 ID、预处理器与压缩器分离。拒绝：7z 容器/AES/KDF、BCJ2、无限方法图、默认 Delta/PPMd/BZip2、把过滤器当安全层。
- v4 分块是“**块级 solid**”：多个小文件可在同块，块内共享字典；块间不续字典。它可能比 v3 整档一个 xz 流差；收益是内存可预测、每块独立严格校验/方法选择、为 padding/密钥域分离提供边界。若没有公开 A/B 证明该取舍值得，就停在 v3，不要为了路线图硬上 v4。

---

## 5. 迁移与兼容策略

| 事项 | 建议 |
|---|---|
| `.ctar` 语义 | 永久保留为现有 A2-S v3 / `ARGSEAL3` / suite 4 / kind 1 / CTP1 族。默认 `pack` 仍写 CTP1 codec=1 的 CT-LZMA2；不把 padding/BCJ/v4 偷塞进 `.ctar` |
| CT-LZMA2 命名 | 只是 v3 codec=1 的配置/profile 文档名；新增本文不改变任何字节，不要求重新打包旧档。已写 xz 流必须长期可读（固定/保留依赖、回归 KAT） |
| 新增字段/过滤/padding | 不得用 CTP1 保留位/ flags；如需要 CTP2/profile 也必须明确新版本，不能与旧 codec1 混称。本文不提议 CTP2，统一放到 v4 |
| v4 扩展名/版本 | 新文件族 `CANTONG4`/version=4；建议新扩展名 `.ctz4` 仅作 UX 约定，内容 magic 才是识别/拒绝依据。`.ctar` 不承载 v4；`.ctz4` 也不冒充 `.ctar` |
| 读取入口 | 旧 `cantong` 继续只认 A2-S/CTP1，不嗅探 v4；v4 独立/显式子命令并标实验，不自动 fallback。同一二进制若将来同时支持，必须先读 magic 后严格分派，仍不尝试另一族 |
| 写默认 | v4 未通过 SPEC/KAT/实现/资源/审计前，不设为默认；`.ctar` 不被自动改写成 v4。用户显式选择才写 `.ctz4` |
| 旧档升级 | 只能解包验证后重新 pack（内容相同但密文/头因随机数不同）；不原地重加密、不强制迁移、不删旧档。旧归档的“可读承诺”独立于新格式 |
| “安全/不安全模式” | 不把 v3/v4 称为安全/不安全二元：两者都依赖 AEAD，v4 只是不同取舍且未实现。若未来有明文诊断出口，文件必须是 `.tar`/明确 `.plain` 并警告，绝不能用 `.ctar`/`.ctz4` 混淆；当前没有明文归档模式 |
| 压缩 none | 属配置选择，不是“不加密”。在 P1 实现后仍走同一 A2-S/CTP1 codec=0，输出仍叫 `.ctar`；不得用 `.tar` 或明文输出冒充 |
| 便携桥 | 首选 `name.portable.zip`（WinZip AES-256 AE-2；逐文件加密、文件名/中央目录明文）+ `name.portable.ctkey`。只有“文件名隐匿优先”且用户显式选择时，才提供 `.portable.7z`（7z AES-256 + 加密头，**无 MAC**）作为后备，不叫默认/更强安全、不自动切换。两者都不是 `.ctar`/CTP1，不享受本稿的 CT-LZMA2 profile/限额论证；`.ctkey` 只保护 Bridge Key 交付（及其可选清单一致性），不是副本内容最后防线。桥未实现、未验收，见 §6.5 |

---

## 6. 安全论证、攻击面与资源上限

### 6.1 可给出的条件性结论

在标准原语与实现正确、Vault/口令/AK 未泄露、nonce 不重用的前提下：

- A2-S 的 Header/槽/header_tag 认证接收者/归档密钥，AEAD 给 opaque 载荷保密性与完整性，链式 AAD/prevTag/Footer 绑定顺序、记录号、总明文长度并检测截断/重排/重复/拼接；最终提交只在 Footer/EOF/限额后。压缩字节位于认证覆盖内，改动它应使认证失败。
- v4 草案把同样的论证扩展到独立密钥域、manifest、每数据块、padding 记录和 Footer。额外块 tag 只服务分块验证/绑定，**不增加原语安全位数**。
- **不能给无条件结论。** 未外部审计、未真实 UOS、无 fuzz/形式验证；A2-S 的 X-Wing 组合、密钥编排/实现都仍需独立评审。T64-2 G3 的 OPEN 不被本设计改变；v4 不依赖也不解决它。

### 6.2 压缩新增/放大的攻击面

| 面 | 现有/草案风险 | 控制/证据 |
|---|---|---|
| 码流解码器 | 恶意 xz/Deflate/zstd/filter 触发 panic、越界、CPU/内存放大、无限循环/慢速 | 固定版本/最小 API；先认证后解码；独立 DictCap/输出计数/时间预算；fuzz/负例；不调用 shell |
| 声明大字典/窗口 | 未解压先按大值分配 | 读端显式 32 MiB DictCap；v4 由已认证 dict_log2 + 预算先检查；测试伪造头在分配前拒 |
| 输出炸弹 | 小 xz 解出 8 GiB tar、海量小文件/PAX/路径 | 独立输出 counter 默认 8 GiB；条目/键/路径/单名预算；v4 块/总长双限额；限额内仍写 disk，建议不受信输入调小 `--max-output`/外部配额 |
| 多流/尾随/歧义 | xz 第二流、padding、codec 拼接；v4 多余块/记录 | `SingleStream:true`、精确 EOF/尾随检查；v4 Footer+index/计数+EOF；不嗅探/不回退；未知 ID 报不支持 |
| 认证顺序/错误 oracle | 认证前解析可触发不同行为；padding 长度 oracle | 逐记录先 tag；v4 每块先 tag；认证失败统一；padding 长度只在 tag 成功后解析且与实际体长精确核对 |
| 压缩 oracle | 攻击者影响输入与秘密同 solid 流，看长度/桶/耗时 | 威胁模型明示；不同信任域用独立归档/密钥/块；`--store`/`--compress none`（P1 才可写）；粗桶非万能；不回显文件名/内层错误细节 |
| BCJ/Delta 正确性 | 错误对齐/非代码区、块边界导致数据损坏或变大 | P0 不用；v4 仅显式认证 filter/offset/对齐，独立 KAT/往返/负例/实机；默认关 |
| 哈希误当 MAC | 用 CRC64/SHA-256 证明来源/完整性 | CRC/SHA 只在 AEAD 内做检错/一致性；外部声称认证只归 AEAD tag/链/Footer |
| 元数据 | xz 头/长度、原 tar 的文件名/大小若公开会泄密 | P0 全部在 A2 密文内；v4 manifest/BlockHeader 在 AEAD 内；公开头不写文件名/方法；记录/桶长度仍公开 |
| 内存/磁盘/原子性 | Go GC 非硬内存上限；失败留暂存/覆盖 | P0 staging+no-replace；记录实际 RSS；v4 块上限；掉电一致性不保证，外层 OS 配额/磁盘紧急空间仍需运维 |
| 供应链 | 未审计的纯 Go xz/新 codec、CVE、版本漂移 | pin/vendor/SBOM/许可/CVE 跟踪/可复现构建；升级需全量 KAT/fuzz/回归；纯 Go 不是免漏洞证明 |

### 6.3 资源上限对照

| 资源/行为 | P0 原型（已实现；源码/测试为据） | v4 草案（未实现） |
|---|---|---|
| 外层 opaque/压缩流 | A2Open `MaxOutputBytes=max-output+10`（默认 8 GiB+10）；非 xz 输出上限本身 | 总归档/每记录/每类别限额；公开头长度验证后才有界读取 |
| 解压后 tar/逻辑流 | `--max-output`，默认 8 GiB，包含头/数据/填充；超 1 B 即拒 | `total_content_bytes`、实际累计、每块 decoded_len、块数、总记录数交叉限额；输出恰等声明 |
| xz/LZMA2 字典/窗口 | 写默认 16 MiB，最大 32 MiB；读 DictCap 32 MiB；SingleStream；无多 filter | dict_log2/窗口有批准集与绝对上限；v4 首轮仅无 filter，候选 3 单 xz block；先验已认证参数 |
| xz 输出/内存 | 独立 tar counter 防输出炸弹；**无** 32 MiB RSS 硬上限（实测 unpack 约 119.5 MB），无 CPU 超时 | 每块≤block_limit + 字典预算，目标单线程峰值 RSS≤256 MiB（待实测）；块级处理，不承诺 Go/库绝对硬上限 |
| 条目/名称 | ≤1,000,000 条；追踪键 ≤1,000,000、≤64 MiB；路径 ≤1024 B、≤64 段、段 ≤255 B；仅普通文件/目录 | 建议 manifest 明文 ≤32 MiB、条目 ≤100,000、路径 ≤1024 B、合并总路径 ≤32 MiB；以冻结 SPEC 为准 |
| 单文件大小 | 无另设单文件硬上限，受总输出/磁盘约束；按 tar 声明精确复制，不整体载入 | manifest size + 累计/总上限；file SHA-256 流式校验，不载入整文件 |
| 清单/完整性 | tar 安全规则、包内文件名/长度（在密文内）；无单文件哈希清单 | 加密 manifest：路径/大小/全文件 SHA-256/mode；Footer/index digest；不计作 MAC |
| 压缩后 padding | 无；尾随被拒 | 可选整档/逐块桶；PAD 体也受 `record_body_limit`/总大小/输出预算，溢出/不精确拒绝 |
| 错误/提交 | 失败清理 staging、no-replace；认证优先；无最终输出 | 先 tag 后解析、统一认证失败、无 fallback；Footer/EOF/计数/哈希/限额全过才提交 |
| CPU/时间 | 默认 8 GiB 内仍可能耗大量 CPU/磁盘（资源 DoS） | SPEC 可加显式工作量预算；在此之前由调用者/OS 限制，不宣称防所有 DoS |

数值说明：v4 限额/桶表均为研究提案；P0 的条目/名称上限是原型常量，重新配置或未来版本要另行测试。文件全量哈希与清单不能防恶意发送者造一个“哈希正确但内容恶意”的归档，也不能替代限制、路径校验和 staging。

### 6.4 审计、CVE、模糊测试、真实 UOS（必须做，不是口头承诺）

- **依赖/CVE：** 锁定 `github.com/ulikunitz/xz v0.5.18`（P0 已 vendor），保留许可/NOTICE/SBOM，订阅安全公告并记录复核日期；不能保证“没有 CVE”。升级/换匹配器必须重新做 KAT、往返、资源基准、负例与 fuzz；修复 BinaryTree 之前不因“更快压”启用。
- **Fuzz：** CTP1 头/长度、xz Reader（含字典声明、单/多块、截断、尾随）、tar Header/PAX/名称跟踪、bomb 限额、v4 manifest/BlockHeader/block/记录边界/padding/链/Footer、各 codec/filter 逆变换。Fuzz 须在有界内存/输出/时间下跑，保存可复现语料；fuzz 崩溃可通过/挂起/越界都是阻断项，不能只测正常输入。
- **测试补充：** `go test -race`（支持的架构）、全量回归、随机/合成/真实混合语料、极端长度与整数溢出、错误路径不得提交、不同密钥域跨解失败、抽取 xz 与 xz(1) 互操作、纯 Go 与标准工具双向往返；记录真实峰值 RSS/磁盘而非仅分配计数。
- **外部审计：** A2-S/X-Wing/HKDF/记录链与本 wrapper 需要独立人类密码/实现审计；v4 的 manifest/分块/密钥域/padding/过滤器是新的组合，必须单独评审与 KAT，不能引用 A2 内部测试替代。发现的问题按严重性修复并复测；在此之前 README 保持“研究原型、未审计”。
- **真实 UOS：** 至少在目标 amd64、arm64 UOS 机运行 pack/unpack/selftest/篡改/限额/长 Unicode/大文件/磁盘满/无回显终端/权限测试；loong64（区分 ABI）、mips64le 条件验收并记录内核/工具链/CPU；QEMU/容器不能冒充真机。P0 只有 Windows 实际运行、Linux 仅交叉编译。ARM64 BCJ 和 loong/mips 性能/正确性不能从 x86 外推。

### 6.5 与默认 A2-S、便携桥的分界

| 路径 | 谁提供内容机密性/完整性 | 压缩与本稿的关系 | 不能越界的说法 |
|---|---|---|---|
| 原生 `.ctar` v1（P0 原型） | A2-S 的 Vault/X-Wing 槽、AK、XChaCha20-Poly1305 记录链、Header/Footer 绑定 | CT-LZMA2 的 xz 字节整体在 A2 opaque 内；CTZIP 的严格单流/限额/staging | 不是外部审计的“高安全产品”；压缩不加安全位数 |
| 未来原生 `.ctz4`/v4（未实现） | 新域内密钥、manifest/块 AEAD/链、Footer；仍需 SPEC/KAT/审计 | 本稿 §4 的块级压缩/padding/算法 ID 只适用于这个新族 | 不是 A2-S 的升级、不是 T64；当前无实现、无互操作 |
| **便携首选** `.portable.zip` + `.portable.ctkey`（未实现、显式降级） | 副本内容：**WinZip AES-256 AE-2** 逐文件加密（每文件带 80-bit HMAC-SHA1 标签，Encrypt-then-MAC；PBKDF2-HMAC-SHA1 1000 轮）+ 用户输入的 CSPRNG Bridge Key；`.ctkey` 的 A2-S 只保护 Bridge Key 交付及可选导出清单 | 由钉住/受审的 AE-2 实现按 ZIP 支持的方法逐文件压缩、加密，不是 CTP1/CT-LZMA2/v4 profile；不享受本稿的 SingleStream、DictCap、独立输出计数、CTZIP 解析限额等保证。CTZIP 能做的是受控导出、核对导出清单/摘要（仅一致性）、限制/清理 staging、明确提示降级 | 不能叫“仍是 A2-S 保护/同等安全/强完整性”；80-bit 标签低于 A2-S 的 128-bit tag，且仅逐文件，文件名、中央目录、成员集合/顺序、注释不在 AES ZIP 的认证或保密范围；不把 CT-LZMA2 的压缩率/限额/安全论证转记给 ZIP，也不能用桥测试给原生/v4 背书 |
| **便携后备** `.portable.7z` + `.portable.ctkey`（未实现；仅显式选择） | 副本内容：**7z AES-256 + 加密头** + Bridge Key；`.ctkey` 的 A2-S 仍只保护 Bridge Key 交付及清单一致性 | 仅当文件名隐匿被列为首要要求且用户显式选择时，由 7z/WinRAR 兼容实现自行压缩/加密；**无 MAC**，CRC32 只查偶然损坏，不能称强完整性；不自动从 ZIP 切换，不享受 CTZIP profile 保证 | 不默认产出、不称“更强安全”；7z 的“无 MAC 换文件名隐匿”取舍须单独评审并明示。Bridge 清单/摘要不使 WinRAR 验签，也不是来源认证；同样不能把本稿的压缩/限额论证转记给 7z |

桥的细节与未决（AE-2 库/KAT/许可证、后备 7z、口令安全通道、WinRAR 版本）以 [CTZIP-DESIGN.md](CTZIP-DESIGN.md) §3–§5 为准。Bridge Key 若真是 CSPRNG 高熵一次性值，可降低口令猜测维度，但**不使 AES ZIP 变成 AEAD，不补齐其明文/未认证的中央目录与成员集合，也不消除长度/元数据/终端泄露**；ZIP/7z 的压缩率、header 加密与文件名可见性都不由本稿的 profile 质量控制。任何取舍或失败处理都不得静默从 AES ZIP 切到 7z 后备或未加密/ZipCrypto。

---

## 7. “高压缩辅助高安全”的最终定义与对外话术

### 7.1 可对外发布的定义

> **在 CTZIP 中，“高压缩辅助高安全”只表示：** 在由 A2-S（或将来的 CANTONG4）的 AEAD 提供机密性/完整性的前提下，用可度量的 solid/块级压缩减少归档字节，从而降低存储/带宽/留存暴露；把压缩方法、字典、长度、文件名等放进受保护元数据；用严格单流解码、资源限额和私有暂存/提交边界控制压缩引入的解析与炸弹风险；在确有需要的场景用压缩后分块、密钥域分离和粗粒度 padding 降低长度/选择输入泄露。**它不表示压缩提供任何密码学保护、增加安全位数或替代 AEAD。**

### 7.2 主张—证据边界表

| 想说的主张 | 允许的准确说法 | 不允许/证据不足 |
|---|---|---|
| 加密更强？ | 加密由 A2-S/v4 AEAD 提供；压缩不改变 | “压缩让加密更强/提高安全位数/双重保护” |
| 压缩有用？ | 在测试语料减少密文字节，能省存储/带宽/备份量 | “密文更短所以更难破解”“一定比所有算法小” |
| 名字隐藏？ | v3/v4 文件名在 AEAD 内，静态不可读 | “完全匿名/隐藏所有元数据”；长度、数量、记录数、耗时仍可见 |
| padding？ | 可选桶把长度量化到区间，降低特定 oracle 分辨率 | “彻底防 CRIME/BREACH/可压缩性 oracle/流量分析” |
| 资源安全？ | 字典/窗口、输出、条目/路径限额及 staging/提交降低风险 | “AEAD 就能防 xz 炸弹/恶意归档”“已证明无法 DoS”；限额内仍可耗 CPU/盘 |
| 完整性？ | AEAD tag/记录链/Footer 检测篡改；哈希/CRC 在 AEAD 内辅助检查 | “CRC64/整文件 SHA-256 是抗篡改/来源认证”“压缩本身保证完整” |
| 标准/安全认证？ | 固定版本纯 Go 实现、内部测试；未外部审计/未真机 | “真正高安全已实现/军用级/不可破解/抗量子/已证明安全/通过 UOS 认证” |
| v4？ | 研究草案、未实现/未冻结、无互操作承诺 | “v4 已实现/默认/比 A2-S 更安全/是 A2-S 升级/T64 的下一步” |

### 7.3 给用户/README 的简要说法（可直接改写）

> **CTZIP 的压缩与安全是什么关系？** CTZIP 用高压缩的 solid LZMA2（或后续的块级方法）减少归档大小，节省存储和传输；机密性、完整性和篡改检测由 ArgoSeal A2-S 的认证加密提供，**压缩本身不加密、不提供额外安全位数，也不能替代 AEAD**。压缩后的长度仍可能泄露信息；不要把秘密和攻击者能影响的内容放在同一归档/同一压缩流里反复比较大小，交互式或可注入秘密输入建议使用不压缩选项（`--store`，P1 提供）。可选 padding 只能粗化长度，不能消除所有侧信道。当前原型的归档格式未经外部审计；CANTONG4/CTZIP v4 只是未实现、未冻结的设计草案，不是安全认证或“更强加密”。便携副本首选 `.portable.zip`（WinZip AES-256 AE-2，文件名明文）；只有文件名隐匿优先且明确选择时才用 `.portable.7z` 后备（加密头但无 MAC）。两者都是显式降级，不由这套 A2-S 压缩论证背书。

更短版：**“压缩省空间，AEAD 管安全；密文更短不等于加密更强。”**

---

## 8. 建议与优先级

### P0（已在原型；不改，作为兼容基线）

- A2-S suite 4 opaque + CTP1 10 B；单 xz stream/单 LZMA2 block/CRC64/HashTable4；默认 level 5、16 MiB 字典；读 DictCap 32 MiB、SingleStream。
- 独立 `--max-output`（默认 8 GiB tar 流）与 A2 opaque 限制；严格 tar 路径/类型/名称预算；私有 staging、Footer/EOF/限额后 no-replace 提交；错误优先级和 F-01 回归。
- 1..9 往返、CTP1/多流/尾随/限额/篡改测试；语料 A/单树实测与限制披露。**不把 P0 的测试结果写成外部审计或 UOS 认证。**

### P1（不改 A2、不改 CTP1 字节布局，下一步可实现）

1. 将 **CT-LZMA2 v1** 作为 v3 codec=1 的配置/profile 明文化（级别/默认/字典/CRC/不允许 BCJ/padding、资源与兼容承诺），不发明新 magic/suite；README 区分 profile 名与格式。
2. 给 `ctzip pack` 增加显式 **`--store`**（总体架构用语；别名/旧设计稿的 `--compress none`），走已定义且已测的 CTP1 codec=0 raw tar，仍完整 AEAD/staging/限额，用于交互秘密、已压缩数据和极端内存/时间；需要时再评估同限定内“xz 比 raw 大则 raw”的自适应回退（需临时缓冲预算，不在 P1 偷改流式路径）。把该选项写入帮助和基准，不改变默认。
3. 补安全工程：xz/CTP1/tar fuzz 与有界运行；伪造字典/输出/多流/极值 bomb；`go test -race`；依赖 CVE/许可/SBOM 流程；抽流后用 xz(1) 交叉验证；真实 Linux/UOS amd64/arm64 以及 loong/mips 条件验收；记录 RSS/时间。
4. 完成固定公开语料上 level 1..9 的统计基准与默认决策；只做外部 xz BCJ/Delta 上界筛选，不把外部数据冒充产品；padding 只做不改变格式的模拟分析。保持默认参数，除非达到 §3 预设门槛。
5. 若以后要写 v4：先 SPEC+独立 KAT/负测试/新域标签，再实现 raw/DEFLATE/zstd 块与安全链，不先打开 LZMA2/BCJ。

### P2（v4/CTZIP 研究，逐项 go/no-go）

1. 冻结/实现 CANTONG4 v4：新 magic/version/独立密钥域、加密 manifest、逻辑流、块级 codec/字典、每块 AEAD/链、Footer/索引摘要、可选 padding、版本/降级拒绝；独立 SPEC/KAT/fuzz/审计。
2. 在有界纯 Go 解码器前提下达标后启用 codec 3 xz-per-block；raw LZMA2(codec 4) 另立研究，两者不混；方法 ID 可冻结后不得无声换义。
3. BCJ x86 再 ARM64：仅可执行区、对齐/offset、真实架构 KAT/往返/基准；不达标只保留研究；Delta/PPMd/BZip2/BCJ2 不默认加入。
4. padding 真实实现与侧信道测量（整档桶/逐块桶/最低桶/最大桶/预算）；不以 padding 声称解决 BREACH；v4 分块与 v3 整档 solid 做固定语料压缩率/时间/内存对比，不达标不替换 v3。
5. 只有外部审计/真实 UOS 验证/发布工程完成后，才讨论升级为默认或更新“高安全”措辞；未通过就停在 v3 与诚实文档。

> 阶段名说明：上面的 P0/P1/P2 是**压缩工作包**相对现有原型的优先级；[CTZIP-DESIGN.md](CTZIP-DESIGN.md) §9 的 P0/P1/P2 还包含 `ctzip` 命令层、跨格式读取与便携桥，二者不是同一套交付阶段，不能拿“压缩 P1 完成”给桥/审计盖章。CTZIP 架构里显式 `--store` 对应本文的 `--compress none`；CLI 名以总体设计冻结为准。

---

## 9. 未决问题（交给 SPEC/评审，不在本文偷冻结）

1. v4 的占位 suite=6 是否最终采用，字节布局/标签串/域/nonce 构造/Footer 字段权威 SPEC 与 KAT；不可在本稿中当已分配编号。
2. codec 3 用“块内单 xz stream”还是未来 raw LZMA2 作为首选；后者解码器来源/有界性/许可/审计未解决；两种不得同 ID。
3. `dict_log2` 的规范集合、zstd window 上界、解码字典+记录+输出缓冲的实际峰值预算（256 MiB 目标尚无实测）；是否设 CPU/时限配额。
4. v4 manifest 是单 head+每块头+Footer 摘要，还是另加独立加密 Index；是否要求全文件哈希为强制或可配置；manifest 的具体大小/条目/路径限额需实测（本文 32 MiB/100k 只是提案）。
5. padding 的冻结桶表（4 倍步进/最小桶/最大桶以上行为）、整档 vs 每记录 vs manifest 是否默认/可选；在真实混合语料上的大小/CPU/隐私权衡未测；外层传输是否不另披露未填充长度。
6. BCJ 的 filter 参数/offset/对齐编码与可用方法组合，ARM64 真机证据；过滤器是否先仅与 LZMA2 组合。Delta 是否永远不做、PPMd/BZip2 是否需要单独立项，当前均排除。
7. 是否同时暴露 `.ctz4` 与某个明确实验 CLI；默认切换/强制 v4/policy 的 UX；旧 `.ctar` 的长期解码保证所需依赖/回归资源。
8. 外部审计计划、CVE 响应 SLA、fuzz 运行时长/覆盖标准、UOS 具体版本/真机矩阵与验收人；在它们完成前 README 措辞不得越过 §7。

---

## 10. 依据与来源（本文没有新增实验）

- 原型行为、级别、限额、篡改顺序、F-01、测试与数字：[PROTOTYPE.md](../PROTOTYPE.md)（§3–§7、§10）；代码依据：`argoseal/cmd/cantong/{ctp1.go,xz.go,pack.go,unpack.go}`，`argoseal/docs/SPEC-A2.md` §1/§4（A2-S 记录/Footer/压缩）、预印本 §2.3/§3/§9（压缩边界、威胁模型与稳定线优先）。
- 7z 压缩取舍、v4 草案、原生 xz/zstd/BCJ/Delta 非加密研究、UOS 路线：[CANTONG-7Z-DESIGN.md](CANTONG-7Z-DESIGN.md)（§2–§9）。其数值不含 A2、不是 `cantong` 产品基准，且该文早于原型对 CTP1 字段/默认值的更新；冲突处以 [PROTOTYPE.md](../PROTOTYPE.md) 与已编译测试为准。
- 总体产品/命令命名（`ctzip`、`.ctar`/`.ctz4`/首选 `.portable.zip`/显式后备 `.portable.7z`/`.ctkey`、`--store`、fast/balanced/max 映射）、便携桥与四类安全边界：[CTZIP-DESIGN.md](CTZIP-DESIGN.md)（§1、§3–§9）。桥的 AE-2 实现/KAT、后备 7z、密码通道/WinRAR 真机均仍是 OPEN；本文只补充“压缩对哪些路径负责、对哪些路径不负责”。
- 未改代码、原型、依赖、既有文档、README、预印本；本稿不构成实现、冻结规范、安全认证或法律/合规意见。

**一句话：** CT-LZMA2 的第一版是“AEAD 内的单 xz solid”；高压缩的正当贡献是字节/资源/元数据保护与可控解码边界，不是加密强度；v4 是未来独立的加密容器研究，当前未实现、未冻结、未审计。
