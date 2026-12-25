# CTZIP 总体架构决策：安全原生档案与 WinRAR 便携桥

> 状态：**架构设计 / 决策草案（2026-12-26）**。未实现、未冻结字节布局、未做 WinRAR/外部后端真机验收、未外部审计。本文只决定范围、接口、安全边界与实施次序；具体压缩参数与格式/后端证据分别见配套的 `CTZIP-COMPRESSION.md`、`CTZIP-FEASIBILITY.md`（若尚未落盘，以后者完成稿为准）。

> **实现更新（2026-12-26 后续）**：文中的 P0 双轨路线已落地为实验原型，见 [CTZIP-P0-IMPLEMENTATION.md](../CTZIP-P0-IMPLEMENTATION.md) 与 [CTZIP-REVIEW.md](../CTZIP-REVIEW.md)。P0 的 AES ZIP/CTK1/跨格式读取已实现并独立复核（0 Blocker/0 High；M-2 7z 资源上限、M-3 AES ZIP 缓冲仍保留）；本文件仍是设计决策，不是冻结字节规范；`.ctz4`/v4 未实现。

## 0. 硬结论

1. **WinRAR 不能识别 ARGSEAL3/A2-S，也没有可供 CTZIP 使用的自定义解密插件。** 给 `.ctar` 加一个文件、改后缀、把密钥塞进注释，都不会让 WinRAR 解密它。这不是“还差一个参数”，而是 WinRAR 只实现它支持的标准归档格式及其加密。
2. 因而只有两种诚实路线：
   - **(a) 只借 WinRAR 打开/搬运外层**：WinRAR 取出一个不透明的 `.ctar`，要得到原文仍需 CTZIP/Vault。A2-S 的 X-Wing、Vault、XChaCha20-Poly1305 仍是最后防线；但**不满足“WinRAR 直接解出原文”**。
   - **(b) 显式导出 Portable Bridge 副本**：用标准 WinZip AES-256 ZIP（首选；7z AES-256 为后备）写出原文目录的独立副本，另给接收者一个经 A2-S 封装的 Bridge Key（`.ctkey`）。WinRAR 输入该口令能直接解出原文，但此时最后一个密码学屏障是 **标准 AES 容器实现 + 口令**；X-Wing/Vault/XChaCha 只保护“交付 Bridge Key 的胶囊”，**不再是便携副本内容的最后防线**。
3. **推荐双轨，不混称**：默认且唯一安全原生存档仍是 `.ctar`；只有用户明确选择兼容性时，`export-portable` 才生成明确标记为降级的 `.portable.zip`（文件名需保密的特定场景才另选 `.portable.7z` 后备）。便携副本不能叫“同等安全”“仍是 A2-S 保护”“挂锁没变”。若验收条件强制要求 WinRAR 直接得到原文，则 (b) 是唯一可实施的路线，但接受这一明确的安全模型变更；不存在同时保留 X-Wing/Vault/XChaCha 作最后防线的标准格式桥。
4. **“压缩辅助安全”只限工程资源与防误用，不是新密码层。** 压缩不增加熵、不增加密钥/认证位数，也不消除 CRIME/BREACH 类长度侧信道。不得把实验张量 T64-2 放进默认路径或宣称已证明安全。

## 1. 定案一览

| 项目 | 决策 |
|---|---|
| 原生产物 | `name.ctar`；v1 仍是 A2-S suite 4 / `ARGSEAL3` opaque，内含 CTP1 + 单 xz/LZMA2 solid 流；不改 A2 帧、标签、A2-X |
| 兼容产物 | `name.portable.zip`（独立副本，非 `.ctar`）+ `name.portable.ctkey`（A2-S opaque 内的 CTK1 胶囊） |
| 标准容器 | 首选 WinZip AES-256 ZIP（AE-2）；7z AES-256 + 加密头仅作文件隐匿优先时的明确后备，不自动切换 |
| Bridge Key | 每次导出由 CSPRNG 新取 32 字节，64 个小写十六进制 ASCII 字符；不是 Vault 口令，不从 AK 派生，不跨导出复用 |
| 口令输入 | `.ctkey` 由 CTZIP/Vault 解锁后**显式显示**供用户复制进 WinRAR；不把明文 Bridge Key 存进副本、旁边普通文件、日志或命令行 |
| 未来 v4 | 新族 `.ctz4` + `CANTONG4`、加密 manifest、逐块认证与按块 codec；与 `.ctar`/A2-S 独立，当前只是研究路线 |
| 软件关系 | 新规范 CLI `ctzip`；保留 `argoseal` 库/旧命令与 `cantong 0.1.0` 原型；`ctzip` 必须能读旧 `.ctar`，旧 `cantong` 不自动读新族 |
| 当前证据 | 只有既有原型测试/设计证据；本架构的新桥、v4 和全平台覆盖均 **OPEN**，不得写成已实现/已审计 |

## 2. 为什么两种模式不能合为一种

- **模式 (a) 的安全保持是真的，但范围有限**：把整个 `.ctar` 当一个普通文件放进 ZIP/7z，WinRAR 只能搬运密文；接收者仍要 CTZIP 和 Vault。WinRAR 不会解 A2 Header、X-Wing 槽或 CTP1，也不验证 A2 的认证链。无需为此新增格式。
- **模式 (b) 一旦 WinRAR 能解原文，最后一步必然由 WinRAR 支持的解密算法完成**：标准 7z AES-256 或 AES ZIP。Bridge Key 到手后，攻击者可用任何兼容工具离线解密该副本，不需要 Vault；Bridge 的 Vault/X-Wing 保护不能“传递”给已解出的标准容器。
- 因而质量指标分开：原生存档看 A2-S 的密码学/实现审计与 CTZIP 封装安全；便携副本看标准容器强度、口令熵、密钥交付与生命周期、兼容性和用户是否理解降级。不能用便携桥的测试通过来给原生安全背书。

## 3. Portable Bridge

### 3.1 容器选择：WinZip AES-256 ZIP（AE-2）为首选

**决定：首选标准 AES-256 ZIP（WinZip AE 方式，写 AE-2；不写 ZipCrypto），加密每个普通文件的数据；明文目录是经 CTZIP 校验的普通文件和目录，不套 `.ctar`。** 使用钉住并 vendor 的 Go 写入/读取库做进程内加密，还是其他受审实现，以及具体库的 AE-2 覆盖，留给 P0 实测（见 §3.5）。**7z AES-256 + 加密头（`-mhe=on`）是后备，仅在文件名隐匿被明确列为首要要求或用户显式选择时提供，不叫更强安全、不自动切换。**

- **首选 AES ZIP 的理由**：在 WinZip AE-2 中，每个文件有以口令派生的密钥计算的 HMAC-SHA1 标签（80 bit），且是对加密后数据的 Encrypt-then-MAC；这是两种候选中唯一带密钥认证标签的标准容器。WinRAR 官方帮助确认支持创建/解压 AES ZIP（默认 AES-256；只有选择旧式加密才降级 ZipCrypto），官方文档也确认可读 7z、不能创建 7z。AES ZIP 在 WinZip/7-Zip 等工具中较普及，便于“接收者只有标准工具”的目标。压缩率、UOS 上是否有某个外部工具都不是选择它的安全理由。
- **必须承认的短处**：WinZip AE 规范写的是 PBKDF2-HMAC-SHA1 1000 轮，派生强度受 HMAC-SHA1 输出限制；不能把“256-bit AES”宣传为 256-bit 全系统安全强度。**80-bit 认证标签明显低于 A2-S 的 128-bit tag**，只提供逐文件完整性，中央目录、文件名、文件顺序/成员集合和 ZIP 注释不在其认证范围；没有原生档案的密钥承诺、发送者认证或抗回滚。标准 AES ZIP **不加密文件名/头**，文件名、大小等元数据对任何拿到副本人可见。CTK1 胶囊内保存经 A2-S 保护的清单（文件 ID/名字/大小/SHA-256 等）只供 CTZIP 核对“这份副本是否符合导出清单”，不使 WinRAR 验清单，也不让 ZIP 里的明文名字变秘密；没有发送者认证时它仍只证明一致性，不证明发件人。
- **为什么高熵口令使 KDF 弱点不再是首要问题，但不是消除短处**：Bridge Key 每次都是 CSPRNG 的 32 字节（§3.2），不是用户自选短口令，离线口令猜测不现实；因此不把 7z 的迭代 SHA-256 KDF 当作选择首要标准。即使如此，PBKDF2 的 PRF 输出限制、80-bit MAC、明文元数据仍使便携副本弱于原生 A2-S；禁止改用低熵自选口令或把 Bridge Key 降为“方便的口令”。
- **7z 后备的诚实定位**：7z AES-256-CBC 默认/常见实现没有 MAC，CRC32 只查偶然损坏，不能称为强完整性；强项是约 2^19 轮 SHA-256 的口令派生与可加密文件名。只有“文件名绝不能明文出现”压过“内置认证标签”且通过单独评审时才选它；此时文件名隐匿只对标准 7z 生效，CTZIP 的清单校验/摘要不等于 WinRAR 会验证。不得在 ZIP 失败时静默生成 7z 或反过来。
- **排除**：ZipCrypto、RAR4 旧加密、未加密 ZIP/7z 作为“成功导出”；RAR5 的创建受 WinRAR/RAR 专有许可限制且没有可部署的通用 Go 写入方案，不作桥格式。不得用旧式 ZIP 加密作兼容性 fallback，也不把 7z 无 MAC 说成“更安全”。

### 3.2 Bridge Key 是什么，不是什么

- 每次 `export-portable` 新生成 **32 字节 CSPRNG 随机数**，编码为 64 个小写十六进制 ASCII 字符（ASCII 无 Unicode 归一化/输入法歧义；用户整串复制，WinRAR 密码框不含首尾空格/换行）。它不叫用户自选口令；v1 不接受低熵自选口令来冒充同样强度。AES ZIP 库（后备 7z 工具）对 ASCII 口令的实际字节处理须由固定版本互操作向量确认。
- Bridge Key **独立于**该原生存档的 AK、Vault 主口令和接收者私钥；不把 AK 直接给 WinRAR。拿到 Bridge Key 只解这一份便携副本，不获得原生 AK 或未来导出的密钥。导出时清除进程引用、日志脱敏是尽力而为；Go 内存和 OS 交换/转储不保证可靠擦除。
- **胶囊 `.ctkey`**：复用 A2-S suite 4 opaque 载荷到一组接收者（X-Wing 公钥、Vault 解封）。内层是 CTZIP 专用 `CTK1` 头：至少含版本、胶囊 ID、Bridge Key、导出容器类型、受保护的导出清单（条目名/大小/SHA-256；是否另存整包摘要可评审）、接收者相关 ID、可选提示性时间字段。它不是 CTP1，不是 `.ctar`，不能被 `unpack` 当档案；`key-unlock` 也只接受 CTK1，不看扩展名作信任。精确字节布局、长度上界、标签/测试向量必须在编码前另冻结；若改用专用密码学标签，须新 suite/版本，不能偷改 A2 标签。
- 胶囊的安全性来自 A2-S 接收者槽/记录 AEAD 和 Vault；它保护**交付中的口令**，不保护已经用口令解开的 ZIP/7z 内容。胶囊可和标准副本同信道传递（公钥封装后拿到两文件仍缺 Vault 口令）；但这只抵抗“只拿到副本和胶囊的人”，不能抵抗 Vault/终端/接收者本人泄露。绝不在标准容器内、文件名、注释、旁置 `.txt`、命令历史中放明文口令。

### 3.3 生成、分发与使用

1. `export-portable` 的输入二选一：受验的 `.ctar`（需 Vault 解锁，完整认证后才使用内容）或显式目录（复用 `pack` 的同一受审遍历/临时目录规则）。两者都先进入 CTZIP 私有 staging，不允许直接拿外部解包器产出的目录当可信来源。
2. 生成 Bridge Key；用受控进程内 AES ZIP 实现（首选）从 staging 写新文件，AE-2、所有普通文件用 AES-256 加密，禁止 ZipCrypto/明文 fallback。实现版本、依赖哈希与格式参数记录在导出报告中，不写进“自动识别”的信任判断。私钥/随机数/口令不进 argv、环境变量、日志、临时文件；若后备 7z 只能以 `-p明文` 接收口令，则不得上线，须先解决安全口令通道（受限控制台/管道 helper 或受审库）。
3. 验证导出确实能被兼容读取器用该口令打开且条目集合、大小、内容 SHA-256 与 staging 一致；检查没有未加密条目、目录外写入或库不支持的压缩法。失败不生成胶囊、不提交产物。Windows 发布 CI/真机至少覆盖声明支持的 WinRAR 版本；UOS 不假定有 WinRAR。
4. 用接收者公钥生成一份或多槽 `.ctkey`，原子提交 `name.portable.zip` 与 `name.portable.ctkey`；默认不保留 Bridge Key。胶囊可作为邮件附件与副本一起发，高保障分发则走另一条认证通道或只给受信接收者公钥。
5. 接收者 `ctzip key-unlock --vault ... --portable OUT.portable.zip --reveal` 解锁胶囊，显示口令前可由 CTZIP 核对包内清单（只验证一致性，不是发件人签名）；复制 64 字符到 WinRAR，解出普通原文。CTZIP 不解密 ZIP 的“桥输出”，除非用户另走普通 `extract`。不提供默认剪贴板写入（剪贴板会持久化、被其他程序读取）。
6. **无发送者认证**：任何拿到接收者公钥的人都能封一个针对他的 `.ctkey`。胶囊解密成功只说明“能解给该 Vault”，不证明来自声称的发件人。发件人真实性必须由带外指纹/签名渠道保证；UI 不得显示“签名已验证”。

### 3.4 失效、撤销、备份、泄漏

- **到期/一次性只是策略，不是离线密码学事实。** 胶囊可带 `expires_at`、`single_use` 等字段，CTZIP 可以在解锁时提示或拒绝，但用户一旦看到 64 字符口令，可无限复制、离线使用；删除/覆盖过的便携副本也可能有备份、缓存、文件恢复、云版本。因此 v1 只能标“提示性”，不得营销为“到期自动销毁”“阅后即焚”“一次性解密”。需要真正限时/撤销，应由在线服务/KMS/硬件在释放口令时控制，不属于当前离线桥。
- **撤销**：没有离线撤销列表能让第三方 WinRAR 停止解密。可以停止分发并**重新导出新副本 + 新 Bridge Key**；旧副本若在别人手里仍可被旧钥匙解，不能收回。胶囊多槽共享同一 Bridge Key，任何接收者都能转交；要对单个接收者隔离只能做“一收件人一份副本/钥匙”的额外策略，仍不能强制删除。P1 默认一份副本一个随机 Key、多个接收者槽；泄露后重导出，旧副本不作安全承诺。
- **备份**：原生存档才是权威原件；便携副本不是备份替代品。`.ctkey` 按等同副本内容敏感度备份（可另存于密码库/受保护介质），不是“公开提示文件”。丢失 Bridge Key 且无可读源时无法恢复；有原生 Vault/原文访问权时重新导出即可。
- **泄漏影响**：Bridge Key + 便携副本 = 该副本全部原文；首选 AES ZIP 的文件名本来也是明文，7z 后备才加密头。泄露通常不直接解开 `.ctar` 或未来导出。若原生存档没有静态前向保密，Vault/接收者私钥以后泄露仍可解历史原生档案与历史 `.ctkey`；若终端已被控制，任何“最后防线”都失效。不要把 Bridge Key 写进原生归档以免二次泄漏。
- 备份/恢复 UI 不得自动把 `.ctkey` 与原副本打包成一个无口令 ZIP；任何“方便包”若同时含可解锁材料就破坏上述边界。

### 3.5 P0 必须先行验证的实现问题

- AES ZIP 写入/读取库（候选 yeka/zip、alexmullins/zip 等 MIT 库）维护活跃度、伪版本、AE-2 写入/读取、分卷/Unicode/压缩法支持、80-bit MAC 与密钥派生实现须逐项自审并 pin+vendor；未审计前不能称生产可用。若没有通过它的 AE-2 KAT/负向/互操作与内存/临时文件检查，便携导出保持禁用，不用 ZipCrypto 或未加密 ZIP 凑功能。
- CTK1 清单与 ZIP 每文件 HMAC 只提供受限的完整性和一致性；ZIP 的成员删改/重排对 WinRAR 不是强认证，CTZIP 的清单检查也需真实实现与测试。文件名明文对隐私的影响须在 UI/导出确认中明确；选择后备 7z 前需单独评审“无 MAC 但可加密文件名”的取舍。
- 目标 WinRAR 版本对 AES ZIP、Unicode 文件名和损坏提示的实际兼容；7z 后备另有其加密头/口令通道/纯 Go 写入依赖的风险，未实测就只写“设计候选，兼容性 OPEN”。UOS 第三方索引里的旧 p7zip/unrar 版本不是官方支持证明，需真机核验，且不能带 CVE 未修的旧版冒充安全后端。
- 外部后端许可证与再分发（7-Zip 主体 LGPL，部分代码带 unRAR restriction；官方 UNIX `unrar` 有再分发/不得用于重建 RAR 的限制）。不捆绑未审二进制，由用户显式配置或法务审过后再随包；首选 ZIP 的纯 Go 库许可证也须记录。

## 4. CTZIP 软件、CLI 与命名

### 4.1 定案扩展名与格式归属

| 产物 | 名字（例） | 真实格式 | 允许的读取者 |
|---|---|---|---|
| 原生安全档案 | `合同.ctar` | A2-S + CTP1；v4 不使用此扩展名 | CTZIP（旧 `cantong` 只读 CTP1 v1） |
| 便携 ZIP 副本 | `合同.portable.zip` | WinZip AES-256 AE-2，普通原文目录；文件名明文 | WinRAR/WinZip/兼容 7-Zip（有 Bridge Key）；CTZIP 普通 AES ZIP 处理 |
| 桥密钥胶囊 | `合同.portable.ctkey` | A2-S opaque + CTK1 | CTZIP `inspect`/`key-unlock` |
| 未来 v4 研究族 | `合同.ctz4` | `CANTONG4` v4 | 新 CTZIP v4 读取器，旧版拒绝 |
| 后备 7z 副本 | `合同.portable.7z` | 仅显式选择的 AES-256 + 加密头 7z | WinRAR/7-Zip（有 Bridge Key）；文件名受保护但无 MAC；不默认产出 |

**不采用** `name.portable.ctar` 或 `.ctar.zip`：前者让两个不相容安全模型共用一个扩展名；后者语义像“ctar 被压缩”而易被当原生。桥副本必须是真实 `.zip`（后备才 `.7z`）后缀，不能把 WinRAR 要读的格式伪装成 `.ctar`。扩展名只用于展示/默认命名，**分派先看结构化 magic**；两者不一致时报告冲突并按策略拒绝，不能“按后缀选弱路径”。

### 4.2 软件与兼容关系

- 规范产品名 **CTZIP**，可执行 `ctzip`。作为新命令/内部包复用 `argoseal` 的 A2-S/Vault/X-Wing 和 CTP1 代码，**不另写密码原语**。`argoseal` 继续是库/旧 CLI，`cantong 0.1.0-prototype` 保留可复现，不悄悄改名、不改旧 KAT/旧归档语义。
- `ctzip pack` 仍只写 A2-S suite 4 opaque + CTP1；CT-LZMA2 是已有 CTP1 codec=1 的配置/策略名，不是新 suite。旧 `cantong unpack` 能读 CTZIP v1 的 CTP1 codec 0/1 输出；新 v4 不是“CTZIP 1.x 小升级”，旧程序必须明确拒绝。
- 不发布“WinRAR 解密插件”，不宣传与 WinRAR 加密互通；不自动打开/上传可疑文件。核心纯 Go 目标继续遵循 UOS 设计报告的架构矩阵（先 amd64/arm64 真机，再条件发布 loong64/mips64le，不以 QEMU 代替；SW64 无上游 Go 目标）。跨格式后端不属于纯 Go 核心能力，不能拖垮无外部工具 UOS 上的默认 pack/unpack。

### 4.3 命令面（v1 目标，非现有实现）

```text
ctzip pack DIR --to RECIPIENT.json [...] --profile balanced -o OUT.ctar
ctzip unpack IN.ctar -o NEWDIR --vault VAULT [--passphrase-file F] [--max-output 8GiB]
ctzip extract ARCHIVE -o NEWDIR [--vault ...] [--passphrase-file F] [--backend ...] [限额]
ctzip inspect ARCHIVE [--json]        # 默认只读公开结构；不显示文件名/密钥/正文
ctzip export-portable DIR -o OUT.portable.zip --to RECIPIENT.json [...]
ctzip export-portable -i IN.ctar -o OUT.portable.zip --to ... --vault VAULT [--passphrase-file F]
ctzip key-unlock -i OUT.portable.ctkey --portable OUT.portable.zip --vault VAULT [--passphrase-file F] --reveal
ctzip selftest | ctzip version
```

- `unpack` 只走原生安全链；`extract` 是**显式用户选择**的跨格式入口：只对无歧义识别的 tar/zip 用内置读取器，7z/rar/加密 ZIP 等按实际格式选可选适配器，CTP1/ARGSEAL3 永远不走第三方后端。不得把任意 `.bin` 递归猜成某格式，也不在 `--vault` 失败时回退到标准后端。
- `inspect` 公开层未认证，必须标注；`key-unlock --reveal` 是唯一设计为显示 Bridge Key 的命令，需显式参数，不自动重定向日志/历史。可另加 `--verify-only` 只验证胶囊/摘要不显示密钥。
- `pack` 默认 `balanced`；`fast`/`balanced`/`max` 分别映射现有 CTP1 level 1/5/9（1/16/32 MiB 字典、HashTable4；解码 DictCap 仍 32 MiB、单流、严格 EOF）。`--store`（等价旧 codec=0）是显式不压缩，不叫“fast”“加密关闭”。`--level` 仅作兼容别名，冲突参数拒绝。v1 不把 zstd/deflate 自适应或 BCJ 偷塞进 CTP1。
- 输出不得已存在，源/输出/Vault/临时目录重叠预检；staging 私有、失败清理、完整 Footer/解码 EOF/限额后才无覆盖提交。沿用退出码：0 成功、2 用法、3 认证失败、4 格式/解码、5 I/O、6 策略拒绝、7 限额、8 内部；错误不得含密钥/明文路径，认证失败不变成可利用 oracle，不对未知 codec 猜。保留 `--max-output` 默认 8 GiB 的独立外层/解码层两套预算，新增条目/路径/单文件/时间预算须有明确上限与测试。

## 5. 跨格式解压与后端边界

### 5.1 能力分级（不夸大全覆盖）

| 输入 | v1 路径 | 结论与限制 |
|---|---|---|
| 原生 `.ctar` | CTZIP 纯 Go 原生链 | 只有它能验证 A2-S；不能交给外部工具“试试看” |
| 无加密 `.tar` | Go `archive/tar` + 既有安全落盘 | 只支持明确登记的常规文件/目录及格式子集；不恢复链接/设备/扩展属性 |
| 无加密 `.zip` | Go `archive/zip`（或经审计的等价内置路径） | 纯 Go 可解普通 ZIP；标准库不支持 AES，也不能写加密 ZIP；ZIP 仅 CRC32，不是来源认证 |
| 7z（含加密/加密头） | 可选：受审 Go 读取库（如 bodgit/sevenzip）或固定版本外部后端 | 纯 Go 候选需逐格式/KAT/漏洞维护评审；对外部写入/读取能力单独列支持矩阵 |
| RAR/RAR5（含加密头） | 可选：受审 Go 读取库（如 rardecode/v2）或系统显式配置的外部后端 | 只解不创建；RAR 许可/专利/后端能力按版本核实；不把 `unrar-free` 或老 p7zip 的有限支持当全覆盖 |
| 加密 ZIP/7z/RAR、分卷、固实大包、恢复记录 | 只有后端/库明确支持且通过测试才开 | v1 不以“自动识别一切压缩包”为承诺；不支持就明确拒绝，不静默落 ZipCrypto/无密码回退 |

- 支持矩阵按“格式/版本/加密方式/算法/分卷/平台/后端版本”列，不写“兼容 RAR/ZIP/7Z”一句了事。RAR 解压许可证：unRAR 原始代码再分发有保留限制（不得用来开发重建 RAR 的压缩器），7-Zip 带 unRAR restriction 的组件同样要随许可证/NOTICE；商业再分发前法务确认，不能仅因“开源”就打包。
- 纯 Go 可以减少外部进程/ABI 风险但仍有解析器 CVE 和许可证；外部工具可补全 RAR5/加密头但带来进程隔离问题。两者都是**不可信归档解析器**，默认上界和失败关闭相同。

### 5.2 不可信归档的 staging、隔离与资源约束

1. **先嗅探后限额，最后才落最终目录**：按有限长度 magic/结构识别；识别与声明元数据永不可信。不能仅靠扩展名；歧义/多态文件拒绝。用户最终目标不存在，所有读取/解包只在目标父目录下的私有、随机、空 staging 中。
2. **路径安全是 CTZIP 自己验的**：拒绝绝对路径、盘符/UNC/ADS、`..`、空段、NUL/控制字符、反斜杠混淆、非法编码；规范比较并检测大小写/Unicode 折叠冲突、文件目录冲突、重复条目。只接收普通文件/目录；符号链接、硬链、设备、FIFO、稀疏/特殊 PAX、setuid 等一律跳过或拒绝（默认整包拒绝并说明），不跟随目标已有链接。最终文件名/权限由 CTZIP 以 `O_EXCL` 新建并重新校验 containment；不把归档内的 owner/mtime/xattr/ACL 直接恢复成权限。对跨平台可移植名采用比当前原型更严格的规则时须有明确文档。
3. **外部后端不得直接写用户目标**：外部 `7z`/`unrar`/`bsdtar` 只能在受限工作目录活动；最稳是先由适配器读元数据，按单个常规条目流式交给 CTZIP 落盘，避免后端创建链接/ADS 越界。若必须目录模式，须在只可写一次性 staging 的沙箱/低权 worker 中执行，提供独立副本、禁止网络/符号链接逃逸，结束后逐项 Lstat/重解析点检查并复制到 CTZIP 自己建的最终安全树；绝不把后端产出的树直接 rename 成结果。
4. **参数不经 shell、环境最小化**：固定绝对路径/显式配置，参数数组直传，不拼字符串、不从归档读命令；固定版本/哈希与发布 CI 矩阵。口令不走 argv/环境（除非适配器有经审的 stdin/console 通道）；退出码 0 不是充分条件，还要协议/条目/摘要/EOF/无附加输出验证；stderr 只作本地诊断，不作为结构事实。超时/取消杀进程树并清理 staging。
5. **预算与 DoS**：默认解压总量 8 GiB；条目数、路径长度、单文件大小、嵌套/递归深度、CPU/墙钟/内存/输出磁盘、进程数均可设上界；小压缩包/声明小长度不能绕过实际输出计数，固实文件需要重读时计入次数/时间预算。达到限额即停、不提交；zstd/LZMA2 大字典、密码 KDF 资源消耗同样受控。不是承诺阻挡一切 0-day，而是默认不把未认证/外来字节变成无界资源或越界写入。

## 6. “高压缩辅助高安全”的严格边界

- **不能推出**：压缩不是加密、不是认证、不增加熵或密钥熵；“压得更小”不会把 128-bit tag 变 256-bit、不会使弱口令更难猜、不会替代 X-Wing/AEAD。压缩后再加密是正确顺序；绝不能“先加密再让通用压缩器压缩密文”并声称有效。CRC32/CRC64/SHA-256 哈希不是密钥化认证标签；只有 A2 AEAD 的 tag 才支撑原生完整性声明。
- **可以成立的辅助**（工程性、条件性）：减少存储/带宽/备份份数，少写少传的小暴露面；允许在既定体积预算内为认证头、接收者槽、限额校验或可选的粗化 padding 留出开销；把 codec/字典/长度/manifest 放进已认证范围，防止方法降级；逐块/逐帧限额降低炸弹与内存滥用的可用性风险。这些不等于“密码强度提升”；安全仍来自标准原语、正确组合、实现与密钥管理。
- **长度侧信道仍在**：密文长度/记录数可见；可压缩性会随明文内容变化。若攻击者能影响与秘密同一压缩上下文的内容并反复观察长度，CRIME/BREACH 类攻击仍可能成立；整个归档 solid 还增加跨文件相关性，压缩率越好不代表越安全。静态档比交互协议暴露小，但不是“已消除”。缓解是信任域隔离（秘密与攻击者内容别放同一流/别盲用 solid）、对交互/高敏输入显式 `--store` 或后续已定义的 padding。padding 只能粗化总长/桶，不隐藏精确长度、访问模式、时序、文件数统计；必须作为已认证字节计入预算，不能拿 CTP1 保留位私塞。
- **不能写的营销**：“压缩使加密更强/更安全”“高压缩率=高安全”“WinRAR 打开 `.ctar`”“加个 key 就能让 WinRAR 解 A2 且保持 X-Wing 防线”“`.ctkey` 和副本放一起也绝对安全”“到期后无法解密/只能看一次”“已审计/后量子/不可破解/银行级”。正确说法是：“默认原生高安全设计，便携副本为显式降级兼容；压缩用于节省资源，安全由 A2-S 或便携标准容器各自提供。”

## 7. 压缩算法升级路线与既有 CTP1 的关系

- **v1（CT-LZMA2 / CT-Solid 策略）**：不改 10 B CTP1；`CT-LZMA2` 是配置名。保持单一 xz stream、单一 LZMA2 block、CRC64、HashTable4，确定性 tar 整个 solid；默认 16 MiB 字典、最大 32 MiB、纯 Go 固定版本 xz 库。解端用单流、字典上限、精确 EOF、独立输出计数；不重写 LZMA2，不把 BCJ/padding/新 codec 放入 CTP1 保留位。不启用已知有自解码 distance 风险的非 HashTable4 匹配器路径，除非固定版本修复并回归。
- **v4（独立的 `CANTONG4` / `.ctz4`）**：新 magic/version/密钥域与标签，不从 A2 套标签；加密 manifest（路径、长度、哈希、策略）+ 逻辑普通文件流（不必是 tar）+ 固定上界块；每块实际 codec/字典/filter/长度放已认证 BlockHeader，链式 AEAD + 独立认证 Footer/精确 EOF。候选 codec：Copy、raw DEFLATE、单帧无外部字典 zstd、单流单块 xz/LZMA2；raw LZMA2 须先有严格纯 Go 解码器；x86/ARM64 BCJ 仅在已证明可执行区域并记录对齐/起点，先研究后启用，BCJ2/Delta/PPMd/BZip2 不进首批。
- **自适应**按“包含头/参数后的实际编码长度最小”确定性选择，平局有固定顺序，若编码不小于原文则 Copy；编码器选择不成为解码器信任依据，解码器只按已认证 ID 精确消费，绝不 raw/其他 codec 回退。按块提高随机访问/隔离，会牺牲整档 solid 跨块收益；先用公开语料证明净收益，不能为了“自适应”三字牺牲压缩率。
- **padding** 只作为 v4 已认证 manifest/块语义，整档或块桶在 SPEC 冻结并做预算测试；v1 不加。BCJ/多 codec/padding 都是 P2 候选，不阻塞 v1 正确闭环，也不靠压缩率数字给密码学升级背书。

## 8. 安全模型、证据门槛与失败条件

| 路径 | 谁是最后内容防线 | 主要残余风险 / 必须明示 | 发布前最低证据（不得自封） |
|---|---|---|---|
| 原生 `.ctar` v1 | A2-S：Vault/X-Wing 槽、每归档 AK、XChaCha20-Poly1305；内容不经过 T64 | 无发送者认证、无静态前向保密、Vault 单点；长度/压缩侧信道；解析器/解压器资源攻击；A2-S 外部审计 OPEN；新 CTZIP 封装未经审计 | 不改变 A2-S 的承诺；旧/新 KAT、逐记录认证后解释、失败不提交、负向/限额/fuzz、真实 UOS/Windows；新 capsule/CLI 的独立设计评审与实现审计。此前只能称参考/原型，不能称高安全已达成 |
| 便携 `.portable.zip` + `.ctkey` | 复制品内容：WinZip AES-256 AE-2 + Bridge Key；胶囊交付：A2-S/Vault/X-Wing | 一旦口令到手 X-Wing 不再是内容防线；80-bit MAC、PBKDF2-SHA1-1000、文件名/中央目录/成员集合明文或未认证；Bridge Key 可复制、无强制撤销/到期；同终端或 Vault 泄露可同时破胶囊；无发送者认证；未做版本互操作前 WinRAR 支持 OPEN | AE-2 库/参数/许可证与独立向量、无未加密条目；口令不经 argv/临时明文；泄露/失败清理测试；WinRAR 真机矩阵；胶囊清单与格式独立评审；G4 组合/生命周期评审和 G5 实现审计。即使全过也仍是**明确降级的便携副本**，不能宣布与原生同等安全。若选 `.portable.7z` 后备，另须明示无 MAC 并复审文件名隐匿收益 |
| v4 `.ctz4` / `CANTONG4` | 尚不存在；目标为新域内的加密 manifest/分块 AEAD | 新组合、新解析器、长度元数据与 padding 的边界；任何 T64 带入都继承其 G3 OPEN（B_bit 等）不得默认 | 新 SPEC + 标签/字节布局 + 双实现 KAT；G3 针对新组合/新原语的密码分析不因复用标准件跳过；G4 独立专家设计/组合评审；G5 实现审计、fuzz、跨平台与性能证据；失败回改规格，不降门槛 |

- **G3/G4/G5 与 UOS**：压缩工程通过不能替代任何 G 门槛；T64-2 的 G3 仍 PARTIAL/OPEN、无 G4/G5，不进入 `.ctar`/桥/v4 默认。A2-S 稳定线可在不依赖 T64 的前提独立推进，但“稳定线存在”不等于外部密码学审计通过。UOS 的 amd64/arm64 真机、loong64/mips64le 条件矩阵、停止规则继续引用 `CANTONG-7Z-DESIGN.md` §7–§9；便携 AES ZIP 的 Go 库只在实测平台宣称可用，后备 7z/外部后端另有矩阵，RAR/WinRAR 非 UOS 默认假设。
- **停止条件**：若无法用受审 AE-2 实现安全写入/核验、口令会经 argv/环境/临时文件泄露、WinRAR 不能稳定打开目标配置、无法法务合规或无法验证后端口令通道，停止 `export-portable` 或限制到已测兼容配置，不用未加密/ZipCrypto 自动回退；若公开基准不证明 v1/v4 的收益或资源不过关，不进入默认；若 v4 新组合未获相应评审，继续叫草案；若审计发现问题未关闭，撤销“高安全/正式版”措辞，不拿营销压过证据。

## 9. 推进顺序

- **P0（正确闭环，无新密码/新容器承诺）**：整理 `ctzip` 命令层与旧 `.ctar` 兼容；冻结并测试 CTP1 CT-LZMA2 profile 映射；保持原生 staging/限额/错误层次；实现普通 tar/zip 的纯 Go 安全读取；为 AE-2 写入/读取库、CTK1 清单、WinRAR 版本、许可证/后端依赖做 spike；写威胁模型和测试矩阵。此阶段不声称便携桥已可用。
- **P1（受审的兼容性交付）**：P0 门槛过了再做 `export-portable` + CTK1 `key-unlock` + 可选外部/纯 Go 7z/RAR 读取（按矩阵、隔离与限额）；fuzz/篡改/路径/炸弹/中断/权限/泄露测试；真实 WinRAR、UOS/Windows 验收与法律检查；独立设计/实现评审。原生安全仍是默认，GUI 明确标“便携降级副本”。
- **P2（研究，不阻塞 P1）**：`.ctz4` 新族 SPEC+KAT、加密 manifest、稳定的 raw/zstd/DEFLATE 分块；随后有界 raw LZMA2、BCJ x86/ARM64、自适应选择与粗化 padding；每步 go/no-go，先有独立评审再谈产品化。不要把这些与当前 `.ctar` 混发布。

## 10. 未决问题与证据入口

- AE-2 Go 库的维护/审计能否达标、80-bit MAC 与明文文件名能否被产品接受；什么场景值得提供无 MAC 但加密头的 7z 后备，如何避免用户误以为它“完整性更强”。
- WinRAR 目标版本对 AES ZIP、Unicode 名、损坏提示的实际互操作；后备 7z 的加密头、口令通道和外部写入依赖；UOS 上如何分发/支持可选后端、RAR 与 7-Zip 许可证再分发判断。
- CTK1 精确字节/标签/长度上限/时间字段与摘要验证流程；是否做独立收件人副本以缩小共享 Bridge Key 的爆炸半径；密钥清理的 Go/OS 限制如何在文档如实说明。
- v4 suite 标识、域标签、块/manifest/padding 精确规范与 KAT；raw LZMA2 解码器、BCJ 真实收益、UOS 各架构真机与外部审计。
- 证据：`../README.md`、`../PROTOTYPE.md`、`../papers/Cantong-Cipher-Preprint-2026-12-26.md`（§3、§7.4、§8–9）、`../design/CANTONG-7Z-DESIGN.md`（§3–9）、`../../argoseal/docs/SPEC-A2.md`、`../../argoseal/cmd/cantong/`，以及 7-Zip 官方 license、WinZip AE-1/AE-2 规范和 WinRAR 官方格式说明（具体版本证据以可行性报告为准）。这些证明的是“已有基线与设计依据”，不证明本文新桥/v4 已实现或已通过安全门槛。
