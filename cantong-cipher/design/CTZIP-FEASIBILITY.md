# CTZIP 格式／后端可行性研究

> 日期：2026-12-26。作者：ctzip-feasibility。状态：**研究备忘录，不是冻结规范、不是实现记录、不是安全审计**。
> 范围：只回答“标准归档容器能否作为 WinRAR 可解的便携桥、Go 后端怎么选、与 A2-S 的边界、统一解包风险、UOS/Windows 可部署性”。不改任何代码、不改 `CANTONG-7Z-DESIGN.md`、不改 `argoseal` 文件。
> 证据等级：**[A]** 官方文档／官方源码；**[B]** 第三方索引或二手资料；**[U]** 本环境未核实、必须真机或联网复核。URL 与版本见 §8。**本报告没有任何 WinRAR 实测、UOS 真机测试或 CTZIP 代码测试**；引用的“支持”均指官方文档声明，不等于对本项目产出文件的兼容性测试通过。

## 0. 给决策者的一页结论

1. **WinRAR 不是“所有格式都能创建”。** 官方支持列表把 RAR、ZIP、7z、TAR、XZ 等列为可打开；新版本创建的是 RAR5 与 ZIP（ZIP 可用 AES-256，旧式 ZipCrypto 需显式勾选）。7z 在 WinRAR 是**仅解压的“基本操作”**，不能创建 7z。官方 WinRAR 7.00 手册确认：RAR5 用 AES-256-CBC + PBKDF2-HMAC-SHA256；ZIP 通常用 AES-256-CTR（可被旧解压软件拒绝），旧式 ZIP 加密更弱。来源：[A] [WinRAR 支持格式](https://www.win-rar.com/open-rar.html)、[A] [WinRAR 7.00 加密帮助](https://www.winrar.be/manual/helparcencryption.html)、[A] [RAR 5.0 技术说明](https://www.rarlab.com/technote.htm)。
2. **便携桥首选：AES-256 ZIP，WinZip AE-2（读取端同时接受 AE-1），不用 ZipCrypto。** 理由不是“ZIP 比 7z 强”，而是在本设计**只允许 256-bit CSPRNG 桥口令**的前提下：PBKDF2-HMAC-SHA1×1000 的弱 KDF 被高熵口令抵消；AE-2 反而是两种标准容器里**唯一有密钥认证标签**的（每文件 HMAC-SHA1-80），7z AES 没有 MAC、只有 CRC32。WinRAR 官方明确支持创建/解压 AES-256 ZIP，生态最广；有 MIT 许可的 Go 读写库（但都低维护，需 pin/vendor/自审）。代价是 **80-bit 认证上限、文件名不加密、无收件人绑定**，必须明示。
3. **后备：7z AES-256 + `-mhe=on`（LZMA2，非 solid 也可）**。适用场景仅是“文件名／头隐匿优先”或用户坚持要 7z。7z 的 KDF 明显更强（源码默认 2^19 轮 SHA-256，解码上限 2^24），但 **AES-256-CBC 没有 MAC，完整性只有 CRC32，不能宣传为“强完整性”**；且**没有成熟的纯 Go 加密 7z 写入库**，生成必须依赖外部 `7zz`（LGPL + unRAR 限制）。
4. **RAR5：可以解，不能作为本项目的写入桥。** RAR 压缩/创建是专有算法与许可；`unRAR` 源码许可只允许处理 RAR 包，不允许据此重建 RAR 压缩器；现代 WinRAR 的试用版 EULA 也禁止把试用包捆进其他软件。RAR4 的 AES-128-CBC 旧加密与 ZipCrypto 一样明确排除。
5. **标准后端不可能使用 A2-S 的 X-Wing/AEAD。** WinRAR/7-Zip 不会兑现我们的收件人槽，也不会校验我们的 AEAD。A2-S 只能封装“.ctkey”：A2-S 的 opaque 载荷里放**桥口令 + 经 A2-S 认证的 manifest**。标准容器内再放一份 manifest 只方便用户，不构成密码学认证；认证锚点必须在 `.ctkey` 的 A2-S 里。`.ctkey` 是文件名约定，不是新 suite，也不是标准工具认识的密钥格式。
6. **Go 最小方案。** `.ctar` 保持现有纯 Go 路径不变；桥导出/导入做成可选能力。读取：ZIP 用标准库（AES 需固定第三方 fork）、7z 用 `bodgit/sevenzip` v1.6.5（纯 Go、BSD-3、支持密码与加密头）、RAR 用 `rardecode/v2` v2.4.6（纯 Go、BSD-2）；写入：AES ZIP 可用第三方实现（须审计），7z 加密写入无成熟纯 Go 方案，必须外部 `7zz`；RAR 写入无合法方案。**“统一解压”只能是统一适配层 + 统一落盘策略，不应当被宣传为“一个已审计的解析器”。**
7. **最大风险（按严重度）：**
   - 把 WinRAR 当成“安全解压器”：路径穿越、符号链接、NTFS ADS。2025 年 WinRAR 的 CVE-2025-8088（Windows 7.12 及以前）要求升级到 **7.13+**；7-Zip 25.00/25.01 才修符号链接相关 CVE-2025-11001/11002/55188，**UOS 镜像中的 p7zip 16.02 不等于现代 7-Zip**。
   - 标准容器的安全上限被误读为 A2-S：AE-2 只有 80-bit 标签；7z 无 MAC；ZIP 不加密文件名；二者都无前向保密、无发送者认证、无收件人绑定；WinRAR 解出的明文从此不受保护。
   - 外部后端的注入、参数、退出码、临时目录、限额与许可证；把口令放 `argv` 是明确错误。
   - 纯 Go 解析器（尤其 7z/RAR 的 LZMA2/BCJ/加密路径）没有经本项目审计；`rar`、`7z` 是攻击面很大的解析器，必须隔离、限额、fuzz，并接受外部审计。

---

## 1. WinRAR 兼容性（已核实的边界）

### 1.1 格式、加密与完整性事实表

| 容器 | WinRAR 7.x 创建 | WinRAR 解压 | 加密／KDF | 完整性 | 备注 |
|---|---|---|---|---|---|
| RAR5 | 是（RAR5） | 是 | AES-256-CBC；PBKDF2-HMAC-SHA256；KDF count 存在每个加密头／文件记录，默认值见下 | CRC32 或 BLAKE2sp（文件哈希可选）；加密时校验值可用“tweaked checksum”；**无 AEAD/MAC** | 可 `-hp` 加密文件名；创建是专有许可 |
| RAR4（3.x–4.x） | 不用于新桥（创建能力未核实） | 是（历史文件） | AES-128-CBC；SHA-1 迭代式 KDF（第三方实现为 0x40000 轮、8-byte salt）[B] | CRC32；无 MAC | **明确排除**；不是现代强度 |
| 7z | **否**（仅解压） | 是 | AES-256-CBC；迭代 SHA-256 KDF；`NumCyclesPower` 写在 coder properties；7-Zip 编码器默认 19（2^19 轮），解码器支持到 24（2^24）；`-mhe=on` 加密头（名字也隐藏） | **CRC32**，无 MAC；错误口令与损坏常不可区分 | 7z AES 的宣传语“Strong AES-256”不等于强认证 |
| ZIP + WinZip AES（AE-1/AE-2） | 是（7.x 默认 AES-256；另有旧式选项） | 是 | AES-256-CTR；PBKDF2-HMAC-SHA1 1000 次；16-byte salt；256-bit 加密钥 + 256-bit 认证钥 + 2-byte 验证值；每文件独立 salt/key | **每文件 HMAC-SHA1-80（Encrypt-then-MAC）**；AE-2 的 CRC 字段写 0；AE-1 存 CRC 并在解压后校验 | 文件名／中央目录**不加密**；规范允许混合加密/明文 → 导入必须拒绝混合；创建方默认 AES，只有“传统 ZIP 加密”选项才是 ZipCrypto |
| ZIP + ZipCrypto | 是（仅当显式选“旧式 ZIP 加密”） | 是 | PKWARE 旧式流密码，已知极弱 | CRC32 | **明确排除**；只可在兼容旧文件时“识别并警告”，不得用于桥 |

**已核实的关键点与来源：**

- WinRAR 支持格式：RAR、ZIP、CAB、ARJ、LZH、TAR、GZ/TGZ、XZ、BZ2、UUE、JAR、7Z、Z、ISO 等（[A] [open-rar.html](https://www.win-rar.com/open-rar.html)，©2026，访问 2026-12-26）。WinRAR 的“支持”包括对其余格式的**基本操作**，不是创建；WinRAR 的参数 `-af` 只接受 `rar` 或 `zip`（官方帮助的西班牙语检索页可见）。
- WinRAR 7.00 手册：`RAR 5.0` 归档用 AES-256-CBC，KDF 用 PBKDF2/HMAC-SHA256；ZIP 通常用 AES-256-CTR；勾选“传统 ZIP 加密”才用旧式加密；同一手册称 RAR 的 KDF 参数比 ZIP 更抗暴力破解，且 RAR 可加密文件名；口令最大 127 字符，超过截断（[A] [WinRAR 7.00nl manual §Versleuteling](https://www.winrar.be/manual/helparcencryption.html)，访问 2026-12-26；荷兰语地区官网手册）。
- RAR5 官方技术说明：归档加密头与文件加密记录的 `KDF count` 是 **PBKDF2 迭代数的以 2 为底对数**，salt 16 byte，IV 16 byte；加密版本 0 为 AES-256；文件哈希记录可为 BLAKE2sp；tweaked checksum 标志存在；错误口令与数据损坏可用 64-bit 校验值区分（[A] [rarlab technote](https://www.rarlab.com/technote.htm)）。
- RAR5 默认 `2^15 = 32768` 次 PBKDF2：技术说明只写“KDF count 字段”，默认值来自 Elcomsoft 2026-07 博文与 Rust 实现的注释（[B] [Elcomsoft](https://blog.elcomsoft.com/2026/07/the-rar-mystery-breaking-rar4-and-rar5-encryption/)）。**NIST/规范级证据未取得**；不应把“32,768 次”写成官方固定常数——读取端应处理任意被允许的 KDF count，并设上限。
- 7z：官方页面只称 SHA-256-based derivation、大迭代数（[A] [7z Format](https://www.7-zip.org/7z.html)）。具体实现可在官方源码 `CPP/7zip/Crypto/7zAes.cpp` 核对：编码器 `_key.NumCyclesPower = 19`；解码 `k_NumCyclesPower_Supported_MAX = 24`；`NumCyclesPower == 0x3F` 时直接拷贝 salt+password 为 key（不迭代）；加密器是 `CAesCbcEncoder`（**CBC，无 HMAC**）（[A] [7zAes.cpp main](https://raw.githubusercontent.com/ip7z/7zip/main/CPP/7zip/Crypto/7zAes.cpp)，访问 2026-12-26；仓库 `ip7z/7zip` 当前 main；版本对应 26.06 下载页）。**安全策略应拒绝 0x3F 以及过低迭代数的 7z**；对高迭代数做上限／超时（2^24 已可能造成明显 CPU 消耗）。
- WinZip AES 规范：文档版本 1.04，最后修改 2009-01-30；AE-1 是 WinZip 9.0 Beta 1（2003-05），AE-2 是 Beta 3（2004-01）；AE-2 与 AE-1 的**唯一**格式差别是 CRC 字段为 0 还是保存 CRC（vendor version 0x0001/0x0002）；压缩方法 99；AES extra field 0x9901；AES-256 salt 16 byte；2-byte 验证值；PBKDF2-HMAC-SHA1 1000 次；HMAC-SHA1 截断到 80-bit；CTR 模式；加密仅作用于压缩后文件内容（[A] [WinZip AES Encryption Information](https://www.winzip.com/en/support/aes-encryption/)，访问 2026-12-26）。
- WinZip 同一规范还说明：2-byte 验证值只有 1/65536 的误匹配概率，**不能当认证**；HMAC-SHA1 只有 160-bit 输出，对 192/256-bit AES，规范自己承认密钥搜索空间“不能保证超过 160 bits”；WinZip 11 起对多数文件改用 AE-1（存 CRC），对 <20 byte 文件等仍用 AE-2。因此**读取端必须同时支持 AE-1 与 AE-2**；写出端固定 AE-2。

### 1.2 “WinRAR 支持 ZIP”不等于“支持 AES ZIP”——以及仍未核实的事

- 说“WinRAR 支持 ZIP”不提供任何加密结论；必须区分 ZIP 明文、ZipCrypto、WinZip AES-128/192/256（AE-1/AE-2）。现代 WinRAR 官方手册明确其 ZIP 默认/推荐 AES-256，并单独提供旧式 ZIP 加密选项，所以“**WinRAR 7.x 可创建也可解压 AES-256 ZIP**”有官方文档依据。测试时必须确认：我们的 AE-2 文件能被目标 WinRAR 版本直接解出；WinRAR 自己生成的 AES ZIP（可能是 AE-1/AE-2）能被我们的读取端处理。
- “WinRAR 支持 7z”有官方列表依据；但**没有**在本环境核实每一种 7z AES／`-mhe=on`／LZMA2／多卷组合在具体 WinRAR 版本下的实际行为，也没有核实 WinRAR 对 7z 的 KDF count 上限。**发布前必须在目标 WinRAR 版本做 KAT**（建议至少 7.13+，见下）；报告不得写成“已在 WinRAR 实测”。
- 2025 年 WinRAR CVE-2025-8088 是路径穿越／ADS 漏洞，影响 Windows 版 7.12 及以前，官方修复于 7.13；CERT-IN 公告给出修复建议为升级到 7.13 或更高（[B] [CERT-IN CIVN-2025-0171](https://cert-in.org.in/s2cMainServlet?VLCODE=CIVN-2025-0171&pageid=PUBVLNOTES01)、[B] [NVD CVE-2025-8088](https://nvd.nist.gov/vuln/detail/CVE-2025-8088)）。这是“不要依赖用户旧版 WinRAR 作为可信解压器”的直接理由。
- WinRAR 是 40 天试用／付费软件；EULA 允许原样分发完整试用安装包，但**未经书面许可不得把试用版放进其他软件包**，也不得反编译／重建 RAR 压缩算法（[A] [RARLAB EULA](https://www.rarlab.com/license.htm)）。所以 CTZIP 不能“内置一个 WinRAR 便携版”。
- RAR 的创建：RARLAB EULA 第 6(b) 条说明，持证者用 WinRAR 创建并分发 RAR 无需额外版税；但**算法不公开**，`unRAR` 源码只许处理 RAR 包，不得用来重建 RAR 压缩器（[A] [7-Zip license 的 unRAR restriction](https://www.7-zip.org/license.txt)、[A] [RARLAB EULA](https://www.rarlab.com/license.htm)）。因此 Go 生态里没有合法的 RAR 写入器；任何 `.rar` 桥都必须调用持证的 WinRAR/RAR CLI，不可部署、不可再分发，**不适合作为 CTZIP 的导出桥**。

---

## 2. 便携桥容器选型建议

### 2.1 首选与后备

| 维度 | **首选：AES-256 ZIP / WinZip AE-2** | **后备：7z AES-256 + `-mhe=on`** |
|---|---|---|
| WinRAR 支持 | 官方支持创建与解压 AES-256 ZIP（手册）；需用目标版本验证我们的 AE-2 文件 | 官方支持解压 7z；不能创建；加密头 7z 必须实测 |
| 加密强度／KDF | AES-256-CTR；PBKDF2-HMAC-SHA1 1000 次（**弱**） | AES-256-CBC；迭代 SHA-256，默认 2^19（**对弱口令明显更强**） |
| 完整性 | **每文件 HMAC-SHA1-80**，Encrypt-then-MAC（仍只有 80-bit） | **无 MAC，只有 CRC32**；CBC 可延展，不能称强认证 |
| 文件名／头加密 | 不支持；文件名、目录结构、大小明文 | 支持 `-mhe=on`，名字/头全部加密 |
| Go 读取 | `archive/zip`（明文）；AES 需第三方 fork | `bodgit/sevenzip` v1.6.5，纯 Go，支持密码/加密头/BCJ/LZMA2 |
| Go 写入 | 标准库明文；AES 需固定 fork（`yeka/zip` 等，低维护） | **没有成熟加密写入库**；`go-filesystems/sevenzip` 无加密；必须外部 `7zz` |
| 实现复杂度 | 低：ZIP 独立成员、随机访问、单一算法面小；流式写出天然 | 高：solid 流、coder graph、需要外部二进制；纯 Go 写入需自研/审计 |
| 许可证 | Go 库为 MIT/BSD；外部 `7zz` 为 LGPL + unRAR 限制；ZIP 本身无专有许可 | 同左，但实际生成几乎必然依赖 `7zz` |
| UOS 可部署性 | 纯 Go 可读写，最稳；UOS 自带 p7zip 是否支持 AES ZIP 需核实 | 官方 7-Zip Linux 仅 x86-64/x86/arm64/arm；UOS 的 p7zip 16.02 太旧；loong/mips/sw64 无官方 7zz；通常要纯 Go 读取，写入无解 |
| 流式能力 | 写：每成员顺序 Deflate/Store + AES-CTR + HMAC，边压边写；读：需要中央目录，单文件顺序读 | 读：支持顺序，但 solid 会强制解前面内容；写：外部 `7zz`，需可 seek 的临时文件 |
| 头／名字泄露风险 | 文件名和结构暴露给被动观察者；在 `.ctkey` manifest 里可补认证，但不能把名字藏起来 | 名字隐藏，但**无 MAC**；认证锚点仍需在 `.ctkey` |

**为什么仍选 ZIP 作为首选：** 本设计若规定“桥口令是每次导出新生成的 256-bit CSPRNG，并由 A2-S `.ctkey` 保护”，那么 PBKDF2×1000 的弱点对离线口令猜测几乎不再起作用：攻击者面对的是 2^256 量级的口令空间，而不是弱人类口令的字典。此时两种格式的差距主要落在**认证**与**实现生态**：ZIP 有真正的每文件 MAC（虽只有 80-bit），7z 没有；ZIP 的 Go 读/写路径和 UOS 纯 Go 部署也比加密 7z 现实。**7z 的强 KDF 只有在“人类可记口令”场景才是决定性的，而本方案应禁止桥使用人类口令。** 如果产品决定放宽为人类口令或必须隐藏文件名，那么首选要改为 7z（或更好：直接使用 `.ctar`，而不是便携桥）。

**明确排除：**
- ZipCrypto／WinRAR “传统 ZIP 加密”：再方便也不用；只能在读取历史 ZIP 时识别为“不支持／不安全”，不得生成。
- RAR4 / RAR 3.x 旧加密：只用历史读取，不生成；RAR5 也不作为本项目导出格式（创建许可、没有 Go 写入器）。
- 明文 ZIP、无密码 7z、把 `.zip/.7z` 改名为 `.ctar`、或把 `.ctar` 改名为 `.zip` 企图让 WinRAR 打开：都禁止。
- 7z AES 若由我们“自己写一个”来补缺：本阶段不做，不重复 invent；外部 `7zz` 足够。

### 2.2 便携副本安全模型（必须向用户明示）

1. **它是主动降级副本。** 主路径 `.ctar` 有 A2-S：X-Wing 收件人、每归档随机 AK、XChaCha20-Poly1305、逐记录认证与链尾检查。桥文件一旦生成，安全性只剩“标准格式口令”这一层：AES ZIP 为 80-bit HMAC + 无文件名加密；7z 为 CBC + CRC32。标准工具不会校验接收者是不是目标人，不会校验 manifest，也不会拒绝被替换的归档。
2. **`.ctkey` 是认证锚点，不是第二层压缩加密。** 推荐每个桥生成独立随机 32 字节口令（64 个十六进制字符；ASCII 避免 WinRAR/编码歧义；WinRAR 口令上限 127 字符），把“口令 + 容器类型 + 每文件 SHA-256/size/name + 整包 digest + 版本”作为 A2-S opaque 载荷写进 `.ctkey`，只发给与 `.ctar` 相同的授权收件人。`.ctkey` 需要现有 `A2Open`/Vault 打开，属于 A2-S，不是新 suite，也不是标准 ZIP/7z 的“密钥文件”。未拿到 `.ctkey` 的人即使拿到桥文件也无口令。
3. **桥文件与 `.ctkey` 分开传输／保存。** `.ctkey` 是机密（等价于桥口令），应按 Vault/密钥材料级别保护；桥文件本身是密文，但含文件名等明文元数据。不要把两者打包成同一个明文邮件附件，否则只是把钥匙和锁一起发；应走原有 A2-S 通道或另一个可信通道。
4. **一次性、可重导出、不可撤回。** 每次导出新口令、新归档、新 salt；不复用口令、不把 Vault 口令或 AK 直接用作桥口令。删除原件不等于收回已发出的桥；无法远程擦除，应提示用户。没有任何前向保密／撤销机制（A2-S 本身也没有归档前向保密）。
5. **WinRAR 用户的路径不受我们控制。** 若用户直接用 WinRAR 打开桥文件，我们的路径校验、限额、manifest 校验全部不生效；WinRAR 的 CVE 历史（CVE-2025-8088）是现实威胁。产品只能建议用户用已更新的 WinRAR（≥7.13，最好最新），先验证 `.ctkey` 里的整包 digest / manifest，再把桥文件当作不可信输入处理；**不要自动把 WinRAR 集成进解包路径，也不要承诺“WinRAR 解出的就是安全的”**。
6. **工作流建议（不涉及具体 UI 承诺；命名与已定稿的 CTZIP 设计对齐）：** 桥文件用 `<name>.portable.zip`（后备 `<name>.portable.7z`），口令/清单封装用 `<name>.ctkey`；接收者用 cantong 打开 `.ctkey`，看到“这是便携桥”时，要么让 cantong 安全导入（走我们的限额/路径校验/manifest 校验），要么显式选择“由 WinRAR 手动解压”并由 cantong 在校验目录后核对 manifest。不要把口令默认打印到日志或命令行；不要在 `argv` 里传口令。

### 2.3 建议的扩展名与命名

- **桥文件**：`<name>.portable.zip`（首选）／`<name>.portable.7z`（仅显式后备）。`portable` 是便携桥标记，后缀仍是真实 `.zip`/`.7z`，WinRAR 双击可识别；不要把桥命名为 `.ctar`。
- **密钥／清单封装**：`<name>.ctkey`，内容是 A2-S（`ARGSEAL3`，suite 4，opaque）；不要叫 `.json`、`.txt` 或 `.zip`。它是约定扩展名，**magic 仍是 `ARGSEAL3`**。
- **安全归档**：`.ctar`。现状（[PROTOTYPE.md](../PROTOTYPE.md)）是 `ARGSEAL3` + A2-S + CTP1；未来 v4 草案是 `CANTONG4`。两者共用 `.ctar` 由内部 magic 区分，见 §5.4。

---

## 3. Go 生态可行性与最小后端

### 3.1 库／后端清单（访问 2026-12-26，均以 pkg.go.dev 页面为准）

| 库或工具 | 版本／日期 | 许可 | 读／写 | 能力与成熟度／限制 |
|---|---|---|---|---|
| Go `archive/zip` | Go 1.25/1.27 工具链 | BSD-3-Clause（Go） | 读／写 | ZIP64、Store/Deflate；**不读/写加密 ZIP**；纯 Go；成熟 |
| Go `archive/tar` | 同上 | BSD-3-Clause | 读／写 | PAX/USTAR/稀疏/链接语义需调用方过滤；不是“安全解包器”；纯 Go；成熟 |
| `github.com/alexmullins/zip` | 伪版本 `v0.0.0-20180717182244-4affb64b04d0`，2018-07-17 | MIT | 读／写 | WinZip AES（128/192/256）；README 自称 Alpha、测试不足、无 go.mod、无 tag；`DeferAuth` 可延迟认证 → **绝不能开启**；不宜直接依赖，需 fork/审计 |
| `github.com/yeka/zip` | 伪版本 `v0.0.0-20231116150916-03d6312748a9`，2023-11-16 | MIT | 读／写 | 同源 fork，增加 ZipCrypto（README 自己警告不安全）；126 个 importer；仍无 tag/go.mod，维护弱；可作候选但必须 pin+vendor+代码审查 |
| `github.com/bodgit/sevenzip` | v1.6.5，2026-07-10 | BSD-3-Clause | 只读 | 纯 Go；支持未压缩/压缩头、密码保护、`-mhe=on`；ARM/ARM64/BCJ/BCJ2/Brotli/Bzip2/Copy/Deflate/Delta/LZ4/LZMA/LZMA2/PPC/PPMd/SPARC/Zstd；校验 CRC；**错误口令与损坏不可靠区分**（CBC，README 明说）；调用方必须加大小/字典/超时限额 |
| `github.com/nwaples/rardecode/v2` | v2.4.6，2026-11-04 | BSD-2-Clause | 只读 | 纯 Go RAR4/5；支持密码、加密头、口令提示、`MaxDictionarySize`（默认 4 GiB）、`MaxReadFileSize`；solid 必须顺序读；104 modules；RAR 读取许可风险较 unrar 小（独立实现，仍建议法务确认） |
| `github.com/go-filesystems/sevenzip` | v0.4.0，2026-12-13 | BSD-3-Clause | 只写 | 纯 Go，新库（2026-09 才首版，importer 极少）；Store/LZMA2；**无 solid**；**文档中没有加密选项**；不能用于 AES 7z 桥；可关注，不宜作为产品依赖 |
| 外部 `7zz`/`7z` | 官方 7-Zip 26.06（2026-11-06）；UOS 索引 p7zip 16.02+dfsg-8 [B] | LGPL-2.1+（部分 unRAR 限制／BSD 同包） | 读／写 | 能创建/解压 AES ZIP 与 AES 7z；`-mhe=on`；不是 Go，需要子进程与许可合规 |
| 外部 `unrar`/`rar` | UOS 索引 unrar 1:7.2.3-2deepin1 [B]；RARLAB 官方 | 专有／unRAR 许可 | `unrar` 读；`rar` 读写（需许可） | 仅作为可选 RAR 读取后端；不要把 RAR 制作作为产品能力 |
| 外部 `bsdtar`（libarchive） | 未核实目标 UOS 版本 | BSD-2-Clause | 读／写 | 可作后备容器工具；AES ZIP/加密 7z 支持程度本次未核实 [U]；不要当主路径 |

### 3.2 能不能做“纯 Go、CGO-free 的统一解压”？

- **纯 Go 读 ZIP/7z/RAR/tar 在技术上可行**：标准库（ZIP/tar）+ `bodgit/sevenzip`（7z）+ `rardecode/v2`（RAR）即可覆盖，AES ZIP 再加一个固定 fork。全部 `CGO_ENABLED=0`。
- **但这不等于“一个安全解压器”**：四个解析器、四种路径语义、四种链接语义、四种加密/口令错误语义；必须统一到自己的适配层与落盘层（只读元数据 → 自有策略检查 → 私有 staging → O_EXCL 写普通文件 → manifest/限额复核 → 提交）。**不要调用各库自带的“extract to disk”便利函数**；它们不理解 CTZIP 的限额、NFC/大小写冲突、Windows 保留名、符号链接/ADS 拒绝规则。
- **纯 Go 加密 7z 写入不可行（现有库）**；纯 Go RAR 写入不合法／不可行。AES ZIP 写入有库但低维护、需要自审。结论：**统一“读”纯 Go 可做；统一“写桥”至少 7z 需外部 `7zz`，RAR 完全不作为桥。**
- 维护建议（最小方案）：
  1. `.ctar` 核心：继续纯 Go，不新增外部进程依赖。
  2. 桥导入（建议 MVP 只做读取）：ZIP 明文 + AES（固定 `yeka/zip` 或自审 fork）、7z（`bodgit`）默认可用；RAR 作为“实验性／可选”通过 `rardecode/v2` 或外部 `unrar`，默认关闭，后续按审计结果再开放。
  3. 桥导出：默认由外部 `7zz` 生成 AES ZIP（Windows 用户通常已有 7-Zip；在设置中要求用户提供/确认 `7zz` 路径；或发行包提供经过许可审查的可选组件）。若确实要“无外部依赖导出”，仅在完成代码审查后引入固定 fork 的 Go AES ZIP 写入。7z 导出仅在提供 `7zz` 时启用。
  4. 不把 `rar`/`unrar`/`7z` 加入 `.ctar` 的自动路径；不把“支持格式多”当卖点。

### 3.3 外部 `7z`/`7zz`/`unrar`/`bsdtar` 后端审计要点

**进程与参数**
- 只用 `exec.CommandContext` 的 `argv` 形式；**永不 `sh -c`/`cmd /c`/`powershell`**；不拼字符串、不把归档内文件名作为 shell 语句。
- 可执行文件用**绝对路径**（`os.Stat` 后锁定内容 hash 或版本），不依赖经过篡改的 `PATH`；从固定目录搜索；记录版本；拒绝不满足最低安全版本的工具（见 §6）。
- 参数用 `--` 终止选项解析（7z 等支持时）；归档路径用绝对路径，避免以 `-` 开头的名字被当作开关；不要让归档内容决定命令行开关；不读 `@listfile`；不启用通配符展开（7z 的 `-spd` 可禁用通配符；或更简单：只传入绝对归档路径并自行控制成员列表）。
- **口令绝不进 `argv`**（`ps`、进程审计、崩溃转储都会看到）。查明每个后端版本的 stdin 口令通道：7-Zip 的 `-p` 无参数会提示输入（是否可在重定向 stdin 下工作需实测）；否则只能使用纯 Go 读取或专门的受控 helper。不要在环境变量里传口令（子进程可读、可能被日志记录）；不要把口令写进临时口令文件（若要写，应使用仅当前用户可读的私有目录并尽快删除，但仍是妥协）。**在任何情况下都不要自动把 `.ctkey` 中的口令交给 WinRAR 的命令行。**
- 环境：最小化环境变量，固定 `LC_ALL=C`/`-scsUTF-8` 等以确保解析；固定工作目录到本任务私有目录；不继承用户级 7-Zip 配置/历史；禁用 `-y`/`-aoa` 等自动覆盖开关（保持“不覆盖”）。
- 网络：后端不应联网；在隔离的作业对象/受限账户/容器（可用时）内运行；Windows 可用 Job Object 限制内存与进程数，Linux 用 rlimit/cgroup（具体 CTZIP 实现另定）。

**路径与链接**
- 先 `7z l -slt` / `unrar lt` / `bsdtar -tv` 列表，解析结构化字段；拒绝绝对路径、`..`、盘符、UNC、NUL/控制字符、`:`（ADS）、空段、`.`、Windows 保留设备名、大小写/NFC 碰撞、路径超长、重复名；仅接受普通文件和目录；**拒绝符号链接、硬链接、junction、设备、FIFO、xattr/ACL 修复**。外部工具即使能解，也不要给它解链接的机会。
- 外部提取必须先落到**私有、空、临时 staging**（与最终目标同卷，便于最终 no-replace rename）；不直接在最终输出目录解；不跟随任何已存在的链接；解包后再次 lstat/遍历拒绝链接和异常文件；输出目录 0700、文件 0600。
- 注意“列表看到的名字”和“实际提取使用的头”可能不同（7z/rar 多卷、ZIP local vs central、quick-open 缓存）；只用同一后端/同一路径策略并做前后一致性校验。对高价值导入，优先纯 Go 库逐条读取；外部工具只当兜底。

**退出码与成功判定**
- 7z 文档化退出码：0 无错；1 警告（非致命，例如部分文件未压缩）；2 致命；7 命令行错误；8 内存不足；255 用户中断（[B] p7zip 16.02 手册 [exit codes](https://sources.debian.org/src/p7zip/16.02%2bdfsg-8/DOC/MANUAL/cmdline/exit_codes.htm)；[B] [Ubuntu 7z(1)](https://manpages.ubuntu.com/manpages/focal/man1/7z.1.html)）。**只有 0 可继续；1 也必须视为失败（输出可能不完整）**；其余映射为格式／资源／内部错误。
- unrar/rar 文档化退出码（WinRAR 帮助）：0 成功；1 警告；2 致命；3 CRC 错误；4 锁定；5 写错误；6 打开错误；7 命令行错误；8 内存不足；9 创建文件错误；10 无文件；11 口令错误（[A] [WinRAR 官方退出码页](https://winrar.es/soporte/manual/HELPExitCodes)，西班牙语站；访问 2026-12-26）。同样：**非 0 全部失败**，0 也不能单独作为成功依据。
- 成功必须由我们自己的证据链确认：全部预期成员存在、类型正确、实际写入字节数在限额内、manifest/SHA-256（若有）逐项匹配、无多余文件、无截断；不能只看退出码。
- 超时、取消、进程被杀 → 视为失败；清理 staging；不要基于部分输出“修补”。

**临时目录、限额与资源**
- 每个任务 `MkdirTemp` 生成随机私有目录（0700/DACL），不在源树内、不与其他任务共享；任务结束（成功或失败）都清理；失败时不留半成品最终目录。最终提交用 no-replace rename（沿用原型 `RenameNoReplace`）。
- 限额：压缩包字节数、解包后单文件字节、总字节、成员数、路径长度/深度、压缩比、解压字典大小、线程数、CPU 时间、挂钟时间、子进程 RSS/虚拟内存、磁盘配额、打开文件数。**声明值只用于预筛，必须按实际读取累计**（7z solid 流会先解出大量数据才到目标文件）；对超限立即杀子进程。
- 7z/7zz 自身的内存参数（如解压字典）要限制；不能信任归档声明的超大字典。`rardecode` 用 `MaxDictionarySize` 设小上限（默认 4 GiB 太大）；`bodgit/sevenzip` 没有“安全限额开关”，必须在适配层计数并限制并发、字典/流大小（具体 API 须在实现前复核）。
- 7z 的 `NumCyclesPower=0x3F`（不迭代）和过低值应拒绝（导入策略建议只接受 19..24 或按用户配置的下限）；RAR5 的 KDF count 也要有上限（RARLAB 说具体阈值随版本）。错误口令尝试次数限速；不要自动暴力猜口令。
- 嵌套压缩：**默认绝不自动递归解压**。提取出的 `.zip/.7z/.rar` 只作为普通文件；若未来提供“递归展开”，必须显式开关、深度上限（如 1）、累计限额、嵌套总字节预算，并且仍走同一安全落盘路径。

**日志与隐私**
- 不记录口令、明文文件名（如可避免）、成员内容；错误日志仅本地；不要把 7z 的进度输出直接暴露给终端注入（控制字符转义）。不要自动打开或执行提取出的文件。

---

## 4. AES ZIP／7z 与 Cantong-S 的关系

### 4.1 事实核对

| 说法 | 结论 | 依据 |
|---|---|---|
| “AES ZIP AE-2：PBKDF2-HMAC-SHA1 1000 次” | **核实为真**（WinZip AES 规范，v1.04，2009-01-30；迭代数 1000；PRF 为 HMAC-SHA1） | [A] WinZip AES Encryption Information |
| “80-bit 认证标签” | **核实为真**：HMAC-SHA1 截断到 80 bit，覆盖压缩后的密文（Encrypt-then-MAC）；每文件一个 | 同上 |
| “AES-256 ZIP 用 AES-CTR” | **核实为真**（WinZip 规范；WinRAR 手册亦说 ZIP 通常 AES-256-CTR） | [A] 同上；[A] WinRAR 7.00 手册 |
| “AE-2 的 CRC 为 0，AE-1 保存 CRC；其余相同” | **核实为真**（vendor version 0x0001/0x0002） | [A] 同上 |
| “7z AES-256 是 AES-CBC + SHA-256 迭代 KDF” | **核实为真**（官方源码 `CAesCbcEncoder`；SHA-256 迭代） | [A] 7zAes.cpp |
| “7z KDF 默认 2^19 次” | **核实为真**（7-Zip 当前 main 源码 `_key.NumCyclesPower = 19`；解码支持到 24；第三方文档同样给出 524,288 次） | [A] 7zAes.cpp；[B] zesven docs |
| “7z 有强完整性” | **假／不准确**：7z AES 没有 MAC/HMAC；完整性字段是 CRC32（文件头内，可能受加密头保护）；存在无迭代的 0x3F 特例 | [A] 7zAes.cpp；[B] bodgit README（错误口令与损坏不可靠区分） |
| “7z 可加密文件名” | **真**：`-mhe=on` 加密头；不开时名字/大小可见 | [A] 7-Zip CLI 文档/源码；[B] bodgit README |
| “WinRAR 支持 AES ZIP” | **官方文档支持**（可创建、可解压）；具体产出文件是否兼容需 KAT | [A] WinRAR 7.00 手册 |
| “WinRAR 支持 7z” | **官方支持解压**；不能创建；具体加密组合需 KAT | [A] WinRAR 支持格式；[A] 7z 官方页列出 WinRAR 为支持 7z 的应用 |
| “WinRAR 7z 能解所有加密头” | **未核实**（本环境无 WinRAR 实测） | [U] 发布前 KAT |

补充：WinZip 规范自身说明 HMAC-SHA1 的 160-bit 输出意味着 192/256-bit AES 下密钥搜索空间“不能保证超过 160 bit”；而认证标签只有 80-bit。也就是说，**即使桥口令是 256-bit 随机，AE-2 的认证安全上界也只有 80-bit，密钥搜索上界约 160-bit，达不到 A2-S 的 128-bit 认证目标**。

### 4.2 高熵随机 256-bit 口令改变了什么、没改变什么

- **改变：** 弱 KDF 只影响“猜测口令所需的离线成本”。若桥口令是 256-bit 均匀随机（32 字节 CSPRNG），攻击者不能做字典/暴力枚举；PBKDF2 只迭代 1000 次也不再是实际攻击入口。同理，7z 的 2^19 相比 ZIP 的优势在这个场景下基本无意义。**不要把口令取成人类可记忆的短句、Vault 口令、项目名、日期或 AK 的弱派生。**
- **没改变：**
  - AES ZIP 的 2-byte 验证值不能当认证（1/65536 假匹配）；它只用于尽早拒绝错误口令。最终判断依赖 HMAC-SHA1-80。
  - AE-2 只有 80-bit 认证标签；攻击者伪造单个文件（或做针对性修改）的成功概率约 2^-80，且这是**每档／每尝试**的量级；如有多文件，要按文件数计算成功概率上界。与 A2-S 的 XChaCha20-Poly1305 128-bit 标签相比，安全余量明显下降。
  - 7z 没有 MAC。CBC 密文的可延展性 + 只靠 CRC32（即使 CRC 在加密头内）不等于认证；对于恶意发送者/主动攻击者不能宣称防篡改。错误口令与数据损坏在 7z 中不可靠区分（特别是 Store/未压缩模式，`bodgit` README 明说）。
  - ZIP AES **不加密文件名、目录结构、大小**；7z 不开 `-mhe` 也一样；开了 `-mhe` 只是隐藏，不是防篡改（无 MAC）。这两种容器都没有收件人绑定、发送者认证、前向保密或抗整档回滚。
  - `.ctkey` 被打开后，明文口令就在内存中；若用户终端/内存被攻破，或用户把口令复制到不安全位置，桥的保护随即失效。不要打印到日志、shell 历史、`argv`。
  - 标准工具不会验证“manifest”：**认证必须发生在 `.ctkey` 的 A2-S 层**，否则只是自证。

### 4.3 “额外内嵌 manifest”到底有没有用？

- **放在标准容器内部（明文或加密载荷里）的 manifest：** 对 WinRAR 用户只是“说明文件/自检清单”；对攻击者来说，能改归档就可能同时改 manifest（7z 无 MAC；ZIP 的 HMAC 也只覆盖各自文件内容，不覆盖我们自定义的语义）。而且 WinRAR 用户不会自动校验它。**不能把它当认证。** 放在 AES ZIP 的加密成员内部（如 `MANIFEST.txt`）至少让被动攻击者看不到；但在授权接收者或因口令泄露后有写权限的攻击者面前，仍不是可信锚点。
- **放在 `.ctkey`（A2-S opaque 载荷）内的 manifest：** 由 A2-S 的 XChaCha20-Poly1305 认证；可包含：协议版本、容器类型、随机桥口令、每成员 canonical path（UTF-8/规则同 CTP1 tar）、size、SHA-256、整包 SHA-256、总字节数、生成时间、导出 ID。接收者用 A2Open 验证后，再解桥文件；对解出的每个文件重算 SHA-256、核对名称/大小/集合完全一致；不一致则在 staging 阶段失败、不提交。**这才是端到端认证。** 即使 7z/ZIP 的格式级 MAC 很弱，攻击者若无法篡改经 A2-S 认证的 manifest，也无法让被接受的目录内容偏离。但这只约束“用 CTZIP 导入并核对”的路径；WinRAR 用户手动解压时没有这层保护，需明确提示（可让 cantong 在解出后替用户核对）。
- **整包 digest 的局限：** 整包 SHA-256 直接绑定桥文件的精确字节，最严格；但用户用 WinRAR 重新保存、重压缩或修改后就会不匹配。因此 manifest 应至少包含“每成员哈希”作为规范内容；整包哈希可用于快速拒绝被替换的原文件。
- **不能把 `.ctkey` 做成标准容器能识别的“加密密钥附件”。** WinRAR/7-Zip 不支持 X25519/ML-KEM/X-Wing，也不认识我们的 AEAD；`.ctkey` 只能由 cantong/argoseal 解开，再由用户或我们的导出流程把口令用于标准工具。任何“让 WinRAR 自动读取 `.ctkey`”的设计都是不现实的。

---

## 5. 统一解包安全性

### 5.1 自动识别：magic、优先级、不可回退

- **原则：** 扩展名只用于 UI 提示与用户意图；分派依据是固定偏移的 magic + 结构化检查。**任何解析器失败后都不得换另一个解析器重试**（防止利用“第一层失败→第二层解析”扩大攻击面）。
- **待识别的前缀（offset 0，除非注明）：**
  - `ARGSEAL3` → A2-S/A2 系列；按 A2Inspect 检查 version/suite/payload_kind；对 `.ctar` 还要求 suite 4/kind 1，并在解密后的 opaque 里严格检查 CTP1 `CTP1`。
  - `CANTONG4` → 未来 v4（草案，未实现）；当前必须拒绝。
  - 7z：`37 7A BC AF 27 1C` → 7z reader；仅允许 offset 0 的正规 7z（拒绝带任意前缀的 SFX，除非用户显式选择“允许自解压”并走受限路径）。
  - ZIP：`50 4B 03 04`（有本地文件头）、空包 `50 4B 05 06`、分卷 `50 4B 07 08`；自动模式只接受从 offset 0 开始的普通 ZIP，**不接受带前置 stub 的 SFX ZIP**（ZIP 规范允许前置数据，这正是 polyglot 的入口）。
  - RAR5：`52 61 72 21 1A 07 01 00`；RAR4：`52 61 72 21 1A 07 00`。官方技术说明允许 SFX 前缀（最大 1 MB），自动模式同样不做偏移搜索。
  - 裸 `tar` 没有 offset 0 的 magic；`ustar` 在 offset 257。可放在 `gzip`（`1F 8B`）、`xz`（`FD 37 7A 58 5A 00`）、`bzip2`（`42 5A 68`）、zstd（`28 B5 2F FD`）之后；这些解压后仍须由 tar 解析器校验，不能仅凭扩展名。**裸 tar 在自动模式里只能作为显式 `--format tar` 或扩展名+结构双重确认后的候选，不能仅靠 `ustar` 猜。**
- **顺序：** 先读固定前缀（如 512 字节），按“**更具体、更受约束的格式优先**”的表匹配。例如：以 7z magic 开头的文件，绝不再按 ZIP（前置数据合法）尝试；ZIP 文件中若夹带 7z 数据，不会被自动当成 7z。多个格式同时成立时（polyglot），只认声明/匹配到的第一格式，并且**不跟随其中的其他格式**。
- **`.ctar` 共享扩展名：** 当前原型和未来 v4 都把 `.ctar` 当应用约定，安全边界是 magic（设计稿 §3.1：识别必须看魔数/结构化解析）。可行性结论：**可以继续共用扩展名**，但须满足：
  1. 读取入口先读前 8 字节；`ARGSEAL3` 走 A2；`CANTONG4` 走 v4；其他一律按“不是 .ctar”拒绝，不尝试 ZIP/7z。
  2. A2 路径继续检查 `version=3/suite=4/payload_kind=1/transform=0`；A2-X suite 5 不会因为同一个扩展名而被误送进稳定解包。
  3. 不对 `.ctar` 使用“先试 7z，失败再试 ZIP，再失败再试 tar”之类的回退。
  4. UI/CLI 的 `inspect` 应显示实际格式与版本；如果未来用户研究显示混淆率不可接受，可让 v4 另用扩展名（如 `.ctar4`），但这只是可用性改进，**不改变安全边界**；不要为兼容旧 `.ctar` 而重新解释已有 magic。
- **`.ctkey` 与 `.ctar`：** `.ctkey` 是 A2-S opaque 的特殊应用载荷（内部可以是 JSON/清单），不是 `ARGSEAL3` 的另一种 suite。应通过一个显式 CLI 动作（如 `bridge open/check`）或 A2 的 payload 约定处理；通用 `unpack` 不应把 `.ctkey` 当 tar 解，也不应把 `.ctar` 当 `.ctkey`。扩展名混淆风险用 magic+动作约束规避，不靠文件名。

### 5.2 多格式 / polyglot 的具体识别策略

- 攻击例：文件以 7z 签名开头，同时后半部分又是 ZIP（或 ZIP SFX）；两个解析器都能找到“合法”结构。**策略不是“找哪个能开”，而是“由首个受约束的 magic 唯一决定格式，之后一切失败都是失败”。** 自动模式拒绝任何需要“向后搜索签名”的容器（SFX/多卷拼接/自解压 PE+归档）。
- ZIP 中 local header 与 central directory 的 name、size、CRC 可能不一致 → 以 central directory 为目录来源，再打开每个 local header 校验一致性；冲突直接拒绝（不要选“更友善”的那个）。同一归档中重复名称、目录项/文件项冲突、Unicode path extra 与普通 name 冲突 → 拒绝。
- 同一个归档里的不同成员不能声明不同加密方式：桥导入要求**所有普通文件都是 AES-256（或明确接受的 AE-1）**，全部同一口令；出现明文成员、ZipCrypto 成员、混合方法 → 拒绝（规范允许混合，但我们不接受桥以外的形态）。7z 同样要求所有文件加密且加密头开启（如果这是我们声明的 profile）。
- 文件类型不得通过内容嗅探重新解释；提取出的二进制不会被执行/自动打开；不根据提取出的文件名再递归解包。
- 保留“未知格式不处理”与“损坏文件明确报格式错”的区别；不要把解析失败翻译成“可能只是压缩”，从而尝试别的后端。

### 5.3 路径、炸弹、链接、加密头解析

- **路径：** 继承 [PROTOTYPE.md](../PROTOTYPE.md) §5.2 与设计稿 §6.3 的严格规则：只接受相对于 staging 的规范 UTF-8；拒绝绝对路径、`..`、`.`、空段、反斜杠、NUL/控制字符、`:`、`<>"|?*`、以空格/点结尾、Windows 保留设备名、NFC/大小写折叠碰撞、文件/目录冲突、超长名称；只创建普通文件和目录；不恢复 setuid/ACL/xattr；不跟随任何已有链接。
- **ZIP 额外向量：** Unix mode 中的 S_IFLNK、Windows reparse 属性、ADS（`:` 或 0x7075/0x000d extra 的 NTFS 流）、`..\` 反斜杠路径、绝对盘符、Unicode path extra 与本地名冲突、ZIP 注释/HTML 中的脚本；不可信的解压器绝不能“修复”名字或覆盖。
- **链接／特殊类型：** 符号链接、硬链接、junction、设备、FIFO、socket 一律拒绝，不是“跳过即可”——桥 profile 应直接失败。7z 的 symlink 属性、RAR 的 redirection record（Unix symlink / Windows symlink / junction / hard link / file copy）都要在解析层识别并拒绝。
- **炸弹：** 单文件解压后大小、总大小、成员数、路径深度、压缩比、CPU/时间、字典内存、线程数、磁盘配额；声明大小只做预筛，边读边累计；ZIP 的压缩方法只允许 Store/Deflate（具体 profile 要冻结，Deflate64/BZip2/LZMA 等未知方法拒绝）；7z 只允许 profile 中列出的 LZMA2/Store（不启用 BCJ/BCJ2/PPMd 等，除非后续证据需要）；拒绝多卷、跨卷、拼接；7z solid 流会让“先解出前面所有内容”成为必要成本，限额按流而非只按文件计。
- **加密头解析：** 结构检查（magic、版本、长度、字段范围/KDF 参数）必须在 KDF 和分配大内存之前完成；KDF 参数上限：7z 只接受 19..24（拒绝 0x3F 与过低值，视策略也可接受更低但必须风险声明）；RAR 对过大 KDF count 由实现设阈值；ZIP AES 固定 1000 次。错误密码不能作为“格式损坏”自动重试其他解析器。KDF 之前的头部长度、salt/IV 长度要严格限制，不做无界分配。
- **错误语义：** “不支持/未知算法”“认证失败”“格式损坏”“资源上限”“策略拒绝（路径/链接）”“I/O 失败”要分开；沿用原型 0/2/3/4/5/6/7/8 的错误分类更便于测试（桥导入的新 CLI 也应对应映射）。认证错误优先于下游解析症状（原型 F-01 的教训）。

### 5.4 `.ctar` 共用扩展名的混淆风险与规避

- **风险：** 用户或第三方工具可能把 `.ctar` 当 tar 直接 `tar xf`（失败或误解）；也可能把未来的 v4 `.ctar` 交给仍只认 A2 的旧版 cantong（应按 magic/version 给“需要更新版本”而不是泛泛“格式错误”）；或者把 `.ctar` 改成 `.zip` 期望 WinRAR 打开（永远不应该支持）。共用扩展名的另一个风险是**同一扩展名下两种 magic 都进入旧的宽松解析器**。
- **规避（必须）：** ① 所有入口在分配/解密前检查 magic；② 版本化错误信息；③ 测试里加入“A2-S 扩展名伪装成 CANTONG4”“CANTONG4 名字的 A2 文件”“`.ctar` 内含 ZIP”等负向用例；④ 不提供“按扩展名猜类型后自动解压”的 API；⑤ `inspect` 明确报告 `format`、`version`、`payload_kind`、`authenticated:false`；⑥ 未来 v4 若换扩展名，保留旧扩展名仍按 magic 识别，不能让旧 `.ctar` 静默降级；⑦ 文档持续把 `.ctar` 描述为“Cantong 应用容器”，不是“tar”。
- **`.ctkey`** 也要有独立 magic（它本身就是 ARGSEAL3，但内部 opaque 载荷应以如 `CTKEY1` 前缀自识别），避免把普通 A2-S 文件当 `.ctkey` 解析口令；解析失败不打印原始字节。

---

## 6. UOS / Windows 可部署性

### 6.1 UOS 软件包（证据级别需注意）

- **官方 7-Zip 26.06 的 Linux 二进制**只提供 x86-64、x86、arm64、arm 四个架构（[A] [7-Zip Download](https://www.7-zip.org/download.html)，2026-11-06）；**没有 LoongArch、MIPS64、SW64 的官方 7zz**。7-Zip 官网同时把 p7zip 称为独立开发者的命令行版本，并指向 Debian 等非官方包。
- **第三方索引（不是 UOS 官方保证）：** PkgSeek 对 `UnionTech OS Desktop V25 2500 U1 RC` amd64 ISO 索引显示：`p7zip`/`p7zip-full` 为 `16.02+dfsg-8`，`unrar` 为 `1:7.2.3-2deepin1`（[B] [p7zip](https://pkgseek.com/zh-CN/pkg/uos/V25-2500-U1-RC/installed/p7zip?source=iso)、[B] [p7zip-full](https://pkgseek.com/zh-CN/pkg/uos/V25-2500-U1-RC/installed/p7zip-full?source=iso)、[B] [unrar](https://pkgseek.com/zh-CN/pkg/uos/V25-2500-U1-RC/installed/unrar?source=iso)）。同一来源的 p7zip 版本在 UOS V25 amd64 快照中存在，**不代表其他架构/其他 UOS 版本也有，也不代表有 `7zip` 新包名、`unrar-free`、`libarchive-tools/bsdtar`**；这些都需要在目标机 `apt-cache policy`/`dpkg -l` 实测。UOS 官方文档把 7-Zip 列为桌面压缩软件替代品之一（[B] [统信 V25 兼容/替代清单 PDF](https://uniontech.com/uploads/files/2026/0420/GSITsrQiNu4kb7g31bPtUnrMipAYE3ZrUgLUnQHT.pdf)）。
- **p7zip 16.02 的安全与功能现实：** 它是 2016 年的旧分支，早于 7-Zip 25.00/25.01 对符号链接提取的 CVE-2025-11001/11002/55188 修复（[A] [7-Zip history](https://www.7-zip.org/history.txt)）；默认行为、对 `-mhe`/新算法的支持、密码提示 stdin 等均未核实。**不能因为“UOS 有 7z 命令”就认为它与官方 7-Zip 26.06 等价，更不能把它当可信解压器处理不可信归档。**
- **结论：** 纯 Go 核心（`CGO_ENABLED=0`，amd64/arm64 首发；loong64/mips64le 按设计稿 §7 条件发布；sw64 无上游 Go 端口）是 UOS 上唯一不依赖系统压缩包的路径。桥读取可用纯 Go（ZIP AES/7z/RAR 库）；**桥导出若要 7z 或要外部 AES ZIP，只能在检测到受支持版本的 `7zz` 时启用**；否则在 UOS 上只提供 `.ctar` 与（经审查的）纯 Go AES ZIP 导出，或明确“此功能需要 7-Zip 26.06+，当前不可用”。不要静默用 p7zip 16.02 顶替。
- **许可：** 7-Zip 为 LGPL-2.1+，其 RAR 解压代码带 unRAR 限制；分发二进制须附许可与源码获取方式。unrar 为专有；UOS 包里再有也不能由 CTZIP 重新分发。不要把 WinRAR 试用版打进安装包（EULA 禁止）。

### 6.2 依赖模型（建议）

```text
cantong / ct zip 核心（静态、CGO_ENABLED=0）
 ├─ .ctar 读写（A2-S + CTP1 + xz + tar）—— 纯 Go，永不调用外部进程
 ├─ bridge 读取（可选）—— 纯 Go：zip/tar 标准库 + AES fork；7z: bodgit；RAR: rardecode
 ├─ bridge 导出（可选）—— 
 │    AES ZIP：优先级 1 外部 7zz（版本/hash 固定）；优先级 2 审查后的纯 Go fork（只在通过审计后）
 │    7z：仅外部 7zz；没有则 UI 禁用
 └─ 外部后端适配器（7zz/可选 unrar/bsdtar）—— 可选、默认关闭、按需检测、子进程隔离
```

- **版本与检测：** 记录后端路径、版本、hash；只接受白名单版本；Windows 常见路径（`%ProgramFiles%\7-Zip\7z.exe`、`7zz.exe`）与 macOS/Linux `7zz`/`7z`（PATH 检测只作为提示，不直接信任）；UOS 上明确拒绝已知过旧的 p7zip 16.02 作为 AES-ZIP/7z 写入后端（或仅允许 `7z t` 等低风险操作，不支持写入）。
- **失败降级：** 后端不可用/版本不符时，不自动下载、不拼凑临时替代品；告知用户 `.ctar` 是完整功能，桥只是可选互操作。不要出现“为了能打开这个文件，请安装某某”的自动安装器。

### 6.3 Windows：WinRAR/7-Zip 集成现实边界

- **先 CLI 后 GUI 是对的。** `.ctar` 的“打开方式”关联可只写 `HKCU`（每用户），无需管理员；可注册 `Applications\cantong.exe` 的 `SupportedTypes` 让“打开方式”出现。命令行 `cantong unpack` 与 `start cantong file.ctar` 足以做首发。
- **右键菜单**（静态 verb）可通过 `HKCU\Software\Classes\SystemFileAssociations\.ctar\shell\...` 之类每用户注册实现；更丰富的级联/图标需要 `IContextMenu` COM 扩展（需注册、位数匹配、最好签名，SmartScreen 体验才可控）。这是 GUI 阶段工作，不应阻塞 CLI。
- **不要接管 `.zip/.7z/.rar` 关联。** 那些应继续归 WinRAR/7-Zip/Explorer 所有；否则用户双击便携桥时不再得到“WinRAR 可直接解”，也会破坏 WinRAR 用户预期。若需要，只添加“Open with Cantong / Verify with Cantong”的显式入口（每用户注册），不成为默认程序。`.ctkey` 可关联到 cantong（它是 A2-S 文件）；`.ctar` 关联到 cantong。
- **不要自动把桥文件交给 WinRAR 并代填口令。** WinRAR 的 GUI 口令框是用户手动输入；用 CLI `-p` 会暴露口令。自动集成也许能让体验更好，但违背“桥文件不在我们控制内”的安全模型，且 WinRAR EULA 对捆绑/再分发有严格限制。可做的是：检测 WinRAR 是否存在，给用户“用已安装的 WinRAR 打开”的按钮（不代输口令）；解出后由 cantong 用 `.ctkey` manifest 复核。
- **签名与更新：** Windows 安装器/可执行文件应代码签名（EV 或至少 OV，减少 SmartScreen 拦截）；不要依赖用户机器上的管理员权限；UOS 侧先发 tar.gz/静态二进制，再 `.deb`。
- **文件关联对 `.ctar` 混淆的影响：** Explorer 只看到一个扩展名，分不清 A2-S 原型与未来 v4；由 cantong 内部 magic 分派。若给 `.ctar` 关联了第三方工具（如 7-Zip），它们会按 tar 失败——这是不应接管 `.ctar` 的原因之一，也是为何不能把桥和 `.ctar` 混名。

---

## 7. 结论表：现在可做／需新依赖／硬限制／必须审计

| 结论 | 现在可做（文档/纯 Go 范围内） | 需新依赖（可实现但未在本报告验证） | 硬限制／法律风险 | 必须外部审计／真机验证 |
|---|---|---|---|---|
| WinRAR 角色 | 文档确认：RAR/ZIP 可创建；7z 等仅解压；AES ZIP 官方支持；RAR5 机制 | 用目标 WinRAR 版本对所有桥 profile 做 KAT | WinRAR 是试用/付费软件；不可捆绑；RAR 创建专有 | WinRAR 7.13+ KAT、AES ZIP（AE-1/AE-2）、7z `-mhe` 解压 |
| 便携桥格式 | 选 **AES ZIP AE-2**；7z 为后备；排除 ZipCrypto/RAR | ZIP AES 写入用 `yeka/zip` 或外部 `7zz`；7z 写入必须外部 `7zz`；manifest 格式待冻结 | ZIP：80-bit 标签、无文件名加密；7z：无 MAC；均无收件人绑定/前向保密 | 新 Go 适配层、AES ZIP 实现、7z 读取库、外部后端沙箱 |
| `.ctkey` | 设计上可行：A2-S opaque 载荷装口令+manifest；不是新 suite | 需要新格式/CLI 约定与测试向量 | 标准工具不能读取；`.ctkey` 泄露等于口令泄露；无撤销 | A2-S opaque 载荷的认证/回显/清理；与现有 A2 回归 |
| Go 读取 | ZIP/tar 标准库；7z `bodgit/sevenzip` v1.6.5；RAR `rardecode/v2` v2.4.6；纯 Go、CGO-free 可行 | 固定并 vendor 版本；引入 AES ZIP fork | 无“已审计”保证；RAR 错误/多卷/链接语义；7z 低迭代 KDF 特例；资源上限由我们实现 | 对第三方解析器做 security review/fuzz；对 7z AES/RAR4/RAR5 加密路径做测试 |
| Go 写入／导出 | 明文 ZIP/tar 可写；`.ctar` 现有实现 | 外部 `7zz`（LGPL + unRAR 限制）；或经审查的 AES ZIP 写入 fork | **没有 AES 7z 纯 Go 写入；RAR 写入不合法**；`go-filesystems/sevenzip` 不加密 | 外部后端许可合规；纯 Go AES ZIP fork 代码审计 |
| UOS 部署 | 纯 Go 核心 amd64/arm64 可按设计稿推进 | 可选后端检测；UOS 仓库中 p7zip 16.02/unrar 7.2.3（[B]，仅 amd64 V25 快照） | 官方 7zz 无 loong/mips/sw64；p7zip 16.02 太旧；sw64 无上游 Go；UOS 包可用性未官方核实 | UOS 各架构真机（含 amd64/arm64/loong64/mips64le）；`apt-cache` 结果；7z 临时通道 |
| 统一解包 | 可做“统一适配器 + 自有安全落盘 + 限额”；magic 固定分派；拒绝 SFX 自动扫描 | 新 CLI/API、负向测试、限额框架、子进程沙箱 | 解析器不同语义；polyglot 只能靠固定优先级与不回退；裸 tar 无 magic | 对 polyglot/zip-slip/链接/炸弹/加密头/低 KDF 做专项测试与 fuzz |
| Windows 集成 | CLI、每用户 `.ctar`/`.ctkey` 关联 | 可选 `IContextMenu` COM；安装器签名；检测 WinRAR/7-Zip | 不接管 `.zip/.7z/.rar`；不自动输口令；WinRAR 不可捆绑 | GUI 交互与 SmartScreen/签名的实际测试 |

**最终建议（最小可维护）：** 先交付 `.ctar` 纯 Go 路径与 `.ctkey` 约定；桥只做一个**明确标注为降级、可选、默认关闭**的功能：**AES-256 ZIP（AE-2）导出 + 读取（AE-1/AE-2）**，口令为每档随机 256-bit，用 A2-S `.ctkey` 封装并放认证 manifest；生成优先外部 `7zz`（若项目不愿引入外部依赖，再评审并固定一个纯 Go AES ZIP 写入 fork）。7z 仅作为“有 `7zz` 且用户明确选择”的后备；RAR 只考虑可选读取，绝不导出。所有兼容性声明都加上“依据官方文档，尚未 WinRAR／UOS 实测”，直到 §9 的验证清单通过。

---

## 8. 来源与版本（全部访问于 2026-12-26）

**官方文档／规范／源码**

1. WinRAR — “How to Open RAR Files” 支持格式列表，©2026：<https://www.win-rar.com/open-rar.html>
2. WinRAR — Features（含试用 40 天、AES 宣传、格式列表）：<https://www.win-rar.com/features.html>
3. WinRAR 7.00 官方地区手册（荷兰语）— “Versleuteling”：<https://www.winrar.be/manual/helparcencryption.html> （确认 RAR5 AES-256-CBC + PBKDF2-HMAC-SHA256；ZIP 通常 AES-256-CTR；传统 ZIP 加密选项；RAR 文件名加密；口令上限 127 字符；RAR KDF 参数更强）
4. RARLAB — RAR 5.0 archive format（技术说明）：<https://www.rarlab.com/technote.htm>
5. RARLAB — RAR/WinRAR EULA：<https://www.rarlab.com/license.htm>
6. WinRAR 官方退出码页（winrar.es，西班牙语）：<https://winrar.es/soporte/manual/HELPExitCodes>
7. WinZip — “AES Encryption Information: Encryption Specification AE-1 and AE-2”，Document version 1.04，Last modified January 30, 2009：<https://www.winzip.com/en/support/aes-encryption/>
8. 7-Zip — 7z Format（©2026）：<https://www.7-zip.org/7z.html>
9. 7-Zip — Download（最新 26.06，2026-11-06；Linux 仅 x86-64/x86/arm64/arm）：<https://www.7-zip.org/download.html>
10. 7-Zip — License for use and distribution（©1999-2025；LGPL + unRAR restriction）：<https://www.7-zip.org/license.txt>
11. 7-Zip — HISTORY（25.00 2025-07-05、25.01 2025-08-03 修复符号链接相关 CVE）：<https://www.7-zip.org/history.txt>
12. 7-Zip — FAQ：<https://www.7-zip.org/faq.html>
13. 7-Zip 源码 `CPP/7zip/Crypto/7zAes.cpp`（main 分支，访问 2026-12-26）：<https://github.com/ip7z/7zip/blob/main/CPP/7zip/Crypto/7zAes.cpp>（raw：<https://raw.githubusercontent.com/ip7z/7zip/main/CPP/7zip/Crypto/7zAes.cpp>）
14. 7-Zip `CPP/7zip/UI/Console/Main.cpp`（退出码处理，佐证 0/1/2 语义）：<https://github.com/ip7z/7zip/blob/main/CPP/7zip/UI/Console/Main.cpp>

**第三方索引／依赖资料（非官方）**

15. pkg.go.dev — `github.com/bodgit/sevenzip` v1.6.5（2026-07-10，BSD-3-Clause）：<https://pkg.go.dev/github.com/bodgit/sevenzip>
16. pkg.go.dev — `github.com/nwaples/rardecode/v2` v2.4.6（2026-11-04，BSD-2-Clause）：<https://pkg.go.dev/github.com/nwaples/rardecode/v2>
17. pkg.go.dev — `github.com/go-filesystems/sevenzip` v0.4.0（2026-12-13，BSD-3-Clause）：<https://pkg.go.dev/github.com/go-filesystems/sevenzip>
18. pkg.go.dev — `github.com/alexmullins/zip`（伪版本 2018-07-17，MIT）：<https://pkg.go.dev/github.com/alexmullins/zip>
19. pkg.go.dev — `github.com/yeka/zip`（伪版本 2023-11-16，MIT）：<https://pkg.go.dev/github.com/yeka/zip>
20. PkgSeek — UnionTech OS Desktop V25 2500 U1 RC（amd64 ISO 快照）p7zip 16.02+dfsg-8：<https://pkgseek.com/zh-CN/pkg/uos/V25-2500-U1-RC/installed/p7zip?source=iso>；p7zip-full：<https://pkgseek.com/zh-CN/pkg/uos/V25-2500-U1-RC/installed/p7zip-full?source=iso>；unrar 1:7.2.3-2deepin1：<https://pkgseek.com/zh-CN/pkg/uos/V25-2500-U1-RC/installed/unrar?source=iso>
21. Elcomsoft — “The RAR Mystery: Breaking RAR4 and RAR5 Encryption”（2026-07）：<https://blog.elcomsoft.com/2026/07/the-rar-mystery-breaking-rar4-and-rar5-encryption/>（RAR5 KDF 默认 2^15 的二手来源）
22. p7zip 16.02 手册 — Exit Codes（Debian sources）：<https://sources.debian.org/src/p7zip/16.02%2bdfsg-8/DOC/MANUAL/cmdline/exit_codes.htm>；Ubuntu 7z(1) manpage：<https://manpages.ubuntu.com/manpages/focal/man1/7z.1.html>
23. CERT-IN 公告 CIVN-2025-0171（WinRAR 路径穿越，升级至 7.13+）：<https://cert-in.org.in/s2cMainServlet?VLCODE=CIVN-2025-0171&pageid=PUBVLNOTES01>；NVD CVE-2025-8088：<https://nvd.nist.gov/vuln/detail/CVE-2025-8088>
24. 统信 V25 软件替代清单 PDF（提到 7-Zip 作为桌面压缩软件；未逐页核实全部内容）：<https://uniontech.com/uploads/files/2026/0420/GSITsrQiNu4kb7g31bPtUnrMipAYE3ZrUgLUnQHT.pdf>

**本项目内参考（不是本报告的事实依据）**

- [PROTOTYPE.md](../PROTOTYPE.md)：2026-12-26 的 `cantong 0.1.0-prototype` 实现记录（CTP1 在 A2-S opaque 内；已实现；本报告不重复其测试主张）。
- [design/CANTONG-7Z-DESIGN.md](CANTONG-7Z-DESIGN.md)：2026-12-26 设计稿（不采用 7z AES 作为稳定线；`-mhe`/WinRAR 桥不在其已实现范围）。
- [argoseal/docs/SPEC-A2.md](../../argoseal/docs/SPEC-A2.md)：A2-S suite 4，payload_kind=1 opaque；X-Wing 封装 AK；XChaCha20-Poly1305 逐记录 AEAD；未外部审计。

---

## 9. 发布前必须关闭的验证清单（尚未做）

- [ ] 在 **WinRAR ≥ 7.13**（建议最新正式版）双击打开我们生成的 AE-2 AES-256 ZIP（含中文/长文件名）并逐字节核对；错误口令失败；AE-1 文件也通过；WinRAR 自己创建的 AES ZIP 由我们的读取端通过。
- [ ] WinRAR 打开我们生成的 7z（LZMA2、`-mhe=on`、非 SFX、单卷）；核验其 `-mhe`/AES 行为与 7-Zip 26.06 产出互操作；记录 WinRAR 版本与结果。
- [ ] 7-Zip 26.06 与（若作为支持对象）UOS V25 的 p7zip 16.02 对同一桥文件的打开/解压/错误口令行为；**p7zip 16.02 不假定与 26.06 等价**。
- [ ] UOS：`uname -m`、`dpkg --print-architecture`、`apt-cache policy p7zip-full p7zip unrar 7zip libarchive-tools` 在 amd64/arm64/loong64/mips64le/sw64 各目标机结果；不要只采信第三方索引。
- [ ] Go 第三方读取库（bodgit/sevenzip、rardecode/v2、AES ZIP fork）在 pin 版本上对加密头、低 KDF（含 7z 0x3F）、错误口令、链接、zip-slip、炸弹、polyglot 的负向测试与 fuzz；资源上限是否可被库 API 控制。
- [ ] 外部后端：7zz/7z/unrar/bsdtar 版本白名单、绝对路径/hash、argv 注入、stdin 口令通道、退出码映射、超时/取消、限额、子进程隔离、临时目录清理；许可文件与 NOTICE。
- [ ] `.ctkey` 载荷、manifest 规范与 KAT；与现有 A2-S 的 suite 4 / opaque 路径兼容性；错误/日志中不泄露口令。
- [ ] `.ctar` 共用扩展名的 magic 分派测试：A2-S/CTP1 与未来 CANTONG4 不互读；未知 magic 拒绝；不因扩展名/文件名误路由。
- [ ] 外部安全审计覆盖：新增 ZIP/7z/RAR 解析路径、AES ZIP 实现、`.ctkey`/manifest 组合、外部后端沙箱、WinRAR/UOS 集成；审计前文档必须保持“未审计/参考实现”的定位。

> **证据边界：** 本报告足以支持“选 AES-256 ZIP/AE-2 为首选便携桥、7z AES 为后备、RAR 不导、A2-S 只负责封装口令+manifest、纯 Go 核心 + 可选后端”的工程决策；**不足以**支持“已经 WinRAR 实测”“已经 UOS 全架构可用”“7z 有强完整性”“桥副本与 .ctar 同等安全”或“已实现 CTZIP”的任何声明。
