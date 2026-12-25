# ArgoSeal Go 实现独立安全评审

评审日期：2026-12-25  
评审对象：`argoseal` 模块当前工作区（不是 Git 提交；评审时未发现 `.git`）  
评审基线：`docs/SPEC.md`（v1.0，冻结版）

## 1. 结论

**未发现 Blocker 或 High 级问题。** 核心格式、KDF、AEAD 链、流式读取状态机及 tar 解包的防线总体扎实：所检查的字段偏移、域标签、nonce 分区、AAD、计数检查与 SPEC 一致；未发现可绕过的路径穿越、链接写入、覆盖已有目标、认证绕过或明显 panic 路径。

发现 **3 项 Medium（其中 2 项依赖特定平台/权限条件）和 2 项 Low**：

| 编号 | 级别 | 问题 | 运行时复现 |
|---|---|---|---|
| M1 | Medium | Unix 下 `pack` 源根路径带尾随 `/` 时，根符号链接可绕过“源必须是真实目录”的拒绝 | Linux 未运行复现；POSIX 行为及代码路径静态确认；Windows junction 探针被正确拒绝 |
| M2 | Medium（条件性） | Windows 的 staging/输出通过 `Chmod(0600/0700)` 并不能获得“仅当前用户可读写”的 ACL；未验证明文可继承宽泛父目录 DACL | 未做跨账户实测；Go 1.20 Windows 实现静态确认 |
| M3 | Medium | 默认大小写不敏感的 macOS 上，`pack` 输出路径的仅大小写差异可绕过“不得位于源树”检查，staging 可能落入源树并被遍历 | 无 macOS 运行环境，未复现；代码路径静态确认 |
| L1 | Low | 恶意 tar 可通过大量隐式父目录使 `nameTracker` 保留数百万个键；默认限额下存在未计量堆放大 | 未做堆测量 |
| L2 | Low | `Pack` 遍历时直接跳过根回调，根在初次 `Lstat` 与 `WalkDir` 之间被换成符号链接时可成功产出空归档 | 精确竞态未复现 |

这些结论不代表对 Argon2id、XChaCha20-Poly1305、HKDF 或组合构造的形式化安全证明，也没有进行独立密码学实现级验证。

## 2. 范围与限制

完整阅读了以下生产代码：

- `format.go`、`kdf.go`、`stream.go`、`archive.go`、`kat.go`、`selftest.go`
- `rename_windows.go`、`rename_linux.go`、`rename_other.go`
- `pack_windows.go`、`pack_other.go`
- `cmd/argoseal/main.go`、`commands.go`、`term_windows.go`、`term_linux.go`、`term_other.go`

对照了 `docs/SPEC.md` 第 1–10 节；没有依据 `design/` 草案提出“与规范不一致”的问题。没有修改生产代码、SPEC、测试或其他人的文件；只在本目录创建并清理了自己的临时探针文件。

限制：

- 实际运行环境是 Windows 10 x64；Linux、macOS 二进制仅交叉构建，未在对应内核/文件系统上运行。
- 未验证真实交互终端、真实跨账户 Windows ACL、macOS APFS 大小写语义，也未做 fuzzing、内存剖析或侧信道测量。
- `tests/test_cli.py` 的既有 221/0/1 结果由其他执行者提供，本次没有重跑整套黑盒测试。

## 3. 方法与执行结果

工具链为 Go 1.20.14，设置独立 `GOCACHE`、`GOPROXY=off`、`GOSUMDB=off`、`GOFLAGS=-mod=mod`，workdir 为 `argoseal`。

| 命令 | 结果 |
|---|---|
| `go version` | `go1.20.14 windows/amd64` |
| `go test ./...` | 退出码 0；`argoseal` 通过（约 0.831s），`argoseal/cmd/argoseal` 通过（约 0.539s）；已存在的 `argoseal/bench-tmp` 无测试 |
| `go vet ./...` | 退出码 0，无报告 |
| `GOOS=linux GOARCH=amd64 go build ./...` | 退出码 0 |
| `GOOS=darwin GOARCH=amd64 go build ./...` | 退出码 0 |

除逐行审查外，还做了针对性探针：

- Windows junction 作为 `pack` 源根：无尾随分隔符及带尾随 `\` 两种形式均被拒绝，退出码 6（策略拒绝）。因此 M1 没有在 Windows 上复现。
- 以 Windows 8.3 短名作为源内输出路径、以及以尾随点源目录别名作为 `pack` 源：均被“输出位于源树内”检查拒绝，退出码 6，未观察到该两种 Windows 别名绕过。

## 4. 发现

### M1 — Unix 下带尾随斜杠的源根符号链接绕过 `pack` 的根目录检查

**位置：** `archive.go:193-202`、`archive.go:217-223`、`cmd/argoseal/commands.go:214-236`、`cmd/argoseal/commands.go:641`

**触发方式（预期复现）：**

```sh
mkdir -p /tmp/target /tmp/source
echo marker > /tmp/target/outside-marker
ln -s /tmp/target /tmp/link
argoseal pack --profile fast --passphrase-file pw.txt /tmp/link/ -o /tmp/out.aseal
```

本机 Windows 上不能直接运行该探针。

**原因与证据：**

1. `precheckPackSource` 和 `Pack` 对调用者提供的字符串直接 `os.Lstat(srcDir)`，没有先 `filepath.Clean`。
2. 在 POSIX 路径解析中，尾随 `/` 迫使最后的分量按目录解析，因此 `lstat("/tmp/link/")` 返回的是目标目录元数据，而不是符号链接本身。`ModeSymlink` 和 `isLinkOrReparse` 都不再命中，`IsDir()` 为真。
3. CLI 已在 `precheckPackSource` 用 `EvalSymlinks` 得到真实目标用于输出重叠检查，但第 641 行仍把原始 `srcDir` 而不是 `srcReal` 传给 `Pack`，所以根符号链接被再次接受。
4. Go 1.20.14 的 `filepath.WalkDir` 对根也直接 `os.Lstat(root)`，不会额外去掉尾随 `/`。回调看到 `path == srcDir` 后直接返回，不校验类型，随后正常遍历目标目录并成功写 Footer。

**实际影响：** 违反 SPEC §6.1“源必须是真实目录（不跟随根目录符号链接）”。调用者以为打包的是指定根，实际会把该根链接指向的整棵目录树收入归档，可能造成范围外数据进入备份、策略或数据最小化保证失效。没有发现由此直接获得跨权限读取或写出到 staging 之外的能力；因此评为 Medium，而非 High。

**最小修复建议：**

- 在 CLI 与库入口的第一行对 `srcDir` 做 `filepath.Clean`，再执行 `Lstat`、类型/reparse 检查及 `WalkDir`；或只使用已解析且复核过的 `srcReal`。
- 在 `WalkDir` 回调处理根时也检查 `isLinkOrReparse(info)` 和 `info.IsDir()`，不要因为 `path == srcDir` 就无条件跳过。这样既覆盖尾随分隔符，也覆盖 L2 中根被替换的竞态。
- 增加 Unix 回归测试：对普通文件/目录的符号链接分别以无尾随、单尾随 `/`、`/.` 调用 `Pack`，都必须返回 `ErrUnsafeArchive`，且不写 Footer。

**复现状态：** 未在 Linux 运行时复现；Windows junction 带尾随 `\` 被正确拒绝。结论由 POSIX `lstat` 语义、Go 1.20 `WalkDir` 源码和实际调用链静态确认，置信度高。

---

### M2 — Windows 上 `Chmod(0600/0700)` 不是私有 ACL，staging 与提交文件的保护依赖父目录 DACL

**位置：** `cmd/argoseal/commands.go:374-388`、`cmd/argoseal/commands.go:459-488`、`archive.go:418-427`、`archive.go:484-518`

**触发条件：** 输出或解包目标位于其他普通用户也具有读取（或写入）权限的 Windows 目录，例如 ACL 继承开放的共享目录。典型命令是 `open`/`unpack` 指定该目录中的新输出路径。

**原因与证据：**

- `os.CreateTemp` / `os.MkdirTemp` 在 Windows 上用默认安全属性创建对象，DACL 从父目录继承；随后调用的 `f.Chmod(0600)` / `os.Chmod(staging, 0700)` 并不会修改访问控制列表。
- Go 1.20.14 的 Windows `syscall.Chmod` 只做 `GetFileAttributes` / `SetFileAttributes`，依据写位切换 `FILE_ATTRIBUTE_READONLY`；它不调用设置 DACL 的 API。POSIX 的组/其他用户权限位在 Windows 上也没有对应语义。
- `open` 在完整认证 Footer/EOF 之前就会把块明文写入 staging；`unpack` 在完整认证 tar 与 Footer 之前也会写入。若继承 DACL 允许其他用户读取，他们可在提交前读取未验证的明文；若允许写入，同用户对象还可被干扰。提交后的最终输出仍只有继承 ACL，不具备 SPEC §7 所意图的 `0600` 私有性。

**实际影响：** 在常见的每用户目录（DACL 仅本人、Administrators、SYSTEM）里，继承结果通常已足够私密；问题只在宽泛 DACL 的父目录下暴露。这会破坏 SPEC 对“私有 staging/0600 输出”的无条件表述，因此列为条件性 Medium，而不是认定默认家庭目录已泄漏。

**最小修复建议：**

- 为 Windows 写专门的私有创建路径：在创建 staging 文件/目录时附带显式限制性 DACL（例如仅当前用户、SYSTEM、Administrators），而不是创建后再仅 `Chmod`；`os` 高层 API 不暴露创建安全属性，可用 `golang.org/x/sys/windows` 的 `CreateFile`/`CreateDirectory` 配合安全描述符，再以 `os.NewFile` 包装句柄。最终提交物若要承诺 `0600`，也应使用同一受限 DACL。
- 若短期不实现 ACL，至少应在安全文档中明确 Windows 上该保证不成立并要求输出目录本身具有受限 DACL，且不要把它描述为已实现“私有/0600”；同时增加 Windows ACL 回归测试。

**复现状态：** 未用第二 Windows 账户实际读取 staging；由 Go 1.20 Windows `Chmod` 实现和 CreateTemp/MkdirTemp 的继承语义静态确认。

---

### M3 — 大小写不敏感的非 Windows 文件系统上，`pack` 输出重叠检查可被大小写别名绕过

**位置：** `cmd/argoseal/commands.go:170-191`、`cmd/argoseal/commands.go:232-251`

**触发方式（macOS 默认 APFS 场景）：** 真实源目录为 `/Volumes/Data/Photos`，执行：

```sh
argoseal pack --passphrase-file pw.txt /Volumes/Data/photos -o /Volumes/Data/Photos/out.aseal
```

同一目录在大小写不敏感卷上以不同拼写可访问。

**原因与证据：**

- `samePath` 只在 `runtime.GOOS == "windows"` 时用 `strings.EqualFold`；`pathWithin` 也只在 Windows 上做忽略大小写比较。其他平台按字节精确比较。
- `precheckPackSource` 的 `EvalSymlinks` 解析链接分量，但不会把用户给出的目录分量大小写统一为磁盘上的规范拼写：实际根可能返回 `/Volumes/Data/photos` 这一输入拼写。
- `canonicalizeMaybeMissing(absOut)` 同样保留输出分量的拼写；在大小写不敏感卷上 `/Volumes/Data/Photos/out.aseal` 的父目录实际就是源根，但 `filepath.Rel("/Volumes/Data/photos", "/Volumes/Data/Photos/out.aseal")` 按大小写敏感做词法计算会得到 `../Photos/out.aseal`，`pathWithin` 返回 false。
- 于是 `pack` 会在源树内创建以输出名为前缀的 staging 文件；随后 `Pack` 遍历源目录时可能把仍在增长的 staging 密文本身作为普通文件读入（是否纳入取决于目录读取与写入时点）。即使未自包含，也明确违反了“输出（包括 staging）不得位于源目录树内”。

**实际影响：** 主要是 pack 的策略/数据范围保证被绕过和自包含归档风险；未发现能写到源树外或绕过文件名解包检查。影响默认 macOS APFS、以及启用大小写不敏感的其它挂载；Linux 常见 ext4 大小写敏感文件系统不受影响。

**最小修复建议：**

- 不要只用词法路径判断重叠。对已存在的源根和输出现存最近祖先用 `os.SameFile` 比较文件身份，并逐级检查最近存在祖先到源根的祖先身份关系；或在相应平台检测卷的大小写敏感性后，使用与会话文件系统一致的比较规则。
- 一个保守但更安全的临时方案是在 Darwin 等“可能大小写不敏感”的平台也对路径做 `strings.EqualFold` 比较（宁可对大小写敏感卷误拒绝）；不要只依赖 `EvalSymlinks` 的字符串结果。
- 增加 macOS 大小写不敏感卷回归：仅源路径拼写不同或输出路径大小写不同，都必须返回策略拒绝，且源树内不得出现 `*.argoseal-partial-*`。

**复现状态：** 无 macOS 运行环境，未运行复现；由 `pathWithin` 的分支和 `filepath.EvalSymlinks` 保留输入分量拼写的语义静态确认。Windows 的等价的尾随点/8.3 探针已被正确拒绝，不构成本项复现。

---

### L1 — `nameTracker` 的隐式父目录没有内存/键数预算，恶意 tar 可放大解包内存

**位置：** `archive.go:124-155`、`archive.go:441-456`、`archive.go:462-465`

**触发方式：** 用攻击者持有的口令构造合法加密的 `payload_kind=2` 归档，在其中放入大量合法但互不共享前缀的深层路径（例如 64 个各约十余字节的段），每个条目都使 `addName` 为其全部祖先插入 map 暂存。默认限制在 `entries == 100000` 时拒绝，因此最多处理约 99,999 个条目；每个条目仍可留下至多 64 个路径键。

**影响：** 最大量级约为 640 万个 map 键，且每个键是完整前缀字符串，粗略可能积累 GB 级字符串数据和显著 GC 压力，而总提取内容字节数可以为 0。tar 密文本身远小于该内存量，形成资源放大。由于在默认条目数/路径规则内、且没有发现越界或崩溃，评为 Low 加固项；未做实际堆测量，不能给出精确峰值。

**最小修复建议：** 在 `nameTracker.addName` 插入每个隐式目录前统计新增键数量/键字节数，设独立上限并返回 `ErrResourceLimit`；或使用按路径分量组织的 trie/interner 共用前缀，避免为每个祖先保存一份完整字符串，同时保留碰撞与父子关系检查。

**复现状态：** 未复现；为代码层面的资源预算缺口。

---

### L2 — `Pack` 的根回调无条件跳过，根在检查后被替换为符号链接时可能“成功”输出空归档

**位置：** `archive.go:193-202`、`archive.go:217-223`

**触发方式：** 本地攻击者可在 `Pack` 初次 `Lstat(srcDir)` 成功之后、`filepath.WalkDir` 自身对根做 `Lstat` 之前，把源根目录替换成一个符号链接。无尾随分隔符时，`WalkDir` 会以符号链接元数据调用根回调；回调仅因 `path == srcDir` 就返回 nil，随后因根不是目录而结束遍历，`tw.Close()` 和 `w.Close()` 仍成功，发出带有效 Footer 的空归档。

**影响：** 不泄漏链接目标的内容（链接没有被遍历），但违反“源为真实目录”和“源变化即失败”的预期，调用者可能获得看似成功的空备份。需要精确竞态并控制父目录，评为 Low。

**最小修复建议：** 与 M1 同一处修复：根回调也必须对 `info` 执行 `isLinkOrReparse`/`IsDir` 检查；若能在打开目录句柄后基于句柄 `fstat` 和安全相对遍历，可进一步缩小普通 TOCTOU 窗口（后者超出最小修复）。

**复现状态：** 未做竞态复现；静态检查确认根回调缺少类型复核。

## 5. 重点核对后未发现问题的部分

- **KDF/Spec 编码：** `L_PRE`、`L_KF`、`L_ROM`、`L_RSEL`、`L_RMIX`、`L_KEK` 等标签含尾随 NUL；keyfile 存在标志、长度前缀、`KF` 的 64 字节输入、ROM 选块 16 位索引与完整 64 字节块、`P1` 的 `rom_rounds`、HKDF info 均与 SPEC 的字段顺序一致。库中 `nil` keyfile 表示未提供，非 nil 零长度报错；快速预哈希不是密码 KDF 的边界说明也与规范一致。
- **Argon2id/HKDF：** 复核到 `deriveKDF` 对每个新加密/解密 Header 只调用一次 `argon2.IDKey(P1, salt, t, m, p, 32)`，并在调用前完成格式硬范围与本地限额检查；未发现整数截断或参数调低。已存在 KAT/测试通过；本次未另行独立重算 KAT 向量。
- **Header/AEAD：** 固定 134 字节解析、所有固定字段与保留位检查、`KCTX=header[0:54]`、`H=SHA-256(header[0:134])`、wrap/header/data/footer 的 nonce 高两位域分区、各 AAD 中记录头、`H`、索引、计数、`prevTag` 的覆盖均与 SPEC 对应；未发现可重排/删除/拼接记录后仍被接受的路径。
- **流状态：** 短记录后只允许 Footer、非零数据记录、body_len 上下界、`i >= 2^62`、累计长度溢出、Footer 标签与记录数/总长核对、Footer 后尾随字节、提前截断、`Close` 幂等与 secret 清理路径已逐项检查；未发现用空记录或整块边界制造歧义的接受条件。
- **tar 安全：** 解包先按原始 `hdr.Typeflag` 限制为 Reg/RegA/Dir，拒绝链接目标、PAX linkpath、GNU/sparse/PAX 非 `path` 键、xattr、特殊类型和目录非零大小；路径逐段拒绝绝对/空段/`.`/`..`/反斜杠/冒号/控制字符/ADS/保留设备名/尾随点空格，碰撞键和隐式父目录有跟踪；文件使用 `O_EXCL`，最终目录采用不替换重命名。未发现可通过这些规则直接写出 staging 或覆盖已有目标的最小反例。
- **限额与完整性：** KDF 限额在分配/派生之前检查；tar 条目、单文件、总量、路径长度边界均先于实际写入或为写入设界；CLI 的覆盖保护、输入输出同文件检查、keyfile `Lstat`+打开后 `SameFile` 复核、口令文件至多一 MiB+2 的单换行处理、错误消息转义与统一认证消息均未发现可报告为漏洞的问题。

## 6. 结论用语

本实现当前没有发现 Blocker 或 High；在上述 Medium/Low 条件与加固项修复前，不建议把“任意平台均不跟随源根链接”“Windows staging 必然仅当前用户可读”“任意 macOS 卷均阻止源树内输出”写成无条件安全属性。核心密码学格式层面没有发现足以否定 v1 协议实现的证据；这不等于通过了正式密码学审计。
