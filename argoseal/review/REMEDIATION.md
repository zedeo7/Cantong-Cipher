# ArgoSeal 安全评审处置与残余风险

日期：2026-12-25  
基线：`docs/SPEC.md`（v1.0，含下述安全修复后的澄清）  
输入：[SECURITY_REVIEW.md](SECURITY_REVIEW.md)（独立安全评审）、[PROTOCOL_REVIEW.md](PROTOCOL_REVIEW.md)（独立协议复核）以及 lead 在合入时发现的一处限额边界问题。

## 1. 处置总览

| 编号 | 初始级别 | 问题 | 状态 |
|---|---|---|---|
| M1 | Medium | Unix 下带尾随 `/` 的源根符号链接可绕过 `pack` 根检查 | **已修复**，有 Unix 回归 |
| M2 | Medium（条件性） | Windows staging 依赖继承 DACL，`Chmod` 不能保证私有 | **已修复**，创建时设置 protected DACL；部分 ACL 测试在受限沙箱跳过 |
| M3 | Medium（条件性） | 大小写不敏感卷上 `pack` 输出重叠检查可被别名绕过 | **已修复**，保守折叠 + 文件身份祖先检查 |
| L1 | Low | 恶意 tar 的隐式父目录未计量堆放大 | **已修复**，路径跟踪器键数/字节预算 |
| L2 | Low | `Pack` 根回调跳过类型复核，根替换竞态可产空归档 | **已修复**，根二次检查 + 文件身份核对 |
| E1 | 低（lead 发现） | `ExtractLimits` 把“等于上限”当失败，与规范“允许最大值”语义不一致 | **已修复**，改为等于上限合法、超过才拒绝 |
| I1 | Info | `vectors.json` 称 KAT 硬编码在 `selftest.go`，实际在 `kat.go` 并由 selftest 调用 | **已在规范/说明中澄清**（`vectors.json` 的非规范性描述不再作为行为依据） |

**没有发现 Blocker/High。** 完成修复后，核心 KDF、Header/AEAD、nonce 域分离、链式记录、Footer/EOF、tar 路径安全均保持原规范；改动集中在文件系统边界和限额语义，不改变任何密文字节或 KAT。

## 2. 修复详情

### M1 + L2 — `Pack` 根检查与根回调

- `Pack` 先 `filepath.Clean(srcDir)` 再 `Lstat`，消除了 POSIX 上 `link/` 把最后分量当作目录解析、从而绕过链接检查的问题。
- `WalkDir` 回调不再在取 info 前无条件跳过根；根也检查 `symlink/reparse`、必须是目录，并用 `os.SameFile` 核对它仍是初次检查的目录对象。根在检查后被替换、换成链接或普通文件都会失败。
- CLI `precheckPackSource` 同样 Clean 后 Lstat；`cmdPack` 改为将已解析的 `srcReal` 传给 `Pack`。
- 回归：`TestPackRejectsSymlinkRootVariants`（Unix，`link`、`link/`、`link/.` 均 `ErrUnsafeArchive` 且输出 0 字节）、`TestPackRejectsJunctionRootVariants`、`TestPrecheckPackSourceRejectsJunctionRootVariants`（Windows junction）。

### M2 — Windows 创建时私有 DACL

- 新增 `internal/privatefs`：
  - 非 Windows：`os.CreateTemp`/`os.MkdirTemp` 后显式 `Chmod(0600/0700)`。
  - Windows：构造 self-relative protected DACL（`D:P`），通过 `SECURITY_ATTRIBUTES` 在 **`CreateFile`/`CreateDirectory` 创建对象的同时**传入；文件使用 `CREATE_NEW`、独占共享（share=0）和随机后缀，目录使子对象继承同一受限 DACL。不是“先按父目录继承创建、再 Chmod/改 ACL”。
- DACL 主体：
  - SYSTEM、Administrators、当前用户 SID 始终包含；
  - 若当前进程令牌是受限令牌，追加该令牌 `TokenRestrictedSids` 中**非宽泛**的 restricted SID（capability、logon-session 等），否则受限令牌连自己创建的 staging 都无法再次打开/重命名/清理；
  - 明确过滤 Everyone、LOCAL、Network、Batch、Interactive、Service、Anonymous、Authenticated Users、This Organization、Local/Network Service、BUILTIN\Users/Guests/Power Users 等宽泛主体。当前 DSH 受限令牌的 restricted 列表恰好包含 Everyone，若字面追加会重新把 staging 暴露给所有账户，因此过滤是安全必需，不是可选优化。
  - 普通非受限用户令牌没有 restricted SID，最终仍只有当前用户/SYSTEM/Administrators 三项；该规则是通用的令牌属性，不是 DSH 环境白名单。
- `Unpack` 用 `privatefs.CreateTempDir` 创建 staging；CLI `seal`/`open`/`pack` 用 `privatefs.CreateTempFile` 创建 staging 文件。创建失败即失败清理，没有退回到继承 ACL 的路径。最终文件/目录由重命名保留同一受限 ACL。
- 回归：`TestCreateTempFileAndDir`、`TestTemporaryPrefixValidation`、`TestWindowsPrivateDACLAtCreationAndInheritance`（读取真实 DACL 的 ACE，确认包含预期主体、不含宽泛主体，并实际创建子对象/重命名/删除）、`TestWindowsPrivateDACLIsNotInheritedFromBroadParent`（当前受限沙箱无法对父目录设置 DACL，**跳过**；普通令牌环境可运行）。

### M3 — 大小写别名与输出落入源树

- `samePath`、`pathWithin` 在所有平台统一做 Unicode case fold 后比较；大小写敏感卷上可能多拒绝，但不会漏掉大小写不敏感卷的别名。
- `checkPackOutputOutsideSource` 保留词法与 canonical 路径检查，并增加文件身份检查：从输出父目录逐级向上 `os.Stat`，任何一级与 `os.Stat(srcReal)` 是同一对象（`os.SameFile`）即拒绝。这能识别不同大小写、8.3 短名、junction/symlink 父路径及真实嵌套目录；祖先查询的非“不存在”错误按 fail-closed 处理。
- `cmdPack` 先确认输出父目录存在，再执行输出在源树内检查（因此输出父目录必定存在，身份祖先链完整）。
- 回归：`TestPathChecksAreConservativelyCaseFoldedOnEveryPlatform`、`TestPackOutputOutsideSourceRejectsLexicalCaseAliases`、`TestPackOutputOutsideSourceRejectsExistingNestedDirectory`、`TestPackOutputIdentityAliasesOnWindows`（真实大小写别名、8.3 短名、junction 别名）。实现者在 Windows 上实际验证了 8.3 短名分支；macOS 无运行环境，未实机验证。

### L1 — 路径跟踪器预算

- `nameTracker` 默认 `maxKeys=1,000,000`、`maxKeyBytes=64 MiB`；按实际保留的折叠后完整键字节数计费，显式条目与隐式祖父母目录都计入。
- 每个条目的所有新增键在插入前整体预检；超限返回包装 `ErrResourceLimit`，不留下部分插入。碰撞/父子冲突判断仍优先于预算判断。
- 回归：`TestNameTrackerKeyAndByteBudgets`（键数、字节数、隐式父目录、原子性、碰撞优先、恰好达到预算允许）。

### E1 — 解包限额边界

- SPEC 的 `MaxEntries`/`MaxFileBytes`/`MaxTotalBytes` 是允许的最大值：**等于上限合法，严格超过才失败**。
- `Unpack` 三处判断改为 `>`；总字节先确认 `total <= MaxTotalBytes` 再检查 `size > MaxTotalBytes-total`，避免下溢。
- KDF 的 `Limits` 仍为“超过才拒”（原本已正确）。
- 回归：`TestUnpackLimitsAndFailureCleanup` 现在覆盖 3 条允许/4 条拒、5 B 允许/6 B 拒、总 8 B 允许/9 B 拒。

### I1 — 小幅措辞

`docs/vectors.json` 的说明改为 KAT 输出硬编码在 `kat.go`，并由 `selftest` 调用；KAT 数值本身未变。`review/` 中以报告正文为准；`records.json` 从未是本次交付物，协议复核者关于其缺失的备注不表示功能缺口。

## 3. 修复后验证（实际运行）

环境：Windows 10 19045 x64（AMD Ryzen 9 5900X，24 逻辑处理器），Go 1.20.14，内置 Python 3.12.14；2026-12-25。

| 验证 | 结果 | 日志/报告 |
|---|---|---|
| `go test -count=1 ./...` | 退出 0；48 个顶层测试，76 个 pass 事件，1 个 skip | [test-results/go-test.txt](../test-results/go-test.txt) |
| `go vet ./...` | 退出 0，无报告 | [test-results/go-vet.txt](../test-results/go-vet.txt) |
| 独立 CLI 黑盒测试 | **221 PASS / 0 FAIL / 1 SKIP**；跳过为 Windows 大小写不敏感目录无法建立仅大小写不同的两个源文件 | [test-results/cli-blackbox.txt](../test-results/cli-blackbox.txt) |
| `argoseal.exe selftest` | 退出 0 | [test-results/selftest.txt](../test-results/selftest.txt) |
| 纯 Python KAT/Header 独立复核 | 退出 0，109 项 PASS | [test-results/protocol-kat.txt](../test-results/protocol-kat.txt) |
| 独立纯 Python XChaCha20-Poly1305 端到端认证 | 空归档与 2 MiB+123 B 归档均 PASS | [PROTOCOL_REVIEW.md](PROTOCOL_REVIEW.md) |
| Linux amd64 主包构建 + 测试二进制交叉编译 | 退出 0 | 本轮命令输出（未在 Linux 运行） |
| Darwin amd64 构建（`go build ./...`） | 退出 0 | 实现者报告（未在 macOS 运行） |
| 发布脚本构建 Windows + Linux、selftest、SHA256SUMS | 退出 0；Windows 2,955,776 B；Linux amd64 2,695,168 B | [dist/SHA256SUMS.txt](../dist/SHA256SUMS.txt) |
| 示例 `sample.zip.aseal` / `sample-tree.aseal` | `open`/`unpack` 往返哈希一致，空目录保留，inspect 为 `authenticated:false` | [examples/README.md](../examples/README.md) |

## 4. 残余风险与未验证项

1. **不是第三方正式密码学审计。** 本次安全评审和协议复核属于 AI 子智能体独立复核：未参与实现、按规范重新实现并复算，但不等同于人类密码学家的形式化分析或长期公开审查。新组合结构未获得 Argon2id 标准本身之外的安全证明；重大部署前应另行安排外部审计。
2. **M2 的“宽泛父目录”动态继承测试在当前环境被跳过**：沙箱不允许对临时父目录设置 Everyone DACL。受保护 DACL 创建、无宽泛主体、继承子对象与跨路径操作的测试已通过；建议在普通 Windows 用户/虚拟机中运行 `go test ./internal/privatefs -run Windows` 复核（普通令牌下该项应 PASS）。
3. **真实交互终端无回显**未自动化：Windows/Linux 的 termios/控制台代码已编译，Linux 仅交叉编译；自动化使用 `--passphrase-file`。建议在真实 Windows 终端和 Linux TTY 手工验收输入、退格、Ctrl-C、确认不一致等行为。
4. **Linux/macOS 只做了交叉编译**，未在真实内核/文件系统上运行完整 CLI；尤其 Linux `renameat2(RENAME_NOREPLACE)` 和 macOS/其他平台 `rename_other.go` 的回退行为只经代码审查。macOS 大小写不敏感 APFS 的回归由保守的大小写折叠和 inode 祖先检查逻辑覆盖，但未实机复现。
5. **其他平台（非 Windows、非 Linux）** 的 `os.Rename` 回退存在检查后替换的竞态窗口，已在规范中说明；需要强保证时请只在 Windows/Linux 发布或补充平台原子重命名实现。
6. **内存/侧信道**：Go GC 无法保证所有秘密副本清零，交换分区/休眠/核心转储/同机精度侧信道不在防护范围；staging 不在失败时安全擦除；这些是设计边界而非本次修复漏项。
7. **性能与可用性**：Paranoid 需要约 1 GiB 可用内存；低内存设备应选 fast/自定义较低参数，但不要低于规范下限。没有提供断点续传/改密/随机访问，改密需重新加密。
8. **不会自动保留最终目标**：任何输出已存在都拒绝（包括 `--force` 不存在）；用户需要自行移动/删除旧文件。

## 5. 复审建议

- 在普通 Windows 令牌和真实 Linux/macOS 主机上重新运行 `go test ./...`、CLI 黑盒测试及真实终端手工验收。
- 在安全评审合并后由未参与修复的人再读一遍 `internal/privatefs/privatefs_windows.go` 与 `cmd/argoseal/commands.go` 的路径检查。
- 若未来修改 KDF、Header、标签、nonce 或 AAD，必须同时更新 `docs/vectors.json`、`kat.go`、独立复核脚本与本报告，禁止只改一端让回归“变绿”。
