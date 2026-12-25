# T1/T1X 评审处置与残余风险

日期：2026-12-25  
基线：[SPEC-T1](../docs/SPEC-T1.md)（v2.0 冻结规范）  
输入：[T1 安全评审](T1_SECURITY_REVIEW.md)、[T1 协议复核](T1_PROTOCOL_REVIEW.md)、[红队评审](../design-t1/03-redteam.md)。

## 1. 结论与处置总览

独立安全评审对 T1/T1X 的结论是：**未发现 Blocker / High / Medium**，仅 1 项 Low 残留和若干 Info。独立协议复核未发现 KAT、Header、Frame 长度、T64-1 公式或实现不一致。

| 编号 | 初始级别 | 问题 | 状态 |
|---|---|---|---|
| L1 | Low（条件性、未复现） | pack 输出祖先只与源根比较文件身份；指向源树**非根子目录**的卷/挂载别名（subst/bind mount 等）可绕过“输出在源树内”检查，staging 可能落入源树 | **已修复，并由安全评审者只读复核关闭** |
| I1 | Info | T1X 的 `--experimental` 是 CLI 门，不是库的访问控制；库调用者需自行警告并默认禁用 T1X API | 按设计保留；README 和 API 注释明确说明 |
| I2 | Info（文档口径） | 安全评审看到旧版 A1 SPEC 仍写“达到/超过上限”，与当前 `ExtractLimits` inclusive 实现存在措辞差异 | 当前 [A1 SPEC](../docs/SPEC.md) 已统一为“等于上限合法，超过才拒绝”；实现/测试一致 |
| P1 | 非阻断 | `docs/vectors-t1.json` 描述称全部 KAT 值硬编码在 `t1_selftest.go`；实际 P0/P1/A/KEK 在 selftest，选块 tape T 由 `t1_format_test.go` 逐字节核对，selftest 做 T64 往返 | 已修订 JSON 描述；不改变向量值 |
| P2 | 非阻断 | 新增的自写 zstd frame 边界扫描与 vendor 的 zstd 解码器需要长期 fuzz/CVE 跟踪 | 已登记为持续加固项（见 §3） |

## 2. L1 修复

**位置：** `cmd/argoseal/commands.go` 的 `checkPackOutputOutsideSource`。

修复前：词法大小写折叠/canonical 检查后，仅将输出父目录及其现存祖先与 `os.Stat(srcReal)`（源根）做 `os.SameFile`。若 Windows `subst`/DOS 设备映射或 Unix bind mount 指向 `src/subdir`，词法路径看似在源外，且别名目录身份不等于源根，从而漏检。

修复后：

1. 先保留原有的词法/大小写折叠检查与“输出祖先 vs 源根身份”检查。
2. 收集输出父目录的所有现存祖先 `FileInfo`（祖先不存在则跳过；其他 stat 错误 fail-closed）。
3. 对 `srcReal` 做一次只读 `filepath.Walk`；对源树中的**每个目录**与每个输出祖先做 `os.SameFile`，任一命中即返回策略拒绝；遍历出错（除已包装的策略错误）也 fail-closed。
4. 该检查在创建 staging 之前执行，因此不会被自己生成的临时文件污染；没有卷别名时不会误命中（只比较目录身份）。代价是一次额外的源树元数据遍历。

评审者只读复核结论：**L1 已关闭（针对已存在的别名）**，未发现明显误拒绝或错误处理问题；`go test -mod=vendor ./cmd/argoseal` 通过（2.25 s）。残余边界：这是创建 staging 前的快照，不能消除检查后并发创建别名/替换目录的 TOCTOU；属于既有本地竞态边界，不是本补丁引入。当前无管理员权限实机复现 subst/bind-mount 场景，结论建立在代码路径和 `os.SameFile` 语义上。

## 3. 未关闭/持续加固项

1. **外部正式审计缺失**：T1/T1X 只有 AI 子智能体独立复核，不是人类密码学正式审计；不要写“已审计”“已证明安全”。
2. **T64-1 无密码分析**：安全性完全未验证；只证明双射/可逆和算术 KAT，没有 PRP、差分、线性、积分、代数、相关密钥、侧信道或抗量子结论。T1X 默认不启用，CLI 必须 `--experimental`；库调用者必须自行执行这一边界。不得把 T1X 的 T64 计入 T1 的安全声明。
3. **自定义 zstd 帧边界解析器**（t1_codec.go `zstdFrameExtent`）增加了一个需要长期 fuzz 的不可信输入解析面；本次 30,000 组随机帧/位翻转探针和严格性测试未见异常，但不等于证明。需跟踪 `klauspost/compress v1.17.9` 的安全更新；升级 vendor 时重跑 T1 全套测试和独立向量。
4. **压缩侧信道**：压缩后长度与明文可压缩性相关；面向静态归档，交互式/可注入明文场景应 `--compress none`。不声称压缩不影响机密性。
5. **运行环境未验证**：真实 Windows/Linux 交互终端无回显路径未自动化；Linux/macOS 仅交叉编译/构建，未运行完整 CLI；真实跨账户 Windows 宽泛父目录 ACL 动态测试在当前沙箱跳过。
6. **并发/TOCTOU**：pack 输出重叠检查是快照式，源树在检查后、打包中变化不在强保证范围；`Unpack` 也有已记录的平台重命名/本地竞态边界。
7. **自动压缩 CPU 成本**：auto 每块尝试 raw/DEFLATE/zstd；对随机/已压缩数据也可能付出额外 CPU，虽由 raw 回退避免体积膨胀。可用 `--compress none` 或单码器降低编码成本。
8. **xz/brotli 未纳入 T1 v2 默认**：压缩调研实测 brotli 解码器无窗口上限、xz v0.5.18 的 BinaryTree 匹配器有不可解码缺陷；它们不是 T1 的 codec，不构成回退路径。未来若要加入，必须新版本/新 suite 并重新评审。

## 4. 修复后最终验证（实际运行，2026-12-25）

环境：Windows 10 19045 x64，Ryzen 9 5900X，Go 1.20.14，内置 Python 3.12.14；离线构建用 `GOFLAGS=-mod=vendor GOPROXY=off`、空模块缓存。

| 验证 | 最终结果 | 证据 |
|---|---|---|
| Go 全量离线测试 | 退出 0；**912 个 pass 事件、80 个顶层 pass、1 个 skip、0 fail** | [test-results/go-test-summary.txt](../test-results/go-test-summary.txt)、[go-test.txt](../test-results/go-test.txt) |
| `go vet ./...` | 退出 0 | [go-vet.txt](../test-results/go-vet.txt) |
| A1 旧 CLI 黑盒回归 | **221 PASS / 0 FAIL / 1 SKIP**（跳过：Windows 不能建立仅大小写不同的两个源文件） | [cli-blackbox.txt](../test-results/cli-blackbox.txt) |
| T1/T1X 新 CLI 黑盒套件 | **341 PASS / 0 FAIL / 0 SKIP**（15 组，约 25 s） | [cli-t1-blackbox.txt](../test-results/cli-t1-blackbox.txt) |
| CLI `selftest` | 退出 0（A1 + T1/T1X） | [selftest.txt](../test-results/selftest.txt) |
| 独立 T1/T1X KDF/Header/Frame 复核 | 退出 0，**83 项 PASS** | [protocol-t1-kat.txt](../test-results/protocol-t1-kat.txt) |
| 独立 T64-1 代数/KAT/逆变换复核 | 退出 0，**39 项 PASS** | [protocol-t64.txt](../test-results/protocol-t64.txt) |
| 独立协议端到端 | 独立 KDF + 独立纯 Python XChaCha20-Poly1305 + 独立 T64⁻¹ 认证 6 个生产归档（T1 empty/raw/deflate/zstd、T1X raw/deflate） | [T1_PROTOCOL_REVIEW.md](T1_PROTOCOL_REVIEW.md) |
| `GOOS=linux GOARCH=amd64 go build ./...` 与 Linux 测试二进制交叉编译 | 退出 0 | 构建日志见本文件与实现记录（目标系统未运行） |
| `GOOS=darwin GOARCH=amd64 go build ./...` | 退出 0 | 安全评审执行记录 |
| 发布脚本构建 Windows + Linux、selftest、SHA256SUMS | 退出 0；Windows 3,701,760 B，Linux 3,432,448 B | [dist/SHA256SUMS.txt](../dist/SHA256SUMS.txt) |
| 压缩效果（1.5 MiB 合成数据，`--profile fast`） | 高重复文本：none 1,536,254 B → auto **606 B**（119 ms）；随机：auto 与 none 均 1,573,118 B（raw 回退） | 本文件 §5 与 README |

T64-1 和 T1/T1X KDF 的独立复算细节：纯 Python 实现从公式重新计算 P0、ROM 选块 tape、P1、Argon2id A、KEK；T1/T1X 使用相同 4 MiB ROM 表因标签相同，但 KCTX2 的 suite/transform 字节令 P0/P1/A/KEK 全部不同。T64-1 的 GF/S-box/MDS/π/KAT 由独立 Python 重写复现（`TK=e6739bae...`，输出 `deb20586...3842`）。详见 [T1_PROTOCOL_REVIEW.md](T1_PROTOCOL_REVIEW.md)。

## 5. 已知限制和对外措辞

- 可以说：**“T1 是采用标准 Argon2id、XChaCha20-Poly1305 与逐帧 raw/DEFLATE/zstd 的认证压缩归档新格式；压缩可显著减小可压缩数据，先认证后解压并严格校验；A1 旧归档兼容。”**
- 可以说：**“T1X 是默认关闭的实验性张量变换研究套件；T64-1 只有可逆性与算术测试，不提供额外安全声明。”**
- 不能说：T1/T1X“已正式审计/已证明安全/军用级/不可破解/抗量子”；T64-1“提供 N bit 额外安全/比 XChaCha 更强/可替代 AEAD”；“压缩不影响机密性”“任意平台都绝无竞态”。这些均无证据。

## 6. 建议的后续工作

1. 由未参与实现的团队安排外部密码学审计，重点检查 T64-1 密码分析、zstd 严格解码边界、压缩侧信道与 T1 新 KDF 域分离。
2. 在真实 Linux（含 bind mount 别名）和 macOS 机器上运行 Go 全部测试、两套 CLI 黑盒脚本和真实终端手工验收；在普通 Windows 令牌上跑 `TestWindowsPrivateDACLIsNotInheritedFromBroadParent`。
3. 把 `t1_codec.go` 的 `zstdFrameExtent` 纳入长期 fuzz 语料；跟踪 vendor 依赖安全通告，任何升级都重跑 KAT/独立复核并更新本报告。
4. 若未来要更高压缩率，应单独设计新版本（如 8 MiB 块、严格限窗的 brotli 包装、修复后的 xz），不允许在当前 T1 内接受未冻结的 codec/窗口。
