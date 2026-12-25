# 最终测试记录（ArgoSeal v3.0.0，A2 阶段 1）

日期：2026-12-25  
目标：`argoseal 3.0.0`（A1 v1/suite1；T1/T1X v2/suite2/3；A2-S/A2-X `ARGSEAL3` v3/suite4/5；A2-X/T64-2 rev.1 为实验）  
环境：Windows 10 19045 x64；AMD Ryzen 9 5900X（12C/24T）；Go 1.27.5（模块声明 go 1.25.0）；DSH 内置 Python 3.12.14；离线 `GOFLAGS=-mod=vendor GOPROXY=off`。

## 最终结果

| 项目 | 结果 | 文件 |
|---|---|---|
| Go 全量离线测试 | 退出 0；**943 个 pass 事件、100 个顶层 pass、1 个 skip、0 fail** | `go-test.txt`、`go-test-summary.txt` |
| `go vet -mod=vendor ./...` | 退出 0 | `go-vet.txt` |
| A1 旧 CLI 黑盒（最终 v3 二进制） | **221 PASS / 0 FAIL / 1 SKIP**，6.4 s | `cli-blackbox.txt` |
| T1/T1X CLI 黑盒（最终 v3 二进制） | **341 PASS / 0 FAIL / 0 SKIP**，约 23 s | `cli-t1-blackbox.txt` |
| A2/A2X CLI 黑盒（最终 v3 二进制） | **627 PASS / 0 FAIL / 0 SKIP**，约 20 s（46 用例 + 全局残留扫描） | `cli-a2-blackbox.txt` |
| `argoseal.exe selftest` | 退出 0；A1 + T1/T1X + A2 Vault/KEM 槽、A2-S/A2-X 往返/篡改 | `selftest.txt` |
| 独立纯 Python A2 Header/槽/KDF 复核 | 退出 0，82+ 项 PASS（带 Go helper 最多 84 项；详见报告） | `protocol-a2-upgrade.txt`；[报告](../review/A2_PROTOCOL_REVIEW.md) |
| 独立纯 Python T64-2 rev.1 复核 | 退出 0，47 项 PASS | `protocol-a2-t64-2.txt` |
| 独立纯 Python T1/T1X/T64-1 旧复核 | 退出 0（83 + 39 项 PASS，旧 KAT 不变） | `protocol-t1-kat.txt`、`protocol-t64.txt` |
| 独立 A2 安全评审 | 无 Blocker/High/Medium；1 项 Low（Vault.Close 清零说明）已修订为准确注释/文档 | [A2_SECURITY_REVIEW.md](../review/A2_SECURITY_REVIEW.md)、[A2_REMEDIATION.md](../review/A2_REMEDIATION.md) |
| T64-2 验证 harness | G0/G1 自动化实现子集与 G2 初步统计/结构观察已完成；**G3–G5 未完成，T64-2 未晋升默认** | [A2_T64_2_VALIDATION.md](../review/A2_T64_2_VALIDATION.md) |
| 离线发布构建（Windows + Linux amd64，vendor） | 退出 0，selftest 通过 | [dist/SHA256SUMS.txt](../dist/SHA256SUMS.txt) |

### 最终二进制

- Windows `dist/argoseal.exe`：5,402,112 B，SHA-256 `40f698e9121b28d9ca3c21c6c07397f0927282a3838660e68850fc79a710835a`
- Linux `dist/argoseal-linux-amd64`：5,148,832 B，SHA-256 `1c834030ad9a40eb6af57ceaf6c6327a6dd03f2314a2098d78264d527a355adb`

## 跳过项

1. Go：`TestWindowsPrivateDACLIsNotInheritedFromBroadParent` — 当前 DSH 受限沙箱不允许对临时父目录设置宽泛 Everyone DACL，无法动态测试继承；受保护 DACL 创建/主体过滤/继承/读写由 `TestWindowsPrivateDACLAtCreationAndInheritance` 覆盖。普通 Windows 令牌环境可运行该测试。
2. A1 旧 CLI：`pack rejects case-only colliding names (Case.txt vs case.txt)` — Windows 文件系统不区分大小写，不能建立仅大小写不同的两个源文件；对应恶意 tar 碰撞由 Go 测试覆盖。T1/A2 新 CLI 套件无跳过项。

## 运行方式

```powershell
# 在 argoseal 目录；依赖已 vendor，可离线
$env:GOFLAGS='-mod=vendor'; $env:GOPROXY='off'
go test -count=1 ./...
go vet ./...
.\dist\argoseal.exe selftest
python tests\test_cli.py --exe .\dist\argoseal.exe --timeout 60
python tests\test_t1_cli.py --exe .\dist\argoseal.exe --timeout 120
python tests\test_a2_cli.py --exe .\dist\argoseal.exe --timeout 150
python review\a2verify\verify_a2_vectors.py
python review\a2verify\verify_t64_2.py
```

说明：在受限 DSH 沙箱中，Python 在系统 `%TEMP%` 下创建的目录不继承沙箱写入授权，可能让嵌套临时目录失败；本次三套 CLI 测试把 `TEMP`/`TMP` 指向工作区内由 PowerShell 创建、可继承权限的 `argoseal\clitmp` 后运行，结束即清理。这是宿主权限现象，不是 ArgoSeal 缺陷。普通用户环境直接使用系统临时目录即可。

## 与 A2 阶段 1 相关的验证结论

- **A2-S**：Vault/接收者/多槽/跨格式互拒/Header 字节绑定/压缩帧/严格解码/包安全/失败不提交均通过 Go 与独立 A2 CLI 套件；独立协议复核确认向量，但未独立实现 X-Wing 解封装，也未做真实归档端到端协议认证（见 [A2_PROTOCOL_REVIEW.md](../review/A2_PROTOCOL_REVIEW.md) §5）。
- **T64-2 rev.1**：KAT/正逆/尾部/输入不变/边界/独立 Python 对拍通过；G2 的统计/对称性探针只有限样本；**G3–G5 未完成**。T64-2 仍显式实验，不声称安全、不默认。
- **T64 rev.0 发现**：`P_T(0)=0` 的结构性零固定点被 G0/G2 对拍发现并修订为 rev.1（公开 RC0/RC1/C20c）；旧 KAT 仅保留为历史，不在 rev.1 期望中。

## 未自动化 / 未验证

真实终端无回显口令输入（Windows 控制台 / Linux TTY）；真实 Linux/macOS 上的完整 CLI；真实跨账户 Windows 宽泛父目录 ACL 读取；外部正式密码学审计；T64-2 G3–G5；独立 X-Wing 解封装端到端；跨设备性能。详见 [A2_REMEDIATION.md](../review/A2_REMEDIATION.md) 与 [A2_T64_2_VALIDATION.md](../review/A2_T64_2_VALIDATION.md)。

> 历史日志：`protocol-kat.txt` 是 A1 v1.0.0 初始记录；`go-test.txt` 等已更新为 v3 最终值。`protocol-t1-kat.txt`/`protocol-t64.txt` 为 v2 的 T1/T64-1 复核（v3 回归仍通过）。
