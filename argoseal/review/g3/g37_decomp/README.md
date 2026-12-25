# G3.7 P3 — layer-projection (rank-aware) Benders artifacts

此目录只含 G3.7 P3 接续分析产物，未改生产代码、SPEC、KAT 或他人报告。

## 权威结果文件

- `v3_cp_sym8_*`、`v3_cp_sym16_*`、`v3_highs_sym8_*`：三个有效运行（18 分钟预算，按 lead 收尾指令在最后保存的检查点停止）的逐迭代 JSONL、`state.json`、`summary.json`、控制台日志。
- `v3_*_state.json` 中的 `cuts` 是完整割表（含 G3.6 的 13,067 条种子割与本轮新增割及翻译像）。
- `indep_verify_report.json`：第二套 GF(2) 实现逐条复核（种子割 + 本轮新增并集）、日志计数一致性。
- `union_replay_quick.json`：CP-SAT 对合并 23,993 行割集的重放（Optimal 20，2.08 s）；收尾时未再跑 HiGHS 合并重放。
- `*.log`：各次运行／复核控制台记录。

## 代码

- `strong_lib.py`：分层 GF(2) 子空间 oracle（所有 11 个层子集）和 HiGHS 主问题。
- `cpsat_master.py`：同一主问题的 CP-SAT 实现。每次 solve 用全部累计割重建新 `CpModel`/`CpSolver`，不做增量复用。
- `run_layered.py`：本轮主循环。每个 master 最优点检查全部层子集；`dim=0` 的包含极小层子集加 no-good 割；包含层 0、3 的 `dim<=22` 子空间用 Gray 码穷举，精确最小端点位重 `>30` 也加割；`dim>22` 仅记 OPEN，绝不加割。
- `indep_verify.py`：不导入 `strong_lib` oracle，独立重建四层 GF(256) 映射、以未压缩 512-bit 消元重算每个割（含所有对称像），并重放合并割主问题。
- `probe_seed.py`、`smoke_fix_*`：种子主问题剖析和修正后一分钟 smoke（536 条新割独立复核 0 bad）。

## 快速复核

```powershell
$py = 'C:\Users\Administrator\.dsh\dsh-runtimes\dsh-primary-runtime\dependencies\python\python.exe'
& $py -u review/g3/g37_decomp/indep_verify.py
```

## 过程纠错（已隔离）

`_invalid_runner_logs/` 是早期试跑和已废弃 runner 的输出，**不得引用**。早期 `add_one()` 把对称像写入 `seen`/割表，却漏插对应 master 行，导致 master 返回一个已被“记录但未加入模型”的对称像排除的候选并在若干轮后假性 stall。修正后每个新像都立即插入 master（CP-SAT 还改为每次重建新模型）；`smoke_fix` 与三个 `v3_*` 长跑均使用修正版。无效日志只用于说明纠错，不用于任何计数或结论。
