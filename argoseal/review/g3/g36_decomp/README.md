# g36_decomp — G3.6 P3 支撑主问题 + GF(2) 线性子问题（Benders）

最终报告：`review/G3.6_P3_DECOMP.md`。本目录全部为分析产物（不改生产代码）。

## 脚本

| 文件 | 作用 |
|---|---|
| `oracle.py` | 精确 GF(2) 子问题：对字节支撑对 (S,T) 求 `W(S,T)={x: supp(x)⊆S, supp(Λx)⊆T}`（行压缩高斯消元），若 dim≤22 用 Gray 码穷举全部 `2^dim−1` 个码字求 `wt(x)+wt(Λx)` 的真最小值。列矩阵与独立 SPEC 实现 `spec_lambda.lam` 交叉核对。 |
| `master_benders.py` | 主问题（HiGHS MILP，304 变量/434 行初始）：4 层字节活动 `a_l[p]` + 3×16 条 MDS 线活动 `z_l[q]`；`a_0[0]=1` WLOG；`20≤Σa_0+Σa_3≤30`；目标 min Σa_0+Σa_3。Benders 循环、no-good 子立方割、对称像割、JSONL 日志、状态/汇总 JSON。 |
| `merge_analyze.py` | 合并 run_A/B/C 的割，统计并集、轨道类、`(s,t)` 分布、重叠。输出 `merged_cuts.json`, `merged_stats.json`。 |
| `verify_merged.py` | 独立复核：对并集每条割用**列受限**的第二套秩算法重算 dim；`minw_W` 割重算 Gray 码最小值；重放 master；复算奇偶性与 32 见证/其支撑对。输出 `verify_merged_report.json`。 |
| `_probe.py`, `_symtest*.py`, `_parity.py`, `_sanity_witness.py` | 一次性小检查：见证支撑 dim、平移对称 `Λπ_d=ρ_dΛ`、列重量全奇（偶码）、见证支撑在主问题可行且子问题 min=32。 |
| `_analyze.py`, `_peek*.py`, `_rewrite.py`, `_patch*.py` | 日志统计/改写辅助（非证据）。 |

## 结果文件（最终）

- `run_A*`, `run_B*`, `run_C*`：三个 20 分钟并行 run（A: 每次最多 8 条对称像割；B: 16 条；C: 无对称像割）。
- `merged_cuts.json` / `merged_stats.json`：并集割与统计。
- `verify_merged_report.json`：独立复核结果。
- `symmetry_group.json`：64 个张量平移 π_d 的字节置换表（配合 `_symtest3.py` 的 `ρ_d=σπ_dσ^{-1}` 检查）。

## 作废/未用于证据的产物（明确隔离）

- `INVALID_sigma_unmapped_pilot1*`：首个 60 s pilot 把主问题 layer-3 支撑 U（σ 前）直接当成了 oracle 的 T（σ 后），割无效；已作废、重命名，未进入任何结论。
- `pilot2*`, `pilot3*`：修正 σ 映射/对称割/上限 30 之前的 45–60 s 试跑，只用于计时，不进入证据。
- `jitter_aborted_run_*`：带随机 tie-break 目标的试跑，主问题每次求解 ~1 s，过慢，已中止；未进入证据。

复现（Python 3.12.14，见报告 §6）：

```
python review/g3/g36_decomp/oracle.py
python review/g3/g36_decomp/master_benders.py --tag run_A --minutes 20 --dmax 22 --sym-max 8
python review/g3/g36_decomp/master_benders.py --tag run_B --minutes 20 --dmax 22 --sym-max 16
python review/g3/g36_decomp/master_benders.py --tag run_C --minutes 20 --dmax 22 --no-sym-cuts
python review/g3/g36_decomp/merge_analyze.py
python review/g3/g36_decomp/verify_merged.py
```
