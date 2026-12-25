# G3.6 预登记：B_bit 六条方案并行执行（用户已批准）

日期：2026-12-25  
对象：T64-2/TEM-512 rev.1 的 `Λ_tensor` 位分支数 `B_bit(Λ)`；当前无条件 **`20 ≤ B_bit ≤ 32`、OPEN**（B_byte=20 已闭合；32 见证为位重量 22+10）。  
依据：[G3.5 BIT PLAN](../G3.5_BIT_PLAN.md) 六条方案；用户已批准“六条全部并行，优先资源给方案 1、2、3、6，方案 4、5 作为理论线同步探索，至少尝试十分钟”。  
输入：`docs/SPEC-A2.md` §5；G3.3/G3.4 的 B_byte/B_bit 模型、裁判与证书；`review/g3/referee3/`、`bit2/`、`bit_milp2/`、`referee4/`。

## 六条已批准路线（并行）

1. **P1 分层 SAT + cube-and-conquer + 证明日志**：完整 512-bit GF(2) 模型的 sound CNF/XOR，字节活性/MDS/线位分支/B_byte=20/WLOG 冗余，按字节活性/位重分 cube，穷尽并尽量导出/检查 DRUP/LRAT；SAT 立即验证，UNKNOWN 不作证明。
2. **P2 Core-guided MaxSAT**：RC2/EvalMaxSAT/Open-WBO 等，1024 个位作为单位软子句，GF(2) 硬约束（Tseitin XOR），求最小位重或 K=31 不可行性；独立验证最优/见证。
3. **P3 字节支撑主问题 + GF(2) 子问题 Benders/割平面**：利用 B_byte=20、额外位数≤11，枚举/分支字节支撑与位重轮廓；精确 GF(2) 线性子问题判不可行，加 no-good 割；终止证明或 <32 见证。
4. **P4 低符号重码字的代数/张量分类**：GF(2^8) `[128,64]` 码、MDS/张量结构，分类低字节重码字并界定位重量；理论/计算机辅助。
5. **P5 编码论/对偶 LP + 结构不等式**：Delsarte/MacWilliams、缩短/删余、对偶码/字节/MDS 结构界；或导出强割给其他路线。
6. **P6 低重见证反证式搜索**：高效位矩阵乘法 + 局部搜索/大邻域/遗传/启发式，从 32 见证和低字节重结构找 <32 的真实 x；阴性不作下界。

## 预登记判定（不得事后降低）

- 若某线给出 **K=31 UNSAT / 最优值 32** 的 sound 模型/证明（SAT 证明日志、MaxSAT 最优证书、Benders 完备割、独立第二求解器/检查器复核），且上界 32 见证已独立复算，则 **B_bit=32 可闭合**（由独立裁判确认）。  
- 若找到真实 x 使 `wt_bit(x)+wt_bit(Λx)<32`，独立 SPEC 实现复算后更新上界；之后需证明新下界才能精确闭合。  
- 若只有 timeout/UNKNOWN、松弛 SAT、抽样/阴性结果，不得写成下界；B_bit 仍 OPEN，记录最佳证据与未决项。  
- 若发现实际可利用的 T64-2 区分器/密钥恢复，G3 判 FAIL，回设计。否则 T64-2 保持 EXPERIMENTAL、suite 5、默认关闭，不改生产代码/规范/发布二进制；G3 总判定仍 PARTIAL/OPEN、NO-GO for G4。
- 每条线至少运行 10 分钟（墙钟，允许并行），总预算约 20–30 分钟；优先 P1/P2/P3/P6，P4/P5 同步理论探索；停止规则：无新进展的长 timeout 记 UNKNOWN，不无限延长同类尝试。
- 任何 SAT/UNSAT/最优性/见证结果至少独立实现或第二求解器/检查器复核；最终由独立裁判审阅。

## 产物

各线：`review/G3.6_P1_SAT.md`、`G3.6_P2_MAXSAT.md`、`G3.6_P3_DECOMP.md`、`G3.6_P4_ALGEBRA.md`、`G3.6_P5_CODE_LP.md`、`G3.6_P6_SEARCH.md`；脚本/日志/证书在 `review/g3/g36_sat/`、`g36_maxsat/`、`g36_decomp/`、`g36_algebra/`、`g36_code/`、`g36_search/`。汇总：`review/G3.6_REPORT.md`、`G3.6_REFEREE.md`。
