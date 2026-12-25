"""Aggregate LP/ILP relaxation with FULL per-line (bytewt_in, bytewt_out, bitwt_in, bitwt_out) types.

Each mode line is a codeword of C_M.  Full type set per byte-weight pair (a,b) is exhaustive
(mds_line_types_full.json, plus mds_line_types_44.json for (4,4)).  Counts cnt_l[t]>=0 of
line types in the 16 lines of transition l must satisfy:
    sum_t cnt_l[t] = 16,
    byte weight of a state = sum over its left lines of b = sum over its right lines of a,
    bit weight of a state = sum over left lines of d = sum over right lines of c.
These are necessary conditions for any real codeword.  Objective min B0+B3.
If the (relaxed) optimum is >=32, B_bit>=32 follows.  This script records the actual optimum.
"""
import json, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "_pydeps"))
import highspy

ZERO = (0, 0, 0, 0)


def load_types():
    d = json.loads((HERE / "mds_line_types_full.json").read_text())
    types = {ZERO}
    for k, pairs in d.items():
        a, b = map(int, k.split(","))
        for c, dd in pairs:
            types.add((a, b, int(c), int(dd)))
    p44 = HERE / "mds_line_types_44.json"
    if p44.exists():
        S = json.loads(p44.read_text())["pairs"]
        src = "exact 2^32 enumeration"
    else:
        S = [(c, dd) for c in range(4, 33) for dd in range(4, 33) if c + dd >= 8]
        src = "SUPERSET 4<=c,d<=32,c+d>=8 (exact enumeration not yet available)"
    for c, dd in S:
        types.add((4, 4, int(c), int(dd)))
    return sorted(types), src


def solve(integer):
    types, src = load_types()
    T = len(types)
    print("types", T, "integer", integer, "44 src", src, flush=True)
    h = highspy.Highs()
    h.setOptionValue("output_flag", False)
    h.setOptionValue("threads", 4)
    h.setOptionValue("time_limit", 120.0)
    h.setOptionValue("random_seed", 1)
    def var(lb, ub, obj=0.0, int_=False):
        return h.addVariable(lb=lb, ub=ub, obj=obj,
                             type=highspy.HighsVarType.kInteger if int_ else highspy.HighsVarType.kContinuous)
    cnt = [[var(0, 16, 0, integer) for _ in range(T)] for _ in range(3)]
    # state l byte weights S_l and bit weights B_l derived from lines
    for l in range(3):
        h.addConstr(sum(cnt[l]) == 16)
    # consistency of state 1 and 2 byte weights
    for l in (1, 2):
        h.addConstr(sum(types[i][1] * cnt[l - 1][i] for i in range(T)) ==
                    sum(types[i][0] * cnt[l][i] for i in range(T)))
        h.addConstr(sum(types[i][3] * cnt[l - 1][i] for i in range(T)) ==
                    sum(types[i][2] * cnt[l][i] for i in range(T)))
    # nonzero
    h.addConstr(sum(types[i][0] * cnt[0][i] for i in range(T)) >= 1)
    h.addConstr(sum(types[i][1] * cnt[2][i] for i in range(T)) >= 1)
    # objective: B0 + B3
    obj_expr = None
    for i in range(T):
        h.changeColCost(cnt[0][i], types[i][2])
        h.changeColCost(cnt[2][i], types[i][3])
    h.run()
    info = h.getInfo()
    res = {"status": h.modelStatusToString(h.getModelStatus()), "objective": info.objective_function_value,
           "dual_bound": info.mip_dual_bound, "gap": info.mip_gap, "n_types": T, "type44_source": src,
           "integer": integer}
    sol = h.getSolution()
    if len(sol.col_value) == h.getNumCol():
        res["S"] = [sum(types[i][0] * round(sol.col_value[cnt[0][i].index], 3) for i in range(T)),
                    sum(types[i][1] * round(sol.col_value[cnt[0][i].index], 3) for i in range(T)),
                    sum(types[i][1] * round(sol.col_value[cnt[1][i].index], 3) for i in range(T)),
                    sum(types[i][1] * round(sol.col_value[cnt[2][i].index], 3) for i in range(T))]
        res["B"] = [sum(types[i][2] * round(sol.col_value[cnt[0][i].index], 3) for i in range(T)),
                    sum(types[i][3] * round(sol.col_value[cnt[0][i].index], 3) for i in range(T)),
                    sum(types[i][3] * round(sol.col_value[cnt[1][i].index], 3) for i in range(T)),
                    sum(types[i][3] * round(sol.col_value[cnt[2][i].index], 3) for i in range(T))]
        res["counts_nonzero"] = {str(l): {str(types[i]): round(sol.col_value[cnt[l][i].index], 3)
                                           for i in range(T) if sol.col_value[cnt[l][i].index] > 1e-6} for l in range(3)}
    return res


if __name__ == "__main__":
    out = {"LP": solve(False), "MILP": solve(True)}
    (HERE / "full_type_relaxation.json").write_text(json.dumps(out, indent=1))
    print(json.dumps(out, indent=1))
