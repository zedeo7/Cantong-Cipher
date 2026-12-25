"""Aggregate relaxation over per-line binary-weight types.

Each of the 3*16 = 48 mode lines of an actual codeword is a codeword of the [8,4,5] MDS code
C_M={(u,Mu)}.  Its type is (a,b)=(bytewt(u),bytewt(Mu)); the line contributes at least
m(a,b)=min bitwt(u)+bitwt(Mu) over that type (computed exactly in mds_line_types.py).
Mixing the 16 lines of each mode gives:  B_l+B_{l+1} >= sum_{a,b} m(a,b)*cnt_l[a,b],
where B_l is the bit weight of state l and s_l=sum a*cnt_l=sum b*cnt_{l-1} its byte weight.
This is a valid relaxation of any real codeword (in particular of any with B_0+B_3<=31).
Solved as LP and as integer program; if the optimum were >=32 the bound would close B_bit.
"""
import json, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "_pydeps"))
import highspy


def load_m():
    d = json.loads((HERE / "mds_line_types.json").read_text())
    m = {}
    for k, v in d["m"].items():
        a, b = map(int, k.split(","))
        m[(a, b)] = v["m"]
    return m


def solve(integer=True):
    m = load_m()
    types = [(0, 0)] + [(a, b) for a in range(1, 5) for b in range(1, 5) if a + b >= 5]
    h = highspy.Highs()
    h.setOptionValue("output_flag", False)
    h.setOptionValue("time_limit", 60.0)
    h.setOptionValue("threads", 4)

    def var(lb, ub, obj=0, int_=False, name=""):
        return h.addVariable(lb=lb, ub=ub, obj=obj, type=highspy.HighsVarType.kInteger if int_ else highspy.HighsVarType.kContinuous, name=name)

    cnt = [[var(0, 16, 0, integer, f"cnt_{l}_{a}_{b}") for (a, b) in types] for l in range(3)]
    B = [var(0, 64 * 8, 1 if l in (0, 3) else 0, integer, f"B{l}") for l in range(4)]
    S = [var(0, 64, 0, True, f"S{l}") for l in range(4)]
    for l in range(3):
        h.addConstr(sum(cnt[l]) == 16)
    for l in range(3):
        # S_l = sum a cnt_l ; S_{l+1}=sum b cnt_l
        h.addConstr(S[l] - sum(a * cnt[l][i] for i, (a, b) in enumerate(types)) == 0)
        h.addConstr(S[l + 1] - sum(b * cnt[l][i] for i, (a, b) in enumerate(types)) == 0)
    for l in range(3):
        h.addConstr(B[l] + B[l + 1] - sum(m[(a, b)] * cnt[l][i] for i, (a, b) in enumerate(types) if (a, b) in m) >= 0)
    for l in range(4):
        h.addConstr(B[l] - S[l] >= 0)
    # test bound without and with cap S0+S3<=31
    results = {}
    for cap in (None, 31):
        h2 = highspy.Highs()
        h2.setOptionValue("output_flag", False)
        h2.setOptionValue("time_limit", 60.0)
        h2.setOptionValue("threads", 4)
        # rebuild (simple)
        def v2(lb, ub, obj=0, int_=False):
            return h2.addVariable(lb=lb, ub=ub, obj=obj, type=highspy.HighsVarType.kInteger if int_ else highspy.HighsVarType.kContinuous)
        cnt2 = [[v2(0, 16, 0, integer) for _ in types] for _ in range(3)]
        B2 = [v2(0, 512, 1 if l in (0, 3) else 0, integer) for l in range(4)]
        S2 = [v2(0, 64, 0, True) for _ in range(4)]
        for l in range(3):
            h2.addConstr(sum(cnt2[l]) == 16)
        for l in range(3):
            h2.addConstr(S2[l] - sum(a * cnt2[l][i] for i, (a, b) in enumerate(types)) == 0)
            h2.addConstr(S2[l + 1] - sum(b * cnt2[l][i] for i, (a, b) in enumerate(types)) == 0)
        for l in range(3):
            h2.addConstr(B2[l] + B2[l + 1] - sum(m[(a, b)] * cnt2[l][i] for i, (a, b) in enumerate(types) if (a, b) in m) >= 0)
        for l in range(4):
            h2.addConstr(B2[l] - S2[l] >= 0)
        h2.addConstr(S2[0] >= 1)
        h2.addConstr(S2[3] >= 1)
        if cap is not None:
            h2.addConstr(S2[0] + S2[3] <= cap)
        h2.run()
        info = h2.getInfo()
        res = {"status": h2.modelStatusToString(h2.getModelStatus()), "objective": info.objective_function_value,
               "dual_bound": info.mip_dual_bound, "gap": info.mip_gap, "cap": cap}
        sol = h2.getSolution()
        if len(sol.col_value) == h2.getNumCol():
            res["S"] = [round(sol.col_value[x.index]) for x in S2]
            res["B"] = [round(sol.col_value[x.index], 3) for x in B2]
            res["cnt"] = {l: {f"{types[i]}": round(sol.col_value[cnt2[l][i].index], 2) for i in range(len(types)) if sol.col_value[cnt2[l][i].index] > 1e-6} for l in range(3)}
        results[str(cap)] = res
    return results


if __name__ == "__main__":
    out = {"LP": solve(False), "MILP": solve(True)}
    (HERE / "line_type_relaxation.json").write_text(json.dumps(out, indent=1))
    print(json.dumps(out, indent=1))
