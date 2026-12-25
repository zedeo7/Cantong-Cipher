#!/usr/bin/env python3
"""Bit-weight relaxation of B_bit(Lambda) with exact per-line support-weight cuts.

Variables per layer t=0..3 and byte p: activity a[t][p] in {0,1}, bit weight
w[t][p] integer 0..8 (a<=w<=8a).  Per transition t=0,1,2 and each of 16 lines:
z, a_in/a_out <= z, s_in+s_out >= 5 z (MDS support), and the exact per-line
cut  w_in+w_out >= f(s_in,s_out), where f is the min bit-weight sum of the
4-byte M map over inputs with exactly s_in/s_out nonzero bytes (computed
exactly by CP-SAT in line_weight_table.py).  f is enforced through binary
pattern indicators p_{u,v} (sum p = z, s_in=sum u p, s_out=sum v p).

The model is a RELAXATION of the true problem (every real x gives a feasible
vector), so its optimum is a valid lower bound on B_bit.  A second, weaker
variant only uses the unconditional bit branch number >= 6 (no support table)
for comparison; and a variant with the single extra cut for pattern (4,1).
"""
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "_pydeps"))
import highspy

F = {
    (1, 4): 6, (2, 3): 6, (2, 4): 8, (3, 2): 6, (3, 3): 8, (3, 4): 10,
    (4, 1): 12, (4, 2): 8, (4, 3): 10, (4, 4): 8,
}


def idx(mode, line, row):
    if mode == 0:
        return 16 * row + 4 * (line >> 2) + (line & 3)
    if mode == 1:
        return 16 * (line >> 2) + 4 * row + (line & 3)
    return 16 * (line >> 2) + 4 * (line & 3) + row


def build(variant, time_limit=600.0, threads=8):
    h = highspy.Highs()
    h.setOptionValue("output_flag", False)
    h.setOptionValue("time_limit", time_limit)
    h.setOptionValue("threads", threads)
    h.setOptionValue("random_seed", 1)
    h.setOptionValue("mip_rel_gap", 0.0)

    a = [[h.addVariable(lb=0, ub=1, obj=0, type=highspy.HighsVarType.kInteger,
                        name=f"a{t}_{p:02d}") for p in range(64)] for t in range(4)]
    w = [[h.addVariable(lb=0, ub=8, obj=(1 if t in (0, 3) else 0),
                        type=highspy.HighsVarType.kInteger,
                        name=f"w{t}_{p:02d}") for p in range(64)] for t in range(4)]
    for t in range(4):
        for p in range(64):
            h.addConstr(w[t][p] - a[t][p] >= 0)
            h.addConstr(w[t][p] - 8 * a[t][p] <= 0)
    h.changeColBounds(a[0][0].index, 1, 1)
    z = [[h.addVariable(lb=0, ub=1, obj=0, type=highspy.HighsVarType.kInteger,
                        name=f"z{t}_{l:02d}") for l in range(16)] for t in range(3)]
    for t in range(3):
        for l in range(16):
            zz = z[t][l]
            ins = [idx(t, l, r) for r in range(4)]
            outs = [idx(t, l, r) for r in range(4)]  # mode t maps the line to itself as a set
            for p in ins:
                h.addConstr(a[t][p] - zz <= 0)
            for p in outs:
                h.addConstr(a[t + 1][p] - zz <= 0)
            h.addConstr(sum(a[t][p] for p in ins) + sum(a[t + 1][p] for p in outs) - 5 * zz >= 0)
            if variant == "mds_only":
                continue
            win = sum(w[t][p] for p in ins)
            wout = sum(w[t + 1][p] for p in outs)
            sin = sum(a[t][p] for p in ins)
            sout = sum(a[t + 1][p] for p in outs)
            if variant == "branch6":
                h.addConstr(win + wout - 6 * zz >= 0)
            elif variant == "cut41":
                # e=1 if (sin,sout)=(4,1): e >= sin - sout - 2
                e = h.addVariable(lb=0, ub=1, obj=0, type=highspy.HighsVarType.kContinuous,
                                  name=f"e{t}_{l:02d}")
                h.addConstr(e - sin + sout >= -2)
                h.addConstr(win + wout - 6 * zz - 6 * e >= 0)
            elif variant == "fulltable":
                pv = {}
                for (u, v) in F:
                    pv[(u, v)] = h.addVariable(lb=0, ub=1, obj=0,
                                               type=highspy.HighsVarType.kContinuous,
                                               name=f"p{t}_{l:02d}_{u}{v}")
                h.addConstr(sum(pv.values()) - zz == 0)
                h.addConstr(sum(u * pv[(u, v)] for (u, v) in F) - sin == 0)
                h.addConstr(sum(v * pv[(u, v)] for (u, v) in F) - sout == 0)
                h.addConstr(win + wout - sum(F[(u, v)] * pv[(u, v)] for (u, v) in F) >= 0)
            else:
                raise ValueError(variant)
    return h


def run(variant, time_limit=600.0):
    h = build(variant, time_limit)
    t0 = datetime.now(timezone.utc)
    h.run()
    info = h.getInfo()
    st = h.modelStatusToString(h.getModelStatus())
    out = {
        "variant": variant, "status": st, "objective": info.objective_function_value,
        "dual_bound": info.mip_dual_bound, "gap": info.mip_gap, "nodes": info.mip_node_count,
        "rows": h.getNumRow(), "cols": h.getNumCol(), "time_limit": time_limit,
        "start_utc": t0.isoformat(),
    }
    sol = h.getSolution()
    if len(sol.col_value) == h.getNumCol():
        cv = sol.col_value
        # recover a/w from a fresh build (same column order) to diagnose
        h2 = build(variant, time_limit)
        # column order: a 0..255, w 256..511, then z, then cut aux.
        a_sum = [sum(round(cv[t * 64 + p]) for p in range(64)) for t in range(4)]
        w_sum = [sum(cv[256 + t * 64 + p] for p in range(64)) for t in range(4)]
        out["sum_a"] = a_sum
        out["sum_w"] = w_sum
        out["a0"] = "".join(str(int(round(cv[p]))) for p in range(64))
        out["a3"] = "".join(str(int(round(cv[192 + p]))) for p in range(64))
        out["w0"] = [round(cv[256 + p], 3) for p in range(64)]
        out["w3"] = [round(cv[256 + 192 + p], 3) for p in range(64)]
        del h2
    (HERE / f"bit_weight_relax_{variant}_results.json").write_text(json.dumps(out, indent=2))
    print(json.dumps(out, indent=2), flush=True)
    return out


if __name__ == "__main__":
    variants = sys.argv[1:] or ["mds_only", "branch6", "cut41", "fulltable"]
    for v in variants:
        run(v, float(sys.argv[0]) if False else 600.0)
