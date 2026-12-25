#!/usr/bin/env python3
"""Stronger relaxation: profile constraints on the full subset-state cube.

States S subset of {0,1,2}: X_S = (prod_{m in S} M_m) x.  For each edge
S -> S u {m} the map is one mode (M along the 16 lines of mode m).  For each
line we impose the exact single-line profile F(s,t) on (activity, bit weight):
    y[S,m,q,(s,t)] binary, sum y = 1,
    sum s*y = sum_{i in line} a[S][i],  sum t*y = sum a[S u {m}][i],
    sum w[S][in] + sum w[S u {m}][out] >= sum F(s,t) y.
a<=w<=8a; objective sum_i w[empty][i] + sum_i w[full][i] (= wt(x)+wt(Tx)).
WLOG a[empty][0]=1.  Includes all-zero lines via pair (0,0), F=0.
Every real x yields a feasible point => the optimum is a sound lower bound.
No GF(2) parity is imposed: it is an LP/MILP relaxation.
"""
import argparse
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "_pydeps"))
from spec_lambda import ids  # noqa: E402


def load_F():
    with open(os.path.join(HERE, "line_profile.json"), encoding="utf-8") as f:
        d = json.load(f)
    F = {tuple(map(int, k.split(","))): int(v) for k, v in d["F"].items()}
    F[(0, 0)] = 0
    return F


def run(tag, time_limit=600.0, threads=4, log=True):
    import numpy as np
    import highspy

    F = load_F()
    pairs = sorted(F)
    NP = len(pairs)
    states = list(range(8))
    edges = [(S, m) for S in states for m in range(3) if not (S >> m) & 1]
    ne = len(edges)
    na = nw = 8 * 64  # 512 each
    NY = ne * 16 * NP

    def A(S, i):
        return S * 64 + i

    def W(S, i):
        return na + S * 64 + i

    def Y(e, q, p):
        return na + nw + (e * 16 + q) * NP + p

    NV = na + nw + NY
    h = highspy.Highs()
    h.setOptionValue("output_flag", bool(log))
    h.setOptionValue("threads", int(threads))
    h.setOptionValue("time_limit", float(time_limit))
    h.setOptionValue("mip_rel_gap", 0.0)
    h.setOptionValue("mip_abs_gap", 0.0)
    lo = np.zeros(NV)
    hi = np.ones(NV)
    hi[na:na + nw] = 8.0
    h.addVars(NV, lo, hi)
    for j in range(NV):
        h.changeColIntegrality(j, highspy.HighsVarType.kInteger)
    for i in range(64):
        h.changeColCost(W(0, i), 1.0)
        h.changeColCost(W(7, i), 1.0)
    rows = []

    def add(idx, val, a, b):
        rows.append((idx, val, a, b))

    add([A(0, 0)], [1.0], 1.0, 1.0)
    for S in states:
        for i in range(64):
            add([W(S, i), A(S, i)], [1.0, -1.0], 0.0, highspy.kHighsInf)
            add([W(S, i), A(S, i)], [1.0, -8.0], -highspy.kHighsInf, 0.0)
    for e, (S, m) in enumerate(edges):
        S2 = S | (1 << m)
        for q in range(16):
            ii = ids(m, q)
            ys = [Y(e, q, p) for p in range(NP)]
            add(ys, [1.0] * NP, 1.0, 1.0)
            add(ys + [A(S, i) for i in ii],
                [float(pairs[p][0]) for p in range(NP)] + [-1.0] * 4, 0.0, 0.0)
            add(ys + [A(S2, i) for i in ii],
                [float(pairs[p][1]) for p in range(NP)] + [-1.0] * 4, 0.0, 0.0)
            add([W(S, i) for i in ii] + [W(S2, i) for i in ii] + ys,
                [1.0] * 8 + [-float(F[p]) for p in pairs], 0.0, highspy.kHighsInf)
    # explicit (trivially valid) endpoint byte lower bound 20
    add([A(0, i) for i in range(64)] + [A(7, i) for i in range(64)], [1.0] * 128,
        20.0, highspy.kHighsInf)
    starts = np.zeros(len(rows) + 1, dtype=np.int32)
    index = []
    value = []
    rlo = []
    rhi = []
    for r, (idx, val, a, b) in enumerate(rows):
        starts[r] = len(index)
        index.extend(idx)
        value.extend(val)
        rlo.append(a)
        rhi.append(b)
    starts[len(rows)] = len(index)
    h.addRows(len(rows), np.array(rlo), np.array(rhi), len(index), starts,
              np.array(index, dtype=np.int32), np.array(value, dtype=np.float64))
    t0 = time.time()
    h.run()
    dt = time.time() - t0
    info = h.getInfo()
    st = h.modelStatusToString(h.getModelStatus())
    out = {"tag": tag, "solver": "HiGHS " + h.version(), "status": st,
           "objective": info.objective_function_value, "mip_dual_bound": info.mip_dual_bound,
           "mip_gap": info.mip_gap, "nodes": info.mip_node_count, "time_s": dt,
           "time_limit_s": time_limit, "num_vars": h.getNumCol(), "num_rows": h.getNumRow(),
           "num_nz": h.getNumNz(), "with_F": True, "states": 8, "edges": ne}
    if st == "Optimal":
        v = list(h.getSolution().col_value)
        w = [[int(round(v[W(S, i)])) for i in range(64)] for S in states]
        a = [[int(round(v[A(S, i)])) for i in range(64)] for S in states]
        out.update({"state_bit_weights": [sum(x) for x in w],
                    "state_byte_weights": [sum(x) for x in a],
                    "objective_from_solution": sum(w[0]) + sum(w[7])})
    print(json.dumps(out, indent=2))
    with open(os.path.join(HERE, tag + ".json"), "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2)
    return out


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--tag", default="profile_cube_relax")
    ap.add_argument("--time", type=float, default=600.0)
    ap.add_argument("--threads", type=int, default=4)
    ap.add_argument("--no-log", action="store_true")
    args = ap.parse_args()
    run(args.tag, time_limit=args.time, threads=args.threads, log=not args.no_log)
