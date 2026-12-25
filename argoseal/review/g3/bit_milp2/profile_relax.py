#!/usr/bin/env python3
"""Relaxation of B_bit using the exact single-line bit-weight profile F(s,t).

Layers 0..3, per byte: activity a[l][i] in {0,1}, bit weight w[l][i] in [0,8],
  a <= w <= 8a.
Per line (l,q) (4 bytes ii): indicator y[s,t] over the allowed activity-count
pairs with s+t>=5, s,t>=1, and
    sum y = 1,  sum s*y = sum a_in,  sum t*y = sum a_out,
    sum w_in + sum w_out >= sum F[s,t] y.
Objective min sum w[0] + sum w[3].  WLOG a[0][0]=1.
Every real x gives a feasible point (a=activity, w=Hamming byte weight,
y=its (s,t) pair; F is the exact min for that count), so the optimum is a
sound lower bound for B_bit.  No GF(2) parity is imposed in this relaxation.
"""
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "_pydeps"))

from spec_lambda import ids, lam_layers, witness32  # noqa: E402


def load_F():
    with open(os.path.join(HERE, "line_profile.json"), encoding="utf-8") as f:
        d = json.load(f)
    F = {}
    for k, v in d["F"].items():
        s, t = map(int, k.split(","))
        F[(s, t)] = int(v)
    # a line with all-zero input has all-zero output: the (0,0) pair is both possible
    # and costs zero.  Omitting it would force every one of the 48 lines active and
    # is NOT a valid relaxation (the 32 witness has only 2 active lines in layer 0->1).
    F[(0, 0)] = 0
    return F


def run(tag, time_limit=600.0, threads=8, log=True, with_F=True, K=None):
    import numpy as np
    import highspy

    F = load_F()
    pairs = sorted(F)
    na = 256
    nw = 256
    NY = len(pairs)
    NV = na + nw + 48 * NY

    def A(l, i):
        return l * 64 + i

    def W(l, i):
        return na + l * 64 + i

    def Y(l, q, p):
        return na + nw + (l * 16 + q) * NY + p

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
        h.changeColCost(W(3, i), 1.0)
    rows = []

    def add(idx, val, a, b):
        rows.append((idx, val, a, b))

    add([A(0, 0)], [1.0], 1.0, 1.0)
    for l in range(4):
        for i in range(64):
            add([W(l, i), A(l, i)], [1.0, -1.0], 0.0, highspy.kHighsInf)
            add([W(l, i), A(l, i)], [1.0, -8.0], -highspy.kHighsInf, 0.0)
    for l in range(3):
        for q in range(16):
            ii = ids(l, q)
            ys = [Y(l, q, p) for p in range(NY)]
            add([Y(l, q, p) for p in range(NY)], [1.0] * NY, 1.0, 1.0)
            # sum s*y - sum a_in = 0
            add(ys + [A(l, i) for i in ii],
                [float(pairs[p][0]) for p in range(NY)] + [-1.0] * 4, 0.0, 0.0)
            add(ys + [A(l + 1, i) for i in ii],
                [float(pairs[p][1]) for p in range(NY)] + [-1.0] * 4, 0.0, 0.0)
            if with_F:
                add([W(l, i) for i in ii] + [W(l + 1, i) for i in ii] + ys,
                    [1.0] * 8 + [-float(F[p]) for p in pairs], 0.0, highspy.kHighsInf)
            else:
                add([W(l, i) for i in ii] + [W(l + 1, i) for i in ii] + ys,
                    [1.0] * 8 + [-6.0] * NY, 0.0, highspy.kHighsInf)
    if K is not None:
        add([W(0, i) for i in range(64)] + [W(3, i) for i in range(64)],
            [1.0] * 128, -highspy.kHighsInf, float(K))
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
           "num_nz": h.getNumNz(), "with_F": with_F, "K": K, "F": {f"{s},{t}": v for (s, t), v in F.items()}}
    if st == "Optimal":
        v = list(h.getSolution().col_value)
        w = [[int(round(v[W(l, i)])) for i in range(64)] for l in range(4)]
        a = [[int(round(v[A(l, i)])) for i in range(64)] for l in range(4)]
        out.update({"layer_bit_weights": [sum(x) for x in w],
                    "layer_byte_weights": [sum(x) for x in a],
                    "objective_from_solution": sum(w[0]) + sum(w[3]),
                    "a_patterns": ["".join(map(str, row)) for row in a],
                    "w_patterns": ["".join(map(str, row)) for row in w]})
    print(json.dumps(out, indent=2))
    with open(os.path.join(HERE, tag + ".json"), "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2)
    return out


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--tag", default="profile_relax")
    ap.add_argument("--time", type=float, default=600.0)
    ap.add_argument("--threads", type=int, default=8)
    ap.add_argument("--no-log", action="store_true")
    ap.add_argument("--no-F", action="store_true")
    ap.add_argument("--K", type=int, default=None)
    args = ap.parse_args()
    run(args.tag, time_limit=args.time, threads=args.threads, log=not args.no_log,
        with_F=not args.no_F, K=args.K)
