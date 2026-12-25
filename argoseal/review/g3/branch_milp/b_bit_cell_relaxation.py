#!/usr/bin/env python3
"""Lower bound for B_bit(Lambda) from the *positional* activity relaxation plus
per-byte bit weights and the exact line bit-branch-number inequality.

Variables:
  a[l,i] in {0,1}  : byte i of layer l is nonzero
  w[l,i] in {0..8} : Hamming weight of that byte, with a[l,i] <= w[l,i] <= 8 a[l,i]
  z[l,q] in {0,1}  : OR of the 4 input-activity bits of line q in transition l
Constraints per line q of transition l:
  z <-> OR(a_in), a_out <= z,
  sum(a_in)+sum(a_out) >= 5 z                  (M is MDS, byte weight)
  sum(w_in)+sum(w_out) >= 6 z                  (exact bit branch number of a
                                                4-byte line is 6, see line_bit_branch.py)
Objective min sum_i w[0,i] + sum_i w[3,i]; WLOG a[0,0]=1.
Every real x gives a feasible assignment (w=byte Hamming weights, a=activity,
z=line activity), hence the MILP optimum is a sound lower bound for B_bit.
This is a relaxation: no GF(2) linear (parity) equations are imposed.
"""
import json, os, sys, time
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(ROOT, "review", "g3", "_pydeps"))
import numpy as np
import highspy
import b_byte_milp as B

D_LINE = 6


def build(d_line=D_LINE, fix0=True, K=None, time_limit=600.0, threads=None, log=True,
          extra_tradeoff=None):
    NV = 512 + 48
    def av(l, i): return l * 64 + i
    def wv(l, i): return 256 + l * 64 + i
    def zv(l, q): return 512 + l * 16 + q
    h = highspy.Highs()
    h.setOptionValue("output_flag", bool(log))
    if threads is not None:
        h.setOptionValue("threads", int(threads))
    h.setOptionValue("time_limit", float(time_limit))
    h.setOptionValue("mip_rel_gap", 0.0)
    h.setOptionValue("mip_abs_gap", 0.0)
    h.setOptionValue("random_seed", 0)
    lo = np.zeros(NV); hi = np.ones(NV); hi[256:512] = 8.0
    h.addVars(NV, lo, hi)
    for j in range(NV):
        h.changeColIntegrality(j, highspy.HighsVarType.kInteger)
    for i in range(64):
        h.changeColCost(wv(0, i), 1.0)
        h.changeColCost(wv(3, i), 1.0)
    rows = []
    def add(idx, val, a, b):
        rows.append((idx, val, a, b))
    if fix0:
        add([av(0, 0)], [1.0], 1.0, 1.0)
    if K is not None:
        add([wv(0, i) for i in range(64)] + [wv(3, i) for i in range(64)],
            [1.0] * 128, -highspy.kHighsInf, float(K))
    for l in range(4):
        for i in range(64):
            # w >= a ; w <= 8 a
            add([wv(l, i), av(l, i)], [1.0, -1.0], 0.0, highspy.kHighsInf)
            add([wv(l, i), av(l, i)], [1.0, -8.0], -highspy.kHighsInf, 0.0)
    for l in range(3):
        for q in range(16):
            ii = B.ids(l, q)
            ain = [av(l, i) for i in ii]; aout = [av(l + 1, i) for i in ii]
            win = [wv(l, i) for i in ii]; wout = [wv(l + 1, i) for i in ii]
            z = zv(l, q)
            for v in ain:
                add([v, z], [1.0, -1.0], -highspy.kHighsInf, 0.0)
            add([z] + ain, [-1.0] + [1.0] * 4, 0.0, highspy.kHighsInf)
            for v in aout:
                add([v, z], [1.0, -1.0], -highspy.kHighsInf, 0.0)
            add(ain + aout + [z], [1.0] * 8 + [-5.0], 0.0, highspy.kHighsInf)
            add(win + wout + [z], [1.0] * 8 + [-float(d_line)], 0.0, highspy.kHighsInf)
            if extra_tradeoff is not None:
                # extra_tradeoff dict: (sb,tb) -> list of (sbit,tbit, ...) handled elsewhere
                pass
    starts = np.zeros(len(rows) + 1, dtype=np.int32)
    index = []; val = []; rlo = []; rhi = []
    for r, (idx, v, a, b) in enumerate(rows):
        starts[r] = len(index)
        index.extend(idx); val.extend(v); rlo.append(a); rhi.append(b)
    starts[len(rows)] = len(index)
    h.addRows(len(rows), np.array(rlo), np.array(rhi), len(index), starts,
              np.array(index, dtype=np.int32), np.array(val, dtype=np.float64))
    return h


def run(d_line=D_LINE, time_limit=600.0, threads=None, tag="b_bit_cell_relaxation",
        model_path=None, log=True):
    t0 = time.time()
    h = build(d_line=d_line, time_limit=time_limit, threads=threads, log=log)
    if model_path:
        h.writeModel(model_path)
    h.run()
    dt = time.time() - t0
    info = h.getInfo()
    st = h.modelStatusToString(h.getModelStatus())
    out = {"tag": tag, "solver": "HiGHS " + h.version(), "status": st, "d_line": d_line,
           "objective": info.objective_function_value, "mip_dual_bound": info.mip_dual_bound,
           "mip_gap": info.mip_gap, "nodes": info.mip_node_count, "time_s": dt,
           "time_limit_s": time_limit, "num_vars": h.getNumCol(), "num_rows": h.getNumRow(),
           "num_nz": h.getNumNz(), "model_path": model_path}
    if st == "Optimal":
        v = list(h.getSolution().col_value)
        w = [[int(round(v[256 + l * 64 + i])) for i in range(64)] for l in range(4)]
        a = [[int(round(v[l * 64 + i])) for i in range(64)] for l in range(4)]
        out["layer_bit_weights"] = [sum(x) for x in w]
        out["layer_byte_weights"] = [sum(x) for x in a]
        out["objective_from_solution"] = sum(w[0]) + sum(w[3])
        out["a_patterns"] = ["".join(map(str, row)) for row in a]
        out["w_patterns"] = ["".join(map(str, row)) for row in w]
        # check that w is consistent with a
        out["w_consistent_with_a"] = all((w[l][i] == 0) if a[l][i] == 0 else (1 <= w[l][i] <= 8)
                                         for l in range(4) for i in range(64))
    return out


if __name__ == "__main__":
    tl = float(sys.argv[1]) if len(sys.argv) > 1 else 600.0
    res = run(time_limit=tl, model_path=os.path.join(HERE, "b_bit_cell_relaxation.lp"))
    print(json.dumps(res, indent=2)[:8000])
    with open(os.path.join(HERE, "b_bit_cell_relaxation.json"), "w", encoding="utf-8") as f:
        json.dump(res, f, indent=2)
