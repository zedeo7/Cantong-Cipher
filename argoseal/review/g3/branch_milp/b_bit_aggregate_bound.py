#!/usr/bin/env python3
"""A certified lower bound for B_bit(Lambda) strictly stronger than B_byte=20.

Relaxation.  For each transition (mode) the 64 bytes split into 16 independent
4-byte lines, each acted on by the AES MDS matrix M.  For one line let
(sb,tb) be the numbers of nonzero input/output bytes and (sbit,tbit) the
input/output bit weights.  We use only the following *valid* per-line facts:

  (1) sb=0 => tb=0; sb>0 => sb,tb in {1..4} and sb+tb >= 5   (M is MDS);
  (2) sb <= sbit <= 8 sb and tb <= tbit <= 8 tb;
  (3) sb>0 => sbit + tbit >= 6   (exact bit branch number of the line map;
      proved by exhaustive enumeration in line_bit_branch.py: no nonzero
      line input has popcount(v)+popcount(Mv) <= 5, and a weight-6 line
      witness exists).

Let x_{sb,tb} be the number of lines of type (sb,tb) in a transition.  Summing
(1)-(3) over the 16 lines of each transition gives a small MILP in integers
B_l (total nonzero bytes in layer l), W_l (total bit weight) and x_{sb,tb}.
Its feasible set is a relaxation of all real x and Lambda x, so its optimum
is a valid lower bound on B_bit(Lambda).  (No parity/GF(2) equation is
modelled here; that is why this is only a lower bound.)
"""
import json, os, sys, time
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "review", "g3", "_pydeps"))
import numpy as np
import highspy

TYPES = [(0, 0)] + [(sb, tb) for sb in range(1, 5) for tb in range(1, 5) if sb + tb >= 5]


def solve(d_line=6, time_limit=120.0, log=True):
    # vars: B0..B3 (4), W0..W3 (4), then for l=0..2 x[l][type] (3*11=33)
    nT = len(TYPES)
    NV = 8 + 3 * nT
    def Bv(l): return l
    def Wv(l): return 4 + l
    def Xv(l, t): return 8 + l * nT + t
    h = highspy.Highs()
    h.setOptionValue("output_flag", bool(log))
    h.setOptionValue("time_limit", float(time_limit))
    h.setOptionValue("mip_rel_gap", 0.0)
    h.setOptionValue("mip_abs_gap", 0.0)
    h.setOptionValue("random_seed", 0)
    lo = np.zeros(NV); hi = np.zeros(NV)
    for l in range(4):
        hi[Bv(l)] = 64.0; hi[Wv(l)] = 512.0
    for l in range(3):
        for t in range(nT):
            hi[Xv(l, t)] = 16.0
    h.addVars(NV, lo, hi)
    for j in range(NV):
        h.changeColIntegrality(j, highspy.HighsVarType.kInteger)
    for l in range(4):
        h.changeColCost(Wv(l), 1.0) if l in (0, 3) else None
    rows = []
    # B0 >= 1 (x != 0)
    rows.append(([Bv(0)], [1.0], 1.0, highspy.kHighsInf))
    for l in range(3):
        # sum of type counts = 16
        rows.append(([Xv(l, t) for t in range(nT)], [1.0] * nT, 16.0, 16.0))
        # B_l = sum sb x ; B_{l+1} = sum tb x
        rows.append(([Bv(l)] + [Xv(l, t) for t in range(nT)],
                     [-1.0] + [float(TYPES[t][0]) for t in range(nT)], 0.0, 0.0))
        rows.append(([Bv(l + 1)] + [Xv(l, t) for t in range(nT)],
                     [-1.0] + [float(TYPES[t][1]) for t in range(nT)], 0.0, 0.0))
    for l in range(4):
        # B_l <= W_l <= 8 B_l
        rows.append(([Wv(l), Bv(l)], [1.0, -1.0], 0.0, highspy.kHighsInf))
        rows.append(([Wv(l), Bv(l)], [1.0, -8.0], -highspy.kHighsInf, 0.0))
    for l in range(3):
        # W_l + W_{l+1} >= d_line * (# active lines)
        rows.append(([Wv(l), Wv(l + 1)] + [Xv(l, t) for t in range(nT)],
                     [1.0, 1.0] + [-float(d_line) if TYPES[t] != (0, 0) else 0.0 for t in range(nT)],
                     0.0, highspy.kHighsInf))
    starts = np.zeros(len(rows) + 1, dtype=np.int32)
    index = []; value = []; rlo = []; rhi = []
    for r, (idx, val, a, b) in enumerate(rows):
        starts[r] = len(index)
        index.extend(idx); value.extend(val); rlo.append(a); rhi.append(b)
    starts[len(rows)] = len(index)
    h.addRows(len(rows), np.array(rlo), np.array(rhi), len(index), starts,
              np.array(index, dtype=np.int32), np.array(value, dtype=np.float64))
    t0 = time.time()
    h.run()
    dt = time.time() - t0
    info = h.getInfo()
    st = h.modelStatusToString(h.getModelStatus())
    out = {"status": st, "d_line": d_line, "objective": info.objective_function_value,
           "dual_bound": info.mip_dual_bound, "gap": info.mip_gap, "time_s": dt,
           "nodes": info.mip_node_count, "solver": "HiGHS " + h.version(),
           "types": TYPES}
    if st == "Optimal":
        v = list(h.getSolution().col_value)
        out["B"] = [v[Bv(l)] for l in range(4)]
        out["W"] = [v[Wv(l)] for l in range(4)]
        out["x_by_transition"] = [[int(round(v[Xv(l, t)])) for t in range(nT)] for l in range(3)]
    return out


if __name__ == "__main__":
    d = int(sys.argv[1]) if len(sys.argv) > 1 else 6
    res = solve(d_line=d)
    print(json.dumps(res, indent=2))
    with open(os.path.join(HERE, f"b_bit_aggregate_bound_d{d}.json"), "w", encoding="utf-8") as f:
        json.dump(res, f, indent=2)
