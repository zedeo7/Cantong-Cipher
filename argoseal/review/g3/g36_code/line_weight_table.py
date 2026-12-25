#!/usr/bin/env python3
"""Exact min bit-weight sum per (support-count in, support-count out) for one MDS line.

f[s][t] = min wt_bit(u)+wt_bit(Mu) over u != 0 with exactly s nonzero input
bytes and exactly t nonzero output bytes.  CP-SAT (native XOR), exact.
Also brute-force crossing checks for small supports.
"""
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "_pydeps"))
from ortools.sat.python import cp_model

M = ((2, 3, 1, 1), (1, 2, 3, 1), (1, 1, 2, 3), (3, 1, 1, 2))


def gmul(a, b):
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        a <<= 1
        if a & 0x100:
            a ^= 0x11B
        b >>= 1
    return p & 0xFF


cols = [0] * 32
for c in range(4):
    for j in range(8):
        out = 0
        for r in range(4):
            for i in range(8):
                out |= ((gmul(M[r][c], 1 << j) >> i) & 1) << (8 * r + i)
        cols[8 * c + j] = out


def apply(u):
    y = 0
    for k in range(32):
        if (u >> k) & 1:
            y ^= cols[k]
    return y


def solve(sin, sout):
    model = cp_model.CpModel()
    x = [model.NewBoolVar(f"x{k}") for k in range(32)]
    y = [model.NewBoolVar(f"y{k}") for k in range(32)]
    for j in range(32):
        lits = [x[k] for k in range(32) if (cols[k] >> j) & 1]
        model.AddBoolXOr(lits + [y[j].Not()])
    b_in = [model.NewBoolVar(f"bi{c}") for c in range(4)]
    b_out = [model.NewBoolVar(f"bo{c}") for c in range(4)]
    for c in range(4):
        model.AddMaxEquality(b_in[c], x[8 * c:8 * c + 8])
        model.AddMaxEquality(b_out[c], y[8 * c:8 * c + 8])
    model.Add(sum(b_in) == sin)
    model.Add(sum(b_out) == sout)
    model.Minimize(sum(x) + sum(y))
    solver = cp_model.CpSolver()
    solver.parameters.num_search_workers = 8
    solver.parameters.max_time_in_seconds = 120.0
    st = solver.Solve(model)
    if st == cp_model.OPTIMAL:
        xv = sum(solver.Value(v) for v in x)
        yv = sum(solver.Value(v) for v in y)
        return {"status": "OPTIMAL", "value": int(solver.ObjectiveValue()), "wt_in": xv, "wt_out": yv,
                "wall": solver.WallTime()}
    return {"status": solver.StatusName(st), "wall": solver.WallTime()}


def main():
    out = {"f": {}, "witness": {}}
    # MDS: feasible (s,t): s,t>=1 and s+t>=5.  Also all-combinations for info.
    feasible = [(s, t) for s in (1, 2, 3, 4) for t in (1, 2, 3, 4) if s + t >= 5]
    for s, t in feasible:
        r = solve(s, t)
        out["f"][f"{s}_{t}"] = r
        print(s, t, r, flush=True)
    # brute force validation for the four tight patterns:
    # s=4,t=1: y is a nonzero byte in one of 4 output positions -> u = alpha * column of M^{-1}
    Minv = ((14, 11, 13, 9), (9, 14, 11, 13), (13, 9, 14, 11), (11, 13, 9, 14))
    best = None
    for t in range(4):
        # column t of M^{-1}
        col = [Minv[r][t] for r in range(4)]
        for alpha in range(1, 256):
            u = [gmul(alpha, col[r]) for r in range(4)]
            w = sum(v.bit_count() for v in u) + alpha.bit_count()
            if best is None or w < best[0]:
                best = (w, t, alpha)
    out["brute_4_1"] = best
    # brute force s=2 inputs over all 2-byte supports (all t)
    best2 = {}
    for support in [(0, 1), (0, 2), (0, 3), (1, 2), (1, 3), (2, 3)]:
        for a in range(1, 256):
            for b in range(1, 256):
                u = (a << (8 * support[0])) | (b << (8 * support[1]))
                y = apply(u)
                tt = sum(1 for c in range(4) if ((y >> (8 * c)) & 0xFF) != 0)
                w = u.bit_count() + y.bit_count()
                if tt not in best2 or w < best2[tt][0]:
                    best2[tt] = (w, support, a, b)
    out["brute_s2_by_t"] = {str(k): v for k, v in sorted(best2.items())}
    (HERE / "line_weight_table_results.json").write_text(json.dumps(out, indent=2))
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
