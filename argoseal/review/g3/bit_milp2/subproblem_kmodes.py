#!/usr/bin/env python3
"""Calibration: exact bit branch number of the k-mode map M^{tensor k} for k=1,2.

k=1: 4 bytes, k=2: 16 bytes (modes 0 then 1, no sigma).  Same layered CP-SAT
encoding (XOR linearisation + byte activity + MDS + line6), minimise endpoint
bit weight (layer 0 + layer k).  k=3 on 64 bytes would be the full B_bit and is
too large for this quick calibration.
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from spec_lambda import M, MUL_SUPPORT  # noqa: E402


def idx_k(mode, line, n, k):
    # k=1: 4 bytes, mode0 lines=1; k=2: 16 bytes 4i+j, mode0 fixes j, mode1 fixes i
    if k == 1:
        return n
    if mode == 0:
        return 4 * n + line
    return 4 * line + n


def solve(k, time_limit=120.0, workers=8):
    from ortools.sat.python import cp_model
    nbytes = 4 ** k
    nlines = 4 ** (k - 1)
    m = cp_model.CpModel()
    b = [[[m.NewBoolVar(f"b_{l}_{i}_{q}") for q in range(8)] for i in range(nbytes)]
         for l in range(k + 1)]
    for l in range(k):
        for q in range(nlines):
            ii = [idx_k(l, q, n, k) for n in range(4)]
            for r in range(4):
                for bit in range(8):
                    terms = []
                    for c in range(4):
                        for j in MUL_SUPPORT[M[r][c]][bit]:
                            terms.append(b[l][ii[c]][j])
                    kk = m.NewIntVar(0, len(terms) // 2, f"k_{l}_{q}_{r}_{bit}")
                    m.Add(sum(terms) - b[l + 1][ii[r]][bit] == 2 * kk)
    a = [[m.NewBoolVar(f"a_{l}_{i}") for i in range(nbytes)] for l in range(k + 1)]
    for l in range(k + 1):
        for i in range(nbytes):
            for q in range(8):
                m.Add(a[l][i] >= b[l][i][q])
            m.Add(a[l][i] <= sum(b[l][i]))
    for l in range(k):
        for q in range(nlines):
            ii = [idx_k(l, q, n, k) for n in range(4)]
            z = m.NewBoolVar(f"z_{l}_{q}")
            for i in ii:
                m.Add(z >= a[l][i])
            m.Add(z <= sum(a[l][i] for i in ii))
            m.Add(sum(a[l][i] for i in ii) + sum(a[l + 1][i] for i in ii) >= 5 * z)
            tin = sum(b[l][i][q] for i in ii for q in range(8))
            tout = sum(b[l + 1][i][q] for i in ii for q in range(8))
            m.Add(tin + tout >= 6 * z)
    m.Add(a[0][0] == 1)
    total = sum(b[0][i][q] for i in range(nbytes) for q in range(8)) + \
        sum(b[k][i][q] for i in range(nbytes) for q in range(8))
    m.Add(total >= 1)
    m.Minimize(total)
    solver = cp_model.CpSolver()
    solver.parameters.max_time_in_seconds = float(time_limit)
    solver.parameters.num_search_workers = int(workers)
    st = solver.Solve(m)
    return {"k": k, "nbytes": nbytes, "status": solver.StatusName(st),
            "objective": solver.ObjectiveValue() if st in (cp_model.OPTIMAL, cp_model.FEASIBLE) else None,
            "best_bound": solver.BestObjectiveBound(), "wall_s": solver.WallTime(),
            "conflicts": solver.NumConflicts(), "branches": solver.NumBranches()}


if __name__ == "__main__":
    out = {}
    for k in (1, 2):
        r = solve(k, time_limit=120.0, workers=8)
        out[f"k={k}"] = r
        print(json.dumps(r), flush=True)
    with open(os.path.join(HERE, "subproblem_kmodes.json"), "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2)
