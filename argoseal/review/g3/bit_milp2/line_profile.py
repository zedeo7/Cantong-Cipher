#!/usr/bin/env python3
"""Exact bit-weight profile F(s,t) of one 4-byte MDS line of Lambda.

F(s,t) = min { wt_bit(v) + wt_bit(M v) : v in (GF(2)^8)^4, #nonzero bytes(v)=s,
               #nonzero bytes(Mv)=t }.
Model: 32 input bool bits, 32 output bool bits, XOR per output bit (linearised),
byte activity <-> OR of bits.  For every pair (s,t) with s+t>=5, s,t>=1, solve
min total bit weight with sum(a_in)=s, sum(a_out)=t.
OPTIMAL CP-SAT values are exact (model is the real line map).  F(1,4) is also
cross-checked by brute force over all 255 one-byte inputs.
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from spec_lambda import M, MUL_SUPPORT, gf_mul, ids  # noqa: E402


def build():
    from ortools.sat.python import cp_model
    m = cp_model.CpModel()
    bi = [[m.NewBoolVar(f"bi_{i}_{k}") for k in range(8)] for i in range(4)]
    bo = [[m.NewBoolVar(f"bo_{i}_{k}") for k in range(8)] for i in range(4)]
    for r in range(4):
        for k in range(8):
            terms = []
            for c in range(4):
                for j in MUL_SUPPORT[M[r][c]][k]:
                    terms.append(bi[c][j])
            kk = m.NewIntVar(0, len(terms) // 2, f"k_{r}_{k}")
            m.Add(sum(terms) - bo[r][k] == 2 * kk)
    ai = [m.NewBoolVar(f"ai_{i}") for i in range(4)]
    ao = [m.NewBoolVar(f"ao_{i}") for i in range(4)]
    for i in range(4):
        for k in range(8):
            m.Add(ai[i] >= bi[i][k])
            m.Add(ao[i] >= bo[i][k])
        m.Add(ai[i] <= sum(bi[i]))
        m.Add(ao[i] <= sum(bo[i]))
    total = sum(bi[i][k] for i in range(4) for k in range(8)) + \
        sum(bo[i][k] for i in range(4) for k in range(8))
    m.Add(total >= 1)
    m.Minimize(total)
    return m, bi, bo, ai, ao, total


def main():
    from ortools.sat.python import cp_model
    m, bi, bo, ai, ao, total = build()
    out = {"model": "single MDS line, exact bit-level", "F": {}, "status": {}}
    pairs = [(s, t) for s in range(1, 5) for t in range(1, 5) if s + t >= 5]
    for s, t in pairs:
        # fresh copy of model via proto to avoid leftover assumptions: use Clone? rebuild cheap
        m2, bi2, bo2, ai2, ao2, tot2 = build()
        m2.Add(sum(ai2) == s)
        m2.Add(sum(ao2) == t)
        solver = cp_model.CpSolver()
        solver.parameters.max_time_in_seconds = 120
        solver.parameters.num_search_workers = 8
        solver.parameters.log_search_progress = False
        st = solver.Solve(m2)
        name = solver.StatusName(st)
        out["F"][f"{s},{t}"] = int(round(solver.ObjectiveValue())) if name in ("OPTIMAL", "FEASIBLE") else None
        out["status"][f"{s},{t}"] = name
        print(s, t, out["F"][f"{s},{t}"], name, flush=True)
    # brute force s=1
    bf = None
    for a in range(1, 256):
        v = [a, 0, 0, 0]
        for pos in range(4):
            vv = [0, 0, 0, 0]
            vv[pos] = a
            outb = []
            for r in range(4):
                acc = 0
                for c in range(4):
                    acc ^= gf_mul(M[r][c], vv[c])
                outb.append(acc)
            w = bin(sum(x << (8 * i) for i, x in enumerate(vv))).count("1") + \
                sum(x.bit_count() for x in outb)
            tn = sum(1 for x in outb if x)
            key = (1, tn)
            if tn == 4:
                bf = w if bf is None else min(bf, w)
    out["bruteforce_F(1,4)"] = bf
    with open(os.path.join(HERE, "line_profile.json"), "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2)
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
