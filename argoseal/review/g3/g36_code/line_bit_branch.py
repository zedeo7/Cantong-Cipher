#!/usr/bin/env python3
"""Bit-level branch number of the 4-byte AES MDS line map M.

D = {(u, M u) : u in F256^4} is a binary [64,32] linear code (M bit matrix).
d(D) = min_{u != 0} wt_bit(u)+wt_bit(Mu) = beta.  Computed exactly by
CP-SAT (OR-Tools) with native XOR constraints, and also a MILP-free sanity
enumeration over the 256 one-byte-support inputs.
"""
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "_pydeps"))
from ortools.sat.python import cp_model

M = ((2, 3, 1, 1), (1, 2, 3, 1), (1, 1, 2, 3), (3, 1, 1, 2))
M_INV = ((14, 11, 13, 9), (9, 14, 11, 13), (13, 9, 14, 11), (11, 13, 9, 14))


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


# binary matrix M: columns: index 8*c + bit
cols = [0] * 32
for c in range(4):
    for j in range(8):  # input bit j of byte c
        out = 0
        for r in range(4):
            val = M[r][c]
            for i in range(8):
                # bit i of (val * 2^j)
                out |= ((gmul(val, 1 << j) >> i) & 1) << (8 * r + i)
        cols[8 * c + j] = out


def apply(u):
    y = 0
    for k in range(32):
        if (u >> k) & 1:
            y ^= cols[k]
    return y


def solve(extra_support=None):
    model = cp_model.CpModel()
    x = [model.NewBoolVar(f"x{k}") for k in range(32)]
    y = [model.NewBoolVar(f"y{k}") for k in range(32)]
    for j in range(32):
        lits = [x[k] for k in range(32) if (cols[k] >> j) & 1]
        # parity(lits) == y[j]  <=>  parity(lits)+y[j] even <=> AddBoolXOr(lits+[Not(y)])
        model.AddBoolXOr(lits + [y[j].Not()])
    model.AddBoolOr(x)  # nonzero
    if extra_support is not None:
        sin, sout = extra_support
        # exact byte support sizes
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
    solver.parameters.max_time_in_seconds = 300.0
    st = solver.Solve(model)
    if st == cp_model.OPTIMAL:
        xv = sum(solver.Value(v) for v in x)
        yv = sum(solver.Value(v) for v in y)
        return {"status": "OPTIMAL", "value": solver.ObjectiveValue(), "wt_in": xv, "wt_out": yv,
                "x": sum(solver.Value(x[k]) << k for k in range(32)),
                "wall": solver.WallTime()}
    return {"status": solver.StatusName(st), "value": None, "wall": solver.WallTime()}


def main():
    out = {"cols": cols}
    # sanity: linear map equals M on the 4 bytes numeric
    import random
    rnd = random.Random(3605)
    ok = True
    for _ in range(20):
        bs = [rnd.randrange(256) for _ in range(4)]
        u = sum(bs[c] << (8 * c) for c in range(4))
        yb = [(apply(u) >> (8 * r)) & 0xFF for r in range(4)]
        ref = []
        for r in range(4):
            acc = 0
            for c in range(4):
                acc ^= gmul(M[r][c], bs[c])
            ref.append(acc)
        ok &= yb == ref
    out["linear_map_matches_M"] = ok
    out["unconditional"] = solve()
    out["tight_support_patterns"] = {f"{s}_{5-s}": None for s in (1, 2, 3, 4)}
    for s in (1, 2, 3, 4):
        out["tight_support_patterns"][f"{s}_{5-s}"] = solve((s, 5 - s))
    # enumerate all 256 single-byte-support inputs: min bit branch / per column
    single = []
    for c in range(4):
        for v in range(1, 256):
            u = v << (8 * c)
            single.append((u.bit_count() + apply(u).bit_count(), c, v))
    out["single_byte_min"] = min(single)
    out["single_byte_spectrum"] = sorted(set(s[0] for s in single))
    (HERE / "line_bit_branch_results.json").write_text(json.dumps(out, indent=2))
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
