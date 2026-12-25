"""Z3 bit-vector model of Lambda and a byte-weight bound query.

This is deliberately *not* a support enumerator: every byte is an 8-bit
BitVec, the GF(2^8) matrix-vector product is expressed as an XOR of fixed
GF(2^8) constant multiples, and z3 decides existence under a total byte
weight bound.

Usage: z3_byte_bound.py K [timeout_s] [--opt]
"""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path

import z3

sys.path.insert(0, str(Path(__file__).resolve().parent))
import lambda_independent as L


def build(opt: bool, k: int | None):
    A = L.byte_matrix()
    xs = [z3.BitVec(f"x_{j}", 8) for j in range(64)]
    ys = []
    for i in range(64):
        terms = []
        for j in range(64):
            c = A[i][j]
            if c == 0:
                continue
            for b in range(8):
                if (c >> b) & 1:
                    bit = z3.Extract(b, b, xs[j])
                    val = L.gf_mul(c, 1 << b)
                    terms.append(z3.If(bit == 1, z3.BitVecVal(val, 8), z3.BitVecVal(0, 8)))
        # balanced XOR to keep the DAG shallow
        while len(terms) > 1:
            nxt = []
            for a in range(0, len(terms), 2):
                if a + 1 < len(terms):
                    nxt.append(terms[a] ^ terms[a + 1])
                else:
                    nxt.append(terms[a])
            terms = nxt
        ys.append(terms[0] if terms else z3.BitVecVal(0, 8))
    # independent nonzero indicators
    nx = [z3.Bool(f"nx_{j}") for j in range(64)]
    ny = [z3.Bool(f"ny_{i}") for i in range(64)]
    base = []
    for j in range(64):
        base.append(nx[j] == (xs[j] != 0))
    for i in range(64):
        base.append(ny[i] == (ys[i] != 0))
    base.append(z3.Or(*nx))
    objective = z3.Sum([z3.If(v, 1, 0) for v in nx + ny])
    if opt:
        o = z3.Optimize()
        o.set("timeout", int(sys.argv[2]) * 1000 if len(sys.argv) > 2 else 300000)
        o.add(base)
        o.minimize(objective)
        return o, xs, ys, nx, ny, A
    s = z3.Solver()
    s.set("timeout", int(sys.argv[2]) * 1000 if len(sys.argv) > 2 else 300000)
    s.add(base)
    s.add(z3.PbLe([(v, 1) for v in nx + ny], k))
    return s, xs, ys, nx, ny, A


def main():
    outdir = Path(__file__).resolve().parent
    opt = "--opt" in sys.argv
    k = None if opt else int(sys.argv[1])
    tag = "opt" if opt else f"k{k}"
    solver, xs, ys, nx, ny, A = build(opt, k)
    smt = solver.sexpr()
    (outdir / f"z3_byte_{tag}.smt2").write_text(smt + "\n(check-sat)\n", encoding="utf-8")
    print(f"[{tag}] built; smt chars={len(smt)}", flush=True)
    t0 = time.time()
    result = solver.check()
    dt = time.time() - t0
    report = {"tag": tag, "result": str(result), "seconds": dt, "smt_chars": len(smt)}
    report["statistics"] = str(solver.statistics())
    if result == z3.sat:
        m = solver.model()
        x = [m.eval(v, model_completion=True).as_long() for v in xs]
        y = L.lam(x)
        report.update({
            "x_hex": bytes(x).hex(),
            "y_hex_independent": bytes(y).hex(),
            "wt_x": L.wt(x),
            "wt_y": L.wt(y),
            "branch_sum": L.wt(x) + L.wt(y),
        })
    if opt and result == z3.sat:
        report["objective"] = str(solver.lower(objective_from(solver)) if False else "")
    (outdir / f"z3_byte_{tag}.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2), flush=True)


if __name__ == "__main__":
    main()
