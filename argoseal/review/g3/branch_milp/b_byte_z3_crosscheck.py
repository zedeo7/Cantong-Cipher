#!/usr/bin/env python3
"""Independent Z3 encoding of the same correct sequential activity relaxation.

Written separately from the HiGHS model: Booleans a[l][i], z[l][q];
z <-> OR(input bits); z=1 => sum(inputs)+sum(outputs) >= 5; z=0 => all outputs 0;
a[0][0] true (WLOG); sum(a0)+sum(a3) <= K.  Reports SAT/UNSAT/UNKNOWN plus timing.
No code from the HiGHS model is imported except the line-index convention,
which is restated here directly.
"""
import json, os, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "review", "g3", "_pydeps"))
from z3 import Bool, Solver, Or, And, Not, Implies, Sum, If, sat, unsat, set_param


def ids(mode, line):
    if mode == 0:
        return [16 * n + 4 * (line >> 2) + (line & 3) for n in range(4)]
    if mode == 1:
        return [16 * (line >> 2) + 4 * n + (line & 3) for n in range(4)]
    return [16 * (line >> 2) + 4 * (line & 3) + n for n in range(4)]


def run(K, timeout_ms=300000, fix0=True):
    a = [[Bool(f"a_{l}_{i}") for i in range(64)] for l in range(4)]
    z = [[Bool(f"z_{l}_{q}") for q in range(16)] for l in range(3)]
    s = Solver()
    s.set("timeout", timeout_ms)
    if fix0:
        s.add(a[0][0])
    s.add(Sum([If(a[0][i], 1, 0) for i in range(64)] + [If(a[3][i], 1, 0) for i in range(64)]) <= K)
    for l in range(3):
        for q in range(16):
            ii = ids(l, q)
            inv = [a[l][i] for i in ii]
            outv = [a[l + 1][i] for i in ii]
            s.add(z[l][q] == Or(inv))
            s.add(Implies(z[l][q], Sum([If(v, 1, 0) for v in inv + outv]) >= 5))
            s.add(Implies(Not(z[l][q]), And([Not(v) for v in outv])))
    t0 = time.time()
    r = s.check()
    dt = time.time() - t0
    res = {"K": K, "fix0": fix0, "result": str(r), "elapsed_s": dt, "timeout_ms": timeout_ms}
    if r == sat:
        m = s.model()
        bits = ["".join("1" if m.evaluate(a[l][i], model_completion=True) else "0" for i in range(64)) for l in range(4)]
        res["pattern_bits"] = bits
        res["layer_weights"] = [b.count("1") for b in bits]
    return res


if __name__ == "__main__":
    K = int(sys.argv[1]) if len(sys.argv) > 1 else 19
    ms = int(sys.argv[2]) if len(sys.argv) > 2 else 300000
    res = run(K, ms)
    print(json.dumps(res, indent=2))
    out = os.path.join(HERE, f"z3_activity_K{K}.json")
    with open(out, "w", encoding="utf-8") as f:
        json.dump(res, f, indent=2)
