#!/usr/bin/env python3
"""Independent sanity checks of the G3.6 P2 WCNF encodings.

For every variant (H0, H1, FLAT):
  * parse the WCNF back; check nv / hard / soft counts and that the 1024 soft
    clauses are all unit, weight 1, and equal the expected literal sets;
  * assign the primary variables from the known weight-32 witness (via the
    independent SPEC implementation spec_lambda.lam_layers / lam) and ask
    CaDiCaL whether the hard CNF is satisfied -> must be SAT;
  * same for 3 random x (covers all local equations);
  * negative controls: flip one output bit of the witness -> hard CNF must be
    UNSAT under those assumptions (i.e. the XOR chain really enforces Lambda).

Uses only the WCNF file + spec_lambda; independent of RC2.
"""
import json
import os
import random
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REVIEW = HERE.parent
sys.path.insert(0, str(REVIEW / "_pydeps"))
sys.path.insert(0, str(REVIEW / "bit_milp2"))
from spec_lambda import M, MUL_SUPPORT, ids, lam, lam_layers, bit_weight, witness32  # noqa: E402
from pysat.formula import WCNF  # noqa: E402
from pysat.solvers import Solver  # noqa: E402


def B(l, i, k):
    return 1 + l * 512 + i * 8 + k


A_BASE = 2049
def A(l, i):
    return A_BASE + l * 64 + i

Z_BASE = A_BASE + 256
def Z(l, q):
    return Z_BASE + l * 16 + q


def layered_assumptions(x):
    L = lam_layers(list(x))
    lits = []
    for l in range(4):
        for i in range(64):
            for k in range(8):
                v = B(l, i, k)
                lits.append(v if (L[l][i] >> k) & 1 else -v)
    for l in range(4):
        for i in range(64):
            v = A(l, i)
            lits.append(v if L[l][i] else -v)
    for l in range(3):
        for q in range(16):
            ii = ids(l, q)
            act = any(L[l][i] for i in ii)
            v = Z(l, q)
            lits.append(v if act else -v)
    return lits


def flat_assumptions(x, flip_bit=None):
    L = list(x)
    y = lam(L)
    if flip_bit is not None:
        y[flip_bit // 8] ^= 1 << (flip_bit % 8)
    lits = []
    for k in range(512):
        v = 1 + k
        lits.append(v if (L[k // 8] >> (k % 8)) & 1 else -v)
    for i in range(512):
        v = 513 + i
        lits.append(v if (y[i // 8] >> (i % 8)) & 1 else -v)
    return lits


def check(variant, tag):
    w = WCNF(from_file=str(HERE / (tag + ".wcnf")))
    meta = json.loads((HERE / (tag + ".meta.json")).read_text(encoding="utf-8"))
    out = {"tag": tag, "nv": w.nv, "n_hard": len(w.hard), "n_soft": len(w.soft),
           "topw": int(w.topw), "soft_all_unit": all(len(c) == 1 for c in w.soft),
           "soft_all_weight1": all(x == 1 for x in w.wght),
           "unique_soft_lits": len(set(c[0] for c in w.soft))}
    assert out["n_soft"] == 1024 and out["soft_all_unit"] and out["soft_all_weight1"]
    assert out["unique_soft_lits"] == 1024
    assert w.nv == meta["nv"] and len(w.hard) == meta["n_hard"]
    if variant.startswith("FLAT"):
        assert sorted(c[0] for c in w.soft) == list(range(-1024, 0))
    else:
        expect = sorted([-B(0, i, k) for i in range(64) for k in range(8)] +
                        [-B(3, i, k) for i in range(64) for k in range(8)])
        assert sorted(c[0] for c in w.soft) == expect
    out["soft_lits_match"] = True
    out["soft_negative"] = all(c[0] < 0 for c in w.soft)

    t0 = time.time()
    rng = random.Random(20261225)
    tests = [("witness32", list(witness32())),
             ("random1", [rng.randrange(256) for _ in range(64)]),
             ("random2", [rng.randrange(256) for _ in range(64)]),
             ("random3", [rng.randrange(256) for _ in range(64)])]
    results = []
    with Solver(name="cadical195", bootstrap_with=w.hard) as s:
        for name, x in tests:
            assumps = flat_assumptions(x) if variant.startswith("FLAT") else layered_assumptions(x)
            ok = s.solve(assumptions=assumps)
            # MaxSAT cost = sum of weights of UNSATISFIED soft clauses.  The
            # assumptions give exactly one literal per primary variable, so for
            # those variables set(assumps) is precisely the set of true literals.
            alltrue = set(assumps)
            cost = sum(1 for c in w.soft if c[0] not in alltrue)
            results.append({"name": name, "hard_plus_assignment_SAT": bool(ok),
                            "soft_cost_from_assignment": cost,
                            "expected_cost": bit_weight(x) + bit_weight(lam(list(x)))})
            assert ok, (tag, name)
            assert cost == results[-1]["expected_cost"], (tag, name, cost)
            assert cost == sum(1 for c in w.soft if c[0] not in alltrue)
        # negative control: flip one output bit -> must be UNSAT under assignment
        xw = list(witness32())
        neg = []
        for fb in (0, 100, 511):
            assumps = flat_assumptions(xw, flip_bit=fb) if variant.startswith("FLAT") else None
            if not variant.startswith("FLAT"):
                # flip layer3 bit that maps to y bit: layer3 n with (5n+17)%64 == fb//8
                inv = {((5 * n + 17) & 63): n for n in range(64)}
                n = inv[fb // 8]
                # rebuild layered assignment for xw with y[fb//8] bit flipped in layer3
                L = lam_layers(xw)
                L[3] = list(L[3])
                L[3][n] ^= 1 << (fb % 8)
                assumps = []
                for l in range(4):
                    for i in range(64):
                        for k in range(8):
                            v = B(l, i, k)
                            assumps.append(v if (L[l][i] >> k) & 1 else -v)
            ok = s.solve(assumptions=assumps)
            neg.append({"flipped_output_bit": fb, "SAT": bool(ok)})
            assert not ok, (tag, "negative control failed", fb)
    out["positive_tests"] = results
    out["negative_controls"] = neg
    out["seconds"] = round(time.time() - t0, 2)
    out["pass"] = True
    print(json.dumps(out, indent=2))
    return out


def main():
    allout = {}
    for variant, tag in (("H0", "layered_H0"), ("H1", "layered_H1"), ("H0E", "layered_H0E"), ("H1E", "layered_H1E"), ("FLAT", "flat_D0"), ("FLATE", "flat_D0E")):
        allout[tag] = check(variant, tag)
    (HERE / "verify_encoding.json").write_text(json.dumps(allout, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()

