#!/usr/bin/env python3
"""Exhaustively check the projection of the z-line extension encoding."""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "review", "g3", "_pydeps"))
from pysat.card import CardEnc, EncType
from pysat.solvers import Solver

out = {}
for name in ("totalizer", "seqcounter", "cardnetwrk", "kmtotalizer"):
    top = 9
    cells = list(range(1, 9))
    clauses = [[-c, 9] for c in cells]
    enc = CardEnc.atleast(lits=cells + [-9] * 5, bound=5, top_id=top,
                          encoding=getattr(EncType, name))
    clauses += enc.clauses
    good = 0
    bad = []
    with Solver(name="cadical195", bootstrap_with=clauses) as s:
        for mask in range(256):
            assumptions = [(j + 1) if ((mask >> j) & 1) else -(j + 1) for j in range(8)]
            sat = s.solve(assumptions=assumptions)
            a = (mask & 15).bit_count()
            b = ((mask >> 4) & 15).bit_count()
            expected = (a == 0 and b == 0) or (a > 0 and b > 0 and a + b >= 5)
            if bool(sat) == expected:
                good += 1
            else:
                bad.append([mask, sat, expected])
    out[name] = {"vars": enc.nv, "clauses": len(clauses), "projection_matches_256": good, "mismatches": bad}
out["all_ok"] = all(v["projection_matches_256"] == 256 and not v["mismatches"] for k, v in out.items() if k != "all_ok")
print(json.dumps(out, indent=2))
with open(os.path.join(HERE, "check_zline_encoding.json"), "w", encoding="utf-8") as f:
    json.dump(out, f, indent=2)
raise SystemExit(0 if out["all_ok"] else 1)
