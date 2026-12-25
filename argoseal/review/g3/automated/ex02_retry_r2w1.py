#!/usr/bin/env python3
"""Retry only the r=2, W<=1 Z3 check with a larger timeout (analysis-only).

The main ex02 run returned UNKNOWN at 60 s for this instance; an earlier
prototype run of the same model returned UNSAT at ~18 s.  This script records a
110 s retry so the report can state exactly what was reproduced.
"""
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "_pydeps"))
import ex02_differential as e
import z3

x, od = e.build(2)
s = z3.Solver()
s.set(timeout=110000)
s.add(e.weight(od) <= 1)
t0 = time.time()
res = s.check()
dt = round(time.time() - t0, 3)
verdict = "SAT" if res == z3.sat else ("UNSAT" if res == z3.unsat else "UNKNOWN")
out = {"rounds": 2, "W": 1, "timeout_ms": 110000, "result": verdict, "elapsed_seconds": dt,
       "solver": "z3 " + z3.get_version_string(), "random_seed_set": False}
if res != z3.unknown:
    with open(os.path.join(HERE, f"diff_r2_W1_retry_{verdict.lower()}.smt2"), "w", encoding="utf-8", newline="\n") as f:
        f.write(s.to_smt2())
print(json.dumps(out, indent=2))
with open(os.path.join(HERE, "ex02_retry_r2w1_result.json"), "w", encoding="utf-8", newline="\n") as f:
    json.dump(out, f, indent=2)
