#!/usr/bin/env python3
"""Referee: one longer replay of the saved r=2, W<=1 SMT2 instance (600 s)."""
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "_pydeps"))
import z3  # noqa: E402

path = os.path.join(HERE, "..", "automated", "diff_r2_W1_retry_unsat.smt2")
text = open(path, encoding="utf-8").read().replace("(check-sat)", "")
assertions = z3.parse_smt2_string(text)
s = z3.Solver()
s.set(timeout=600000)
s.add(assertions)
t0 = time.time()
res = s.check()
verdict = "SAT" if res == z3.sat else ("UNSAT" if res == z3.unsat else "UNKNOWN")
out = {"file": "diff_r2_W1_retry_unsat.smt2", "timeout_ms": 600000, "verdict": verdict,
       "elapsed_seconds": round(time.time() - t0, 3), "z3_version": z3.get_version_string(),
       "note": "single referee replay; a different solver seed/search path may behave differently"}
with open(os.path.join(HERE, "referee_r2_long_result.json"), "w", encoding="utf-8", newline="\n") as f:
    json.dump(out, f, indent=2)
print(json.dumps(out, indent=2))
