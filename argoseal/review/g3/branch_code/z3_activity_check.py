"""Independent implementation of the sound 3-transition MDS activity bound,
using Z3 integer arithmetic instead of HiGHS MILP.

No import from activity_ilp.py.  It writes z3_activity_result.json in this
folder.  The UNSAT query for wt(x)+wt(Ax)<=19 is the lower-bound certificate
requested; the SAT query at 20 is a sanity check (not necessary for the lower
bound, which comes from the separately verified field-valued witness).
"""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "_pydeps"))
import z3

HERE = Path(__file__).resolve().parent


def cellidx(mode, line, row):
    # mode 0: i varies; mode 1: j varies; mode 2: k varies
    if mode == 0:
        return 16 * row + 4 * (line // 4) + (line % 4)
    if mode == 1:
        return 16 * (line // 4) + 4 * row + (line % 4)
    return 16 * (line // 4) + 4 * (line % 4) + row


def run(cap):
    a = [[z3.Int(f"a_{l}_{p}") for p in range(64)] for l in range(4)]
    sol = z3.Solver()
    for l in range(4):
        for p in range(64):
            sol.add(a[l][p] >= 0, a[l][p] <= 1)
    sol.add(a[0][0] == 1)
    for l in range(3):
        for line in range(16):
            ins = [a[l][cellidx(l, line, r)] for r in range(4)]
            outs = [a[l + 1][cellidx(l, line, r)] for r in range(4)]
            z = z3.Int(f"z_{l}_{line}")
            sol.add(z >= 0, z <= 1)
            for v in ins + outs:
                sol.add(v <= z)
            # MDS necessary condition: inactive line has z=0; active line has
            # at least five incident nonzero bytes.
            sol.add(z3.Sum(ins) + z3.Sum(outs) >= 5 * z)
    if cap is not None:
        sol.add(z3.Sum([a[0][p] for p in range(64)]) +
                z3.Sum([a[3][p] for p in range(64)]) <= cap)
    t0 = time.time()
    ans = sol.check()
    elapsed = time.time() - t0
    out = {"cap": cap, "answer": str(ans), "seconds": elapsed}
    if ans == z3.sat:
        m = sol.model()
        out["a0"] = "".join(str(m.evaluate(a[0][p]).as_long()) for p in range(64))
        out["a3"] = "".join(str(m.evaluate(a[3][p]).as_long()) for p in range(64))
        out["weights"] = [sum(m.evaluate(a[l][p]).as_long() for p in range(64)) for l in range(4)]
    return out


if __name__ == "__main__":
    res = {"tool": "z3 " + z3.get_version_string()}
    res["k19"] = run(19)
    res["k20"] = run(20)
    (HERE / "z3_activity_result.json").write_text(json.dumps(res, indent=2), encoding="utf-8")
    print(json.dumps(res, indent=2), flush=True)
