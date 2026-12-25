#!/usr/bin/env python3
"""Well-conditioned Delsarte LP bound for binary [1024,512] codes (numeric, double).

Standard LP bound on A(n,d):  variables g_j>=0 (j=0..n), g_0=1;  for all
x in {d,...,n}:  sum_j g_j * Ktilde_j(x) <= 0;  minimize sum_j g_j.
Here Ktilde_j(x) = K_j(x)/C(n,j) (bounded by 1 in absolute value), computed by
the stable recurrence
    Ktilde_0 = 1, Ktilde_1 = (n-2x)/n,
    Ktilde_{j+1} = ((n-2x) Ktilde_j - j Ktilde_{j-1}) / (n-j).
Optimum = upper bound on A(n,d).  Bisection on d finds the largest d for which
the LP bound is >= 2^512 (i.e. the LP cannot exclude a [1024,512,d] code).

This is an LP relaxation over weight enumerators (MacWilliams / Krawtchouk
constraints only).  It cannot prove a LOWER bound on d; see report.
"""
import json
import math
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "_pydeps"))
import highspy

N = 1024
TARGET = 2.0 ** 512


_ROW_CACHE = {}


def ktilde_row(x, n=N):
    """K_j(x)/C(n,j) with K_j(x) computed in exact integers (stable), then float."""
    if x in _ROW_CACHE:
        return _ROW_CACHE[x]
    K = [0] * (n + 1)
    K[0] = 1
    if n >= 1:
        K[1] = n - 2 * x
    for j in range(1, n):
        # exact integer recurrence
        K[j + 1] = ((n - 2 * x) * K[j] - (n - j + 1) * K[j - 1]) // (j + 1)
    row = [K[j] / math.comb(n, j) for j in range(n + 1)]
    assert max(abs(v) for v in row) <= 1.0 + 1e-12
    _ROW_CACHE[x] = row
    return row


def lp_bound(d, time_limit=120.0):
    h = highspy.Highs()
    h.setOptionValue("output_flag", False)
    h.setOptionValue("time_limit", time_limit)
    h.setOptionValue("threads", 8)
    h.setOptionValue("primal_feasibility_tolerance", 1e-9)
    h.setOptionValue("dual_feasibility_tolerance", 1e-9)
    g = []
    for j in range(N + 1):
        if j == 0:
            v = h.addVariable(lb=1.0, ub=1.0, obj=0.0, name="g0")
        else:
            v = h.addVariable(lb=0.0, ub=highspy.kHighsInf, obj=1.0, name=f"g{j}")
        g.append(v)
    h.changeObjectiveOffset(1.0)
    for x in range(d, N + 1):
        row = ktilde_row(x)
        # drop coefficients below HiGHS small_matrix_value (1e-9); they are numerically negligible
        terms = [(j, row[j]) for j in range(N + 1) if abs(row[j]) > 1e-8]
        h.addConstr(sum(v * g[j] for j, v in terms) <= 0.0)
    h.run()
    st = h.modelStatusToString(h.getModelStatus())
    info = h.getInfo()
    val = info.objective_function_value
    return {"d": d, "status": st, "lp_bound": val, "log10_bound": math.log10(max(val, 1e-300)),
            "log10_target_512": 512 * math.log10(2.0), "above_target": val >= TARGET * (1 - 1e-9),
            "nodes": info.simplex_iteration_count}


def main():
    out = {"n": N, "k": 512, "note": "LP bound on A(n,d) >= target means LP cannot exclude d", "probes": []}
    # probe some d values
    for d in [32, 48, 64, 80, 96, 112, 128, 160, 200]:
        r = lp_bound(d)
        out["probes"].append(r)
        print(json.dumps(r), flush=True)
    # bisection: find largest d with LP bound >= target
    lo, hi = 32, 400
    # ensure lo qualifies and hi does not (adjust from probes)
    while lp_bound(lo)["lp_bound"] < TARGET:
        lo -= 4
        if lo < 4:
            break
    while lp_bound(hi)["lp_bound"] >= TARGET:
        hi += 32
        if hi > N:
            break
    lo_ok, hi_ok = lo, hi
    while hi - lo > 1:
        mid = (lo + hi) // 2
        r = lp_bound(mid)
        if r["lp_bound"] >= TARGET:
            lo = mid
        else:
            hi = mid
    out["d_lp_max_allowing_512"] = lo
    out["d_lp_min_excluding_512"] = hi
    out["bound_at_lo"] = lp_bound(lo)
    out["bound_at_hi"] = lp_bound(hi)
    (HERE / "delsarte_lp_results.json").write_text(json.dumps(out, indent=2))
    print(json.dumps({"d_lp_max_allowing_512": lo, "d_lp_min_excluding_512": hi,
                      "bound_at_lo": out["bound_at_lo"], "bound_at_hi": out["bound_at_hi"]}, indent=2))


if __name__ == "__main__":
    main()
