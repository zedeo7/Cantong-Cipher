#!/usr/bin/env python3
"""G3.9 P1-A empirical calibration: single-QR differential (hull) spectrum.

For one ChaCha quarter-round (the only active QR in the first round of raw
C20 for a single-word input difference), sample N random inputs, compute
QR(x) ^ QR(x ^ Delta) and tally the most frequent output difference.

This measures the *differential* probability (sum of all trails) of the QR
for single-bit input differences, EMPIRICALLY (Monte Carlo, not a proof and
not a trail bound).  Literature single-round single-key trails have weight
~5-7 (ToSC 2023 DL paper) and 2-round weight 24 (Aaraj et al. 2017).

Uses the G3.8 numpy model t64v2_np.qr (validated against vectors there).
Writes qr_diff_sampling.json.
"""
import json
import math
import os
import sys
import time

import numpy as np

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.abspath(os.path.join(HERE, "..", "g38_trails")))
from t64v2_np import qr  # noqa: E402

MASK = np.uint32(0xFFFFFFFF)


def sample(role, bit, n, seed, chunk=1 << 20):
    rng = np.random.default_rng(seed)
    delta = [0, 0, 0, 0]
    delta[role] = (1 << bit) & 0xFFFFFFFF
    counts = {}
    done = 0
    while done < n:
        m = min(chunk, n - done)
        x = [rng.integers(0, 1 << 32, size=m, dtype=np.uint64).astype(np.uint32)
             for _ in range(4)]
        xp = [x[k] ^ np.uint32(delta[k]) for k in range(4)]
        y = qr(*x)
        yp = qr(*xp)
        d = np.stack([(y[k] ^ yp[k]).astype(np.uint32) for k in range(4)], axis=1)
        dv = np.ascontiguousarray(d).view(np.dtype((np.void, 16))).ravel()
        u, c = np.unique(dv, return_counts=True)
        for k in range(len(u)):
            key = u[k].tobytes()
            counts[key] = counts.get(key, 0) + int(c[k])
        done += m
    best = max(counts.items(), key=lambda kv: kv[1])
    return {"N": n, "max_count": int(best[1]),
            "p_emp": best[1] / n, "weight_emp": -math.log2(best[1] / n),
            "top_diff_hex": best[0].hex(), "n_distinct_seen": len(counts)}


def main():
    t0 = time.time()
    out = {"schema": "g39-qr-diff-sampling-v1", "N_all": 1 << 20, "rows": [], "refine": []}
    for role in range(4):
        for bit in range(32):
            r = sample(role, bit, 1 << 20, seed=100000 + role * 100 + bit)
            r.update({"role": role, "bit": bit})
            out["rows"].append(r)
            print(role, bit, r["max_count"], round(r["weight_emp"], 3), flush=True)
    top = sorted(out["rows"], key=lambda r: -r["p_emp"])[:4]
    out["top4_N2_20"] = [{k: r[k] for k in ("role", "bit", "p_emp", "weight_emp")} for r in top]
    for r in top:
        rr = sample(r["role"], r["bit"], 1 << 24, seed=777000 + r["role"] * 100 + r["bit"])
        rr.update({"role": r["role"], "bit": r["bit"]})
        out["refine"].append(rr)
        print("refine", r["role"], r["bit"], rr["max_count"], round(rr["weight_emp"], 3), flush=True)
    out["wall_seconds"] = round(time.time() - t0, 2)
    out["notes"] = [
        "N=2^20 per (role,bit) for all 128 combos; top-4 refined with N=2^24.",
        "p_emp is the differential (hull) probability of one QR for a single-bit input difference.",
        "Monte Carlo only; standard error of p_emp ~ sqrt(p(1-p)/N).",
        "Comparison: published single-round single-key TRAIL weights ~5-7 (ToSC2023 DL paper); "
        "empirical hull probability is expected to be >= the best single trail.",
    ]
    with open(os.path.join(HERE, "qr_diff_sampling.json"), "w", encoding="utf-8") as f:
        json.dump(out, f, indent=1)
    print(json.dumps(out["top4_N2_20"], indent=1))
    print("wall", out["wall_seconds"])


if __name__ == "__main__":
    main()
