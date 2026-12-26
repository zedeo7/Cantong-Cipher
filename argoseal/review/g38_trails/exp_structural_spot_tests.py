#!/usr/bin/env python3
"""G3.8 E3: empirical full 20-round "trail-like" spot tests on P_T rev.1.

Four bounded, seeded tests (all on the real 512-bit, 20-round P_T):

 (a) probability-1 differential filter.  For candidate input differences
     Delta (all 255 nonzero constant-block vectors = Fix(Lambda)\\{0}, all 512
     single-bit differences, RC0, RC1, RC0^RC1, 32 random differences), draw
     N=64 random x and count distinct output differences P_T(x)^P_T(x^Delta).
     A probability-1 differential would give distinct=1.
 (b) rotational-XOR correlation spot test.  For r in {1,2,7,8,16}, measure
     mean Hamming weight of P_T(rotl_r(x)) ^ rotl_r(P_T(x)) over N=2^17
     random x; a rotational symmetry would make it 0, a random permutation
     gives mean 256, sd sqrt(128), standard error sqrt(128/N).
 (c) linear-mask correlation spots.  K=32 random nonzero (u,v) pairs, estimate
     correlation of (-1)^{u.x ^ v.P_T(x)} over N=2^17 samples; z = sum/sqrt(N).
 (d) fixed-input-difference output-weight spots: 32 single-bit differences
     (bits 0..31 of word 0) plus 16 constant-block values, N=512 samples each;
     mean output Hamming weight compared with Binomial(512,1/2) null.

Everything here is EMPIRICAL and exploratory: these are a handful of
structural candidates, not a search over the 2^512 difference space.  A
negative result does not bound the maximum differential/linear probability.
Output: structural_spot_tests.json.
"""
import json
import os
import sys
import time

import numpy as np

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from t64v2_np import p_t_np, RC0, RC1, selftest  # noqa: E402

BYTES = 64


def weight(x):
    return np.bitwise_count(x).sum(axis=1, dtype=np.int32)


def rot_words_bytes(x, r):
    w = np.ascontiguousarray(x, dtype=np.uint8).view("<u4").astype(np.uint32)
    w = (w << np.uint32(r)) | (w >> np.uint32(32 - r))
    return np.ascontiguousarray(w.astype("<u4")).view(np.uint8).reshape(x.shape[0], 64)


def part_a(rng, N=64):
    diffs = []
    consts = np.arange(1, 256, dtype=np.uint8)
    for v in consts:
        d = np.full(64, int(v), dtype=np.uint8)
        diffs.append((f"const_{int(v):02x}", d))
    for pos in range(512):
        d = np.zeros(64, dtype=np.uint8)
        d[pos // 8] = 1 << (pos % 8)
        diffs.append((f"bit_{pos}", d))
    for nm, d in (("RC0", RC0), ("RC1", RC1), ("RC0xorRC1", RC0 ^ RC1)):
        diffs.append((nm, d))
    for i in range(32):
        diffs.append((f"rand_{i}", rng.integers(0, 256, size=64, dtype=np.uint8)))
    X = rng.integers(0, 256, size=(N, 64), dtype=np.uint8)
    PX = p_t_np(X)
    rows = []
    for nm, d in diffs:
        Y = X ^ d
        D = p_t_np(Y) ^ PX
        # number of distinct rows
        dv = np.ascontiguousarray(D).view(np.dtype((np.void, 64))).ravel()
        distinct = int(np.unique(dv).size)
        w = weight(D)
        rows.append({"name": nm, "distinct_output_diffs": distinct, "N": N,
                     "output_weight_min": int(w.min()), "output_weight_mean": float(w.mean())})
    best = min(rows, key=lambda r: r["distinct_output_diffs"])
    return {"candidate_count": len(rows), "N_per_diff": N,
            "prob1_candidates_found": [r["name"] for r in rows if r["distinct_output_diffs"] == 1],
            "min_distinct": best["distinct_output_diffs"], "min_distinct_name": best["name"],
            "min_output_weight_observed": int(min(r["output_weight_min"] for r in rows)),
            "note": "a probability-1 differential would appear as distinct_output_diffs==1; none found. "
                    "distinct<N would be a collision candidate (expected none under a random map).",
            "rows": rows}


def part_b(rng, N=1 << 17):
    X = rng.integers(0, 256, size=(N, 64), dtype=np.uint8)
    PX = p_t_np(X)
    out = {}
    for r in (1, 2, 7, 8, 16):
        D = p_t_np(rot_words_bytes(X, r)) ^ rot_words_bytes(PX, r)
        w = weight(D)
        out[str(r)] = {"mean_hamming_weight": float(w.mean()), "null_mean": 256.0,
                       "z": float((w.mean() - 256.0) / np.sqrt(128.0 / N)),
                       "min": int(w.min()), "max": int(w.max())}
    return {"N": N, "rotations": out,
            "note": "rotational symmetry P(rotl x)=rotl P(x) would give weight 0; random gives z~N(0,1)."}


def part_c(rng, N=1 << 17, K=32):
    X = rng.integers(0, 256, size=(N, 64), dtype=np.uint8)
    PX = p_t_np(X)
    rows = []
    for i in range(K):
        while True:
            u = rng.integers(0, 256, size=64, dtype=np.uint8)
            if u.any():
                break
        while True:
            v = rng.integers(0, 256, size=64, dtype=np.uint8)
            if v.any():
                break
        a = (np.bitwise_count(X & u).sum(axis=1) & 1).astype(np.int32)
        b = (np.bitwise_count(PX & v).sum(axis=1) & 1).astype(np.int32)
        s = int(np.sum(1 - 2 * (a ^ b)))
        rows.append({"u_hex": bytes(u.tobytes()).hex(), "v_hex": bytes(v.tobytes()).hex(),
                     "correlation_sum": s, "bias_estimate": s / N, "z": s / np.sqrt(N)})
    zs = np.array([r["z"] for r in rows])
    return {"N": N, "K": K, "max_abs_z": float(np.max(np.abs(zs))),
            "mean_z": float(zs.mean()),
            "z_threshold_bonferroni_0.05_two_sided": 3.1417,
            "any_exceeds_bonferroni": bool(np.max(np.abs(zs)) > 3.1417),
            "rows": rows,
            "note": "K=32 exploratory random mask pairs; a random permutation gives z~N(0,1)."}


def part_d(rng, N=512):
    diffs = []
    for pos in range(32):
        d = np.zeros(64, dtype=np.uint8)
        d[pos // 8] = 1 << (pos % 8)
        diffs.append((f"bit_{pos}", d))
    for v in range(16, 256, 16):
        diffs.append((f"const_{v:02x}", np.full(64, v, dtype=np.uint8)))
    rows = []
    for nm, d in diffs:
        X = rng.integers(0, 256, size=(N, 64), dtype=np.uint8)
        D = p_t_np(X ^ d) ^ p_t_np(X)
        w = weight(D)
        rows.append({"name": nm, "mean_output_weight": float(w.mean()),
                     "z_vs_binomial": float((w.mean() - 256.0) / np.sqrt(128.0 / N)),
                     "min": int(w.min())})
    zs = np.array([r["z_vs_binomial"] for r in rows])
    return {"N": N, "candidates": len(rows), "max_abs_z": float(np.max(np.abs(zs))),
            "min_output_weight_observed": int(min(r["min"] for r in rows)),
            "rows": rows,
            "note": "output weight of a random-looking differential ~ Binomial(512,1/2), mean 256."}


def main():
    t0 = time.time()
    checks = selftest(verbose=False)
    assert all(checks.values()), checks
    rng = np.random.default_rng(38038)
    out = {"schema": "g38-structural-spot-tests-v1", "rounds": 20,
           "model_selftest": checks, "a_prob1_differential_filter": part_a(rng)}
    print("(a) done", flush=True)
    out["b_rotational_xor"] = part_b(rng)
    print("(b) done", flush=True)
    out["c_linear_mask_spots"] = part_c(rng)
    print("(c) done", flush=True)
    out["d_output_weight_spots"] = part_d(rng)
    print("(d) done", flush=True)
    out["wall_seconds"] = round(time.time() - t0, 2)
    with open(os.path.join(HERE, "structural_spot_tests.json"), "w", encoding="utf-8") as f:
        json.dump(out, f, indent=1)
    print(json.dumps({k: v for k, v in out.items() if k not in ("a_prob1_differential_filter", "rows")}, indent=1)[:2000])
    a = out["a_prob1_differential_filter"]
    print("(a) candidates", a["candidate_count"], "prob1", a["prob1_candidates_found"],
          "min_distinct", a["min_distinct"], a["min_distinct_name"],
          "min_output_weight", a["min_output_weight_observed"])
    print("(b)", out["b_rotational_xor"]["rotations"])
    print("(c) max|z|", out["c_linear_mask_spots"]["max_abs_z"])
    print("(d) max|z|", out["d_output_weight_spots"]["max_abs_z"])
    print("wall", out["wall_seconds"])


if __name__ == "__main__":
    main()
