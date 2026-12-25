#!/usr/bin/env python3
"""Exact toy facts about modular addition, used to justify why XOR-only
'activity' differential models are unsound for ChaCha-like ARX designs.

For word width w in {4,5,6}:
  * compute the exact differential distribution table (DDT) of
        ADD_w(x,y) = (x + y) mod 2^w
    by exhaustive enumeration over all x,y and all input differences a,b;
  * report the maximum differential probability for nonzero input
    differences a,b (both nonzero), and the maximum probability of the
    'XOR-linearised' output difference gamma = a xor b;
  * compute the exact algebraic degree of every output bit of ADD_w as a
    Boolean function of 2w input bits (via the Moebius transform).

These are statements about w-bit modular addition only.  They are NOT
bounds on ChaCha or on P_T; no extrapolation is made.
"""
import json
import math
import os
import time

import numpy as np


def ddt_add(w):
    N = 1 << w
    mask = N - 1
    xs = np.arange(N, dtype=np.int64)[:, None]
    ys = np.arange(N, dtype=np.int64)[None, :]
    xy_sum = (xs + ys) & mask
    best = (0.0, None)
    best_both = (0.0, None)
    xor_best = (0.0, None)
    xor_min = (1.0, None)
    xor_both_best = (0.0, None)
    xor_both_min = (1.0, None)
    for a in range(N):
        for b in range(N):
            if a == 0 and b == 0:
                continue
            gamma = xy_sum ^ (((xs ^ a) + (ys ^ b)) & mask)
            counts = np.bincount(gamma.ravel(), minlength=N)
            g = int(counts.argmax())
            c = int(counts[g])
            p = c / (N * N)
            if p > best[0]:
                best = (p, [a, b, g, c])
            if a != 0 and b != 0 and p > best_both[0]:
                best_both = (p, [a, b, g, c])
            px = int(counts[a ^ b]) / (N * N)
            if px > xor_best[0]:
                xor_best = (px, [a, b, a ^ b])
            if px < xor_min[0]:
                xor_min = (px, [a, b, a ^ b])
            if a != 0 and b != 0:
                if px > xor_both_best[0]:
                    xor_both_best = (px, [a, b, a ^ b])
                if px < xor_both_min[0]:
                    xor_both_min = (px, [a, b, a ^ b])
    return {
        "w": w,
        "max_prob_nonzero_input_diff": best[0],
        "max_prob_witness_alpha_beta_gamma_count": best[1],
        "max_prob_alpha_beta_both_nonzero": best_both[0],
        "witness_both_nonzero": best_both[1],
        "max_prob_gamma_equals_alpha_xor_beta": xor_best[0],
        "witness_xor_linearised": xor_best[1],
        "min_prob_gamma_equals_alpha_xor_beta": xor_min[0],
        "witness_xor_linearised_min": xor_min[1],
        "max_prob_gamma_equals_alpha_xor_beta_alpha_beta_both_nonzero":
            xor_both_best[0],
        "witness_xor_both_nonzero_max": xor_both_best[1],
        "min_prob_gamma_equals_alpha_xor_beta_alpha_beta_both_nonzero":
            xor_both_min[0],
        "witness_xor_both_nonzero_min": xor_both_min[1],
    }


def degree_of_addition(w):
    N = 1 << w
    idx = np.arange(N * N, dtype=np.int64)
    x = idx & (N - 1)
    y = idx >> w
    s = (x + y) & (N - 1)
    n = 2 * w
    degs = []
    for bit in range(w):
        a = ((s >> bit) & 1).astype(np.uint8)
        for b in range(n):
            step = 1 << b
            a = a.reshape(-1, 2, step)
            a[:, 1, :] ^= a[:, 0, :]
            a = a.reshape(-1)
        supp = np.nonzero(a)[0]
        deg = max(int(p) for p in (bin(int(v)).count("1") for v in supp)) if supp.size else 0
        degs.append(deg)
    return {"output_bit_degrees_low_to_high": degs, "max_degree": max(degs)}


def main():
    t0 = time.time()
    res = {"add_ddt": [], "add_degree": []}
    for w in (4, 5, 6):
        res["add_ddt"].append(ddt_add(w))
    for w in (4, 5, 6):
        d = degree_of_addition(w)
        d["w"] = w
        res["add_degree"].append(d)
    res["note"] = ("Toy facts about w-bit modular addition only; not a trail "
                   "bound for ChaCha-32 or P_T and not extrapolated.")
    res["elapsed_s"] = round(time.time() - t0, 2)
    dst = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                       "add_ddt_toy.json")
    with open(dst, "w", encoding="utf-8") as f:
        json.dump(res, f, indent=1)
    print(json.dumps(res, indent=1))


if __name__ == "__main__":
    main()
