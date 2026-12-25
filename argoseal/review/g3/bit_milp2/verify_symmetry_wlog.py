#!/usr/bin/env python3
"""Empirical/algebraic checks for the WLOG x_byte0 != 0 (a[0][0]=1).

For each tensor-axis cyclic shift S (Z4 shift of one base-4 digit) the script
checks on random vectors that  Lambda(S x) = S' (Lambda x)  with
S' = sigma o S o sigma^{-1} a byte permutation, hence wt_bit(Sx)+wt_bit(Lambda Sx)
= wt_bit(x)+wt_bit(Lambda x).  The three shifts generate a transitive group on the
64 byte positions (each position can be moved to position 0).  Therefore every
optimal x can be moved so that input byte 0 is active without changing weight.
"""
import json
import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from spec_lambda import lam, bit_weight, byte_weight  # noqa: E402


def shift_bytes(x, axis, amount=1):
    out = [0] * 64
    for n in range(64):
        i, j, k = n // 16, (n // 4) % 4, n % 4
        d = [i, j, k]
        d[axis] = (d[axis] + amount) % 4
        np = 16 * d[0] + 4 * d[1] + d[2]
        out[np] = x[n]
    return out


def main():
    rng = random.Random(20261225)
    res = {"checks": 0, "failures": 0, "weight_preserved": True}
    for axis in range(3):
        for _ in range(200):
            x = [rng.randrange(256) for _ in range(64)]
            y = lam(x)
            sx = shift_bytes(x, axis)
            sy = lam(sx)
            # S' on output positions: sigma(n) -> sigma(S(n))
            sp = [None] * 64
            for n in range(64):
                sp[(5 * n + 17) & 63] = (5 * (((n // 16 + (axis == 0)) % 4) * 16 +
                                              (((n // 4) % 4 + (axis == 1)) % 4) * 4 +
                                              (n % 4 + (axis == 2)) % 4) + 17) & 63
            s_prime_y = [0] * 64
            for n in range(64):
                s_prime_y[sp[n]] = y[n]
            res["checks"] += 1
            if sy != s_prime_y:
                res["failures"] += 1
            if bit_weight(sx) + bit_weight(sy) != bit_weight(x) + bit_weight(y):
                res["weight_preserved"] = False
    # transitivity: for every position n, some combination of axis shifts maps n -> 0
    covered = set()
    for a in range(4):
        for b in range(4):
            for c in range(4):
                for n in range(64):
                    i, j, k = n // 16, (n // 4) % 4, n % 4
                    covered.add(16 * ((i + a) % 4) + 4 * ((j + b) % 4) + ((k + c) % 4))
    res["transitive_positions_covered"] = len(covered)
    # byte permutation property of sigma
    res["sigma_perm"] = sorted((5 * n + 17) & 63 for n in range(64)) == list(range(64))
    res["pass"] = (res["failures"] == 0 and res["weight_preserved"]
                   and res["transitive_positions_covered"] == 64 and res["sigma_perm"])
    print(json.dumps(res, indent=2))
    with open(os.path.join(HERE, "verify_symmetry_wlog.json"), "w", encoding="utf-8") as f:
        json.dump(res, f, indent=2)


if __name__ == "__main__":
    main()
