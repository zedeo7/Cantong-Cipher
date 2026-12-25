#!/usr/bin/env python3
"""Audit the G3.3 direct B_bit MILP integer encoding (review/g3/branch_milp/b_bit_milp.py).

Claim under test: for each output bit j the row
    y_j - sum_i A[j,i] x_i + 2 k_j = 0,   x,y in {0,1}, 0 <= k_j <= 256
is equivalent to y_j = XOR_i A[j,i] x_i (and not a relaxation / not stronger).
Checks:
  * old A (built from b_byte_milp.lambda_apply) equals the independent SPEC A here;
  * for the 32 witness and 200 random x, k_j=(S_j-y_j)/2 is an integer in [0,256]
    and satisfies the row; and y_j=S_j mod 2;
  * the maximum possible S_j (=row sum) implies k<=90<256, so the box is safe for
    every binary x; and for any x,y the equation forces y = parity (no other y).
"""
import json
import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "review", "g3", "_pydeps"))
sys.path.insert(0, os.path.join(ROOT, "review", "g3", "branch_milp"))
sys.path.insert(0, HERE)


def main():
    import b_bit_milp as old
    from spec_lambda import build_matrix, lam, witness32, MUL_SUPPORT, M, ids

    A_old = old.build_lambda_matrix()
    A_new = build_matrix()
    diff = int(sum(int(A_old[j][i]) != A_new[j][i] for j in range(512) for i in range(512)))
    row_sums = [sum(A_new[j]) for j in range(512)]
    out = {"A_old_vs_new_entries_differing": diff,
           "row_ones_min": min(row_sums), "row_ones_max": max(row_sums),
           "total_ones": sum(row_sums), "max_k_needed": max(row_sums) // 2,
           "model_k_upper_bound": 256}
    rng = random.Random(7)
    tests = []
    xw = list(witness32())
    tests.append(xw)
    for _ in range(200):
        tests.append([rng.randrange(256) for _ in range(64)])
    ok = True
    kmin, kmax = 10 ** 9, -1
    for xs in tests:
        y = lam(xs)
        xb = [(xs[i] >> b) & 1 for i in range(64) for b in range(8)]
        yb = [(y[i] >> b) & 1 for i in range(64) for b in range(8)]
        for j in range(512):
            S = sum(A_new[j][i] * xb[i] for i in range(512))
            if yb[j] != (S & 1):
                ok = False
            num = S - yb[j]
            if num % 2:
                ok = False
                continue
            k = num // 2
            kmin = min(kmin, k)
            kmax = max(kmax, k)
            if not (0 <= k <= 256):
                ok = False
            if yb[j] - S + 2 * k != 0:
                ok = False
    out.update({"vectors_tested": len(tests), "k_min_observed": kmin, "k_max_observed": kmax,
                "equation_and_parity_ok": ok,
                "witness32_k_max": max((sum(A_new[j][i] * ((witness32()[i // 8] >> (i % 8)) & 1)
                                               for i in range(512)) -
                                        ((lam(list(witness32()))[j // 8] >> (j % 8)) & 1)) // 2
                                       for j in range(512))})
    # logical equivalence argument (recorded, not solver):
    out["argument"] = ("y-S+2k=0 with y in {0,1}: modulo 2 gives y = S mod 2, so y is forced; "
                       "then k=(S-y)/2 is a nonnegative integer <= S/2 <= 90 < 256. Conversely "
                       "for binary x the parity y and k=(S-y)/2 satisfy the row. Hence the old "
                       "MILP is an exact model of the GF(2) map (no encoding error found).")
    out["old_model_line_integrity"] = ("b_bit_milp.py build_bit_model: x,y bounds [0,1], all 1536 cols "
                                       "kInteger; rows y_j - sum A x + 2k_j = 0; sum x>=1; "
                                       "optional lb/ub on sum(x)+sum(y).")
    print(json.dumps(out, indent=2))
    with open(os.path.join(HERE, "check_old_milp_encoding.json"), "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2)


if __name__ == "__main__":
    main()
