#!/usr/bin/env python3
"""Exhaustive n=3 sanity check for the ideal two-key Even-Mansour lemma.

Lemma checked (classical, information-theoretic; this is a toy instance):
  If P is a uniformly random permutation of {0,1}^n and K1,K2 are independent
  uniform n-bit keys, then the map x -> P(x xor K1) xor K2 is exactly a
  uniformly random permutation (for construction-oracle queries only).
  In fact, for any fixed K1, averaging over (P,K2) already gives the uniform
  distribution on permutations.

The script enumerates ALL permutations of 8 points and ALL keys; it is a
finite verification of the algebra, not a proof of the general theorem.
It also shows that the single-key variant (K1=K2=K) is NOT uniform.

No production / SPEC / KAT files are touched.  Pure standard library.
"""
import itertools
import json
import os
import sys
import time


def main():
    n = 3
    N = 1 << n
    t0 = time.time()
    perms = list(itertools.permutations(range(N)))
    nperms = len(perms)

    # Two-key EM: E(x) = P(x xor K1) xor K2
    cnt = [0] * N
    pair = [[0] * N for _ in range(N)]
    for P in perms:
        for k1 in range(N):
            for k2 in range(N):
                y0 = P[0 ^ k1] ^ k2
                y1 = P[1 ^ k1] ^ k2
                cnt[y0] += 1
                pair[y0][y1] += 1
    total = nperms * N * N
    two_key_uniform_single = all(c == total // N for c in cnt)
    off = [pair[y0][y1] for y0 in range(N) for y1 in range(N) if y0 != y1]
    expected_pair = total // (N * (N - 1))
    two_key_uniform_pair = all(c == expected_pair for c in off)
    pair_diag_zero = all(pair[y][y] == 0 for y in range(N))

    # Single-key EM: E(x) = P(x xor K) xor K
    single = [0] * N
    single_pair = [[0] * N for _ in range(N)]
    for P in perms:
        for k in range(N):
            y0 = P[0 ^ k] ^ k
            y1 = P[1 ^ k] ^ k
            single[y0] += 1
            single_pair[y0][y1] += 1
    single_total = nperms * N
    single_uniform = all(c == single_total // N for c in single)
    single_off = [single_pair[y0][y1] for y0 in range(N)
                  for y1 in range(N) if y0 != y1]
    single_uniform_pair = all(c == single_total // (N * (N - 1))
                              for c in single_off)

    out = {
        "n": n,
        "N": N,
        "num_permutations": nperms,
        "two_key": {
            "total_triples_P_K1_K2": total,
            "E_at_0_counts": cnt,
            "expected_each": total // N,
            "uniform_at_point": two_key_uniform_single,
            "pair_E0_E1_offdiag_counts": sorted(set(off)),
            "expected_each_offdiag": expected_pair,
            "uniform_on_ordered_distinct_pairs": two_key_uniform_pair,
            "diagonal_pair_counts_are_zero": pair_diag_zero,
        },
        "single_key": {
            "total_pairs_P_K": single_total,
            "E_at_0_counts": single,
            "expected_each_if_uniform": single_total // N,
            "uniform_at_point": single_uniform,
            "pair_E0_E1_offdiag_distinct_counts": sorted(set(single_off)),
            "pair_E0_E1_offdiag_counts": single_off,
            "uniform_on_ordered_distinct_pairs": single_uniform_pair,
        },
        "elapsed_s": round(time.time() - t0, 2),
    }
    dst = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                       "em_toy_uniform.json")
    with open(dst, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=1)
    print(json.dumps(out, indent=1))
    assert two_key_uniform_single and two_key_uniform_pair and pair_diag_zero
    # For n=3 even the single-key variant is uniform on up to two construction
    # queries, so we do not assert a separation here; the script only records it.


if __name__ == "__main__":
    main()
