#!/usr/bin/env python3
"""Independent toy check for G3.5 EM literature note.

Question: for n=3, when is E_{K1,K2}(x) = P(x xor K1) xor K2 exactly a uniform
random permutation?

We enumerate all 8! permutations P and all 64 pairs (K1,K2).  This is only a
sanity check of the *marginal* statements; the general-n statements are proved
in the report.

Cases:
  A. P uniform random, keys uniform (the usual ideal model)   -> E marginal uniform
  B. P uniform random, one fixed key pair                     -> E marginal uniform
  C. P = identity, keys uniform                               -> NOT uniform (translations only)
  D. P a fixed non-identity permutation, keys uniform         -> NOT uniform (support <= 64 < 8!)
  E. (E(0),E(1)) under P=identity: always E(1)=E(0) xor 1 -> 2-query E-only distinguisher.
"""
import itertools
import json
import os
from collections import Counter

N = 3
SIZE = 1 << N
PERMS = list(itertools.permutations(range(SIZE)))
KEYS = [(a, b) for a in range(SIZE) for b in range(SIZE)]
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "verify_uniformity_output.json")


def em(P, k1, k2, x):
    return P[x ^ k1] ^ k2


def pair_distribution(perms, keys):
    c = Counter()
    for P in perms:
        for (k1, k2) in keys:
            c[(em(P, k1, k2, 0), em(P, k1, k2, 1))] += 1
    return c


def support(perms, keys):
    return {tuple(em(P, k1, k2, x) for x in range(SIZE)) for P in perms for (k1, k2) in keys}


def pairs_distinct_expected(pair_count, total):
    return total / pair_count


result = {"n": N, "num_permutations": len(PERMS), "num_key_pairs": len(KEYS),
          "num_triples": len(PERMS) * len(KEYS)}

# A. full average: exactly the G3.4-style marginal test
distA = pair_distribution(PERMS, KEYS)
supportA = support(PERMS, KEYS)
result["A_random_P_random_keys"] = {
    "distinct_E": len(supportA),
    "E0_counts": sorted(set(Counter(em(P, k1, k2, 0) for P in PERMS for (k1, k2) in KEYS).values())),
    "pair_counts": sorted(set(distA.values())),
    "expected_pairs": len(distA),
    "pair_count_uniform_over_ordered_distinct_pairs": len(distA) == SIZE * (SIZE - 1)
        and len(set(distA.values())) == 1,
    "total_triples_ok": sum(distA.values()) == len(PERMS) * len(KEYS),
}

# B. random P, one fixed key pair (keys irrelevant once P is uniform)
distB = pair_distribution(PERMS, [(3, 5)])
result["B_random_P_fixed_keys"] = {
    "distinct_E": len(support(PERMS, [(3, 5)])),
    "pair_counts": sorted(set(distB.values())),
    "distinct_pairs": len(distB),
    "uniform_permutation_marginal": len(support(PERMS, [(3, 5)])) == len(PERMS)
        and len(set(distB.values())) == 1 and len(distB) == SIZE * (SIZE - 1),
}

# C. fixed P = identity, all keys
Pid = tuple(range(SIZE))
distC = pair_distribution([Pid], KEYS)
result["C_P_identity_all_keys"] = {
    "distinct_E": len(support([Pid], KEYS)),
    "E0_counts": sorted(set(Counter(em(Pid, k1, k2, 0) for (k1, k2) in KEYS).values())),
    "distinct_pairs": len(distC),
    "pair_counts": sorted(set(distC.values())),
    "E1_equals_E0_xor_1_always": all((a ^ 1) == b for (a, b) in distC),
    "pairs_where_E1_eq_E0_xor_1": sum(v for (a, b), v in distC.items() if b == (a ^ 1)),
    "prob_random_perm_has_E1_eq_E0_xor_1": 1.0 / (SIZE - 1),
    "two_query_distinguishing_advantage": 1 - 1.0 / (SIZE - 1),
    "num_distinct_pairs": len(distC),
    "max_pair_probability": max(distC.values()) / 64.0,
    "uniform_pair_probability": 1.0 / (SIZE * (SIZE - 1)),
}

# D. a fixed non-identity P; all keys.  Choose a deterministic P.
Pfix = (3, 0, 5, 2, 7, 1, 4, 6)
result["D_fixed_nonidentity_P_all_keys"] = {
    "P": list(Pfix),
    "distinct_E": len(support([Pfix], KEYS)),
    "pair_counts": sorted(set(pair_distribution([Pfix], KEYS).values())),
    "distinct_pairs": len(pair_distribution([Pfix], KEYS)),
    "max_pair_probability": max(pair_distribution([Pfix], KEYS).values()) / 64.0,
    "uniform_pair_probability": 1.0 / (SIZE * (SIZE - 1)),
    "uniform_permutation_marginal": len(support([Pfix], KEYS)) == len(PERMS),
}

# E. support bound argument: fixed P -> at most 2^(2n) candidate E's, far below (2^n)!
by_p = {}
for P in PERMS:
    by_p.setdefault(len(support([P], KEYS)), 0)
    by_p[len(support([P], KEYS))] += 1
result["E_support_over_all_P"] = {str(k): v for k, v in sorted(by_p.items())}
result["E_factorial"] = 40320

with open(OUT, "w", encoding="utf-8") as f:
    json.dump(result, f, indent=2, ensure_ascii=False)

print(json.dumps(result, indent=2, ensure_ascii=False))
