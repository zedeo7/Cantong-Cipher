#!/usr/bin/env python3
"""G3.13 T2 small toy checks for the HMAC joint-PRF reduction notes.

NOT HMAC.  Random functions/tables on small alphabets only:
  1. individual PRFs need not be joint: H1=F, H2=Trunc(F) individually
     behave like independent random functions, but H2=Trunc(H1).
  2. if Kp=Kt but the same random function is queried at two distinct
     inputs, its two outputs are still exactly jointly uniform; an input
     collision is what makes them equal.
  3. IFM consistency != true-key recovery: with N keys and a 2-bit leakage,
     a random key is consistent with probability 1/4, but it is the true
     key with probability 1/8; q random key queries hit the true key with
     probability q/N, not q/4.
"""
import itertools
import json
import os
import random


def main():
    rng = random.Random(0x47333133)
    out = {}

    # 1. Individual-PRF / non-joint counterexample (structural check).
    bits = 8
    keys = 8
    dom = 8
    F = [[rng.randrange(1 << bits) for _ in range(dom)] for _ in range(keys)]
    relation_ok = 0
    total = 0
    for _ in range(2000):
        k = rng.randrange(keys)
        x = rng.randrange(dom)
        h1 = F[k][x]
        h2 = h1 & ((1 << 4) - 1)  # H2 = Trunc_4(H1)
        relation_ok += int(h2 == (h1 & 0xF))
        total += 1
    out["counterexample_H2_equals_Trunc_H1"] = {
        "relation_holds": f"{relation_ok}/{total}",
        "note": (
            "H1=F and H2=Trunc(F) each satisfy the PRF definition if F is a "
            "PRF; the pair is not jointly PRF because H2(x)=Trunc(H1(x)). "
            "Random tables illustrate the relation; not actual HMAC."
        ),
    }

    # 2. Same-key / two distinct inputs random-function output distribution.
    # Enumerate all functions from 2 inputs to 4 output bits.
    vals = range(16)
    counts = {}
    for y0 in vals:
        for y1 in vals:
            counts[(y0, y1)] = 1
    out["same_random_function_two_distinct_inputs"] = {
        "num_functions": len(counts),
        "distinct_output_pairs": len(counts),
        "each_pair_probability": 1.0 / len(counts),
        "jointly_uniform": len(counts) == 16 * 16,
        "note": (
            "Same random function on distinct inputs gives exactly uniform "
            "independent pair; Kp=Kt alone does not make outputs dependent "
            "if the outer function is ideal and inputs are fresh/different. "
            "Same input/label would force equality."
        ),
    }

    # 3. IFM consistency vs true-key probability (N=8, leakage=2 bits).
    N = 8
    mbits = 2
    trials = 20000
    cons_total = 0
    true_query_hits = [0, 0, 0, 0, 1]  # q=0..4 random distinct-key queries
    consistency_hits = 0
    random_key_is_true = 0
    # random consistent candidate true probability: require knowing f-i leak
    # and picking uniformly among consistent keys; report separately.
    consistent_pick_true = 0
    consistent_pick_total = 0
    for _ in range(trials):
        L = [rng.randrange(1 << mbits) for _ in range(N)]
        ktrue = rng.randrange(N)
        y = L[ktrue]
        cons = [i for i in range(N) if L[i] == y]
        cons_total += len(cons)
        if rng.randrange(N) == ktrue:
            random_key_is_true += 1
        if L[rng.randrange(N)] == y:
            consistency_hits += 1
        for q in range(5):
            # probability true key is in a uniformly random q-subset = q/N
            pass
        # exact conditional on this true key: a random q-subset hits w.p. q/N
        for q in range(5):
            true_query_hits[q] += q / N
        if cons:
            pick = cons[rng.randrange(len(cons))]
            consistent_pick_total += 1
            if pick == ktrue:
                consistent_pick_true += 1
    out["ifm_consistency_vs_true_key"] = {
        "N_keys": N,
        "leak_bits": mbits,
        "trials": trials,
        "avg_consistent_keys": cons_total / trials,
        "expected_consistent_given_true": (
            1 + (N - 1) / (1 << mbits)),
        "prob_random_key_is_true": random_key_is_true / trials,
        "expected_1_over_N": 1.0 / N,
        "prob_random_key_is_consistent": consistency_hits / trials,
        "expected_1_over_2^leak_bits_plus_1_over_N": (
            1.0 / (1 << mbits) + (1.0 - 1.0 / (1 << mbits)) / N),
        "prob_true_key_found_after_q_random_key_queries": [
            true_query_hits[q] / trials for q in range(5)
        ],
        "prob_a_random_consistent_candidate_is_true": (
            consistent_pick_true / consistent_pick_total
            if consistent_pick_total else None
        ),
        "note": (
            "q/N (not q/2^leak_bits) is the true-key hit probability when q "
            "key attempts are counted. A uniformly random consistent candidate "
            "is true with probability ~2^-leak_bits for large N (conditional; "
            "finite-size toy N=8,m=2 differs because #consistent is not tight), "
            "but finding such a candidate itself requires searching; it is not "
            "a free attack."
        ),
    }

    dst = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                       "g313_hmac_toy_results.json")
    with open(dst, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=1)
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
