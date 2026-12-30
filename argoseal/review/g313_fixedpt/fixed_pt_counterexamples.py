#!/usr/bin/env python3
"""Small-n counterexamples for fixed-public-permutation Even--Mansour two-query games.

This is a conceptual/toy witness companion to review/G3.13_FIXED_PT_BARRIER.md.
It does not implement T64-2, HMAC/H512, or any production code.

n=8 (N=256) is used only to make the examples explicit and reproducible.
The algebraic distinguishers below depend only on fixed P structure and lift
to n=512 verbatim (with the stated 1-1/(N-1) or (N-2)/(2(N-1)) bounds).
"""

from __future__ import annotations

import json
import math
import random
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
N_BITS = 8
N = 1 << N_BITS
DELTA = 1
SEED = 0x473331332D5054  # "G313-PT"
N_KEY_SAMPLES = 20000
N_RANDOM_PERMUTATIONS = 20


def check_perm(p):
    return sorted(p) == list(range(N))


def rotate_all_bits(p):
    return [((x << 1) & (N - 1)) | (x >> (N_BITS - 1)) for x in p]


def planted_perm(seed):
    """P(x xor 1)=P(x) xor 0x80 for all x; generally nonlinear and not affine."""
    rng = random.Random(seed)
    perm7 = list(range(128))
    rng.shuffle(perm7)
    p = [0] * N
    for k, y in enumerate(perm7):
        p[2 * k] = y
        p[2 * k + 1] = y | 0x80
    assert check_perm(p)
    assert all(p[x ^ 1] == (p[x] ^ 0x80) for x in range(N))
    # Sanity check that this planted example is not just the identity/linear map.
    assert p != list(range(N))
    return p


def random_perm(seed):
    rng = random.Random(seed)
    p = list(range(N))
    rng.shuffle(p)
    return p


def emulate_e(p, x, k1, k2):
    return p[x ^ k1] ^ k2


def event_experiment(p, target, n_keys, rng):
    """q_E=2, q_P=0: compare E(0) xor E(1) with a fixed target difference."""
    accepted = 0
    for _ in range(n_keys):
        k1 = rng.randrange(N)
        k2 = rng.randrange(N)
        y0 = emulate_e(p, 0, k1, k2)
        y1 = emulate_e(p, 1, k1, k2)
        accepted += int((y0 ^ y1) == target)
    return accepted


def ddt_for_delta(p, delta=DELTA):
    counts = [0] * N
    for x in range(N):
        counts[p[x] ^ p[x ^ delta]] += 1
    return counts


def main():
    rng = random.Random(SEED)
    p_id = list(range(N))
    p_rot = rotate_all_bits(p_id)
    p_trans = [x ^ 0x3C for x in range(N)]
    p_plant = planted_perm(0x50A47)
    p_rand = random_perm(0xA11CE)

    for p in (p_id, p_rot, p_trans, p_plant, p_rand):
        assert check_perm(p)

    # For the structured examples, the target is the global P-output difference.
    simple = [
        ("identity_P", p_id, p_id[1] ^ p_id[0]),
        ("linear_bit_rotate_P", p_rot, p_rot[1] ^ p_rot[0]),
        ("translation_P", p_trans, p_trans[1] ^ p_trans[0]),
        ("planted_differential_nonlinear_P", p_plant, p_plant[1] ^ p_plant[0]),
    ]
    ideal_accept = 1.0 / (N - 1)
    practical = []
    for name, p, target in simple:
        accepted = event_experiment(p, target, N_KEY_SAMPLES, random.Random(SEED ^ len(name)))
        rate = accepted / N_KEY_SAMPLES
        practical.append({
            "name": name,
            "q_E": 2,
            "q_P": 0,
            "key_distribution": "K1,K2 independent uniform in {0..255} (full toy key space)",
            "delta": DELTA,
            "accept_event": "E(0) xor E(1) == target",
            "target_hex": f"{target:02x}",
            "samples": N_KEY_SAMPLES,
            "accept_count": accepted,
            "accept_rate_empirical": rate,
            "ideal_random_permutation_accept_probability": ideal_accept,
            "advantage_empirical": rate - ideal_accept,
            "exact_real_accept_probability_if_known": 1.0,
            "exact_advantage": 1.0 - ideal_accept,
        })

    # Random-P control: with only q_P=0 and no full-codebook access the simple
    # target chosen from P(0),P(1) normally has only small DDT density.
    rand_target = p_rand[1] ^ p_rand[0]
    rand_counts = ddt_for_delta(p_rand)
    rand_accept = event_experiment(p_rand, rand_target, N_KEY_SAMPLES, random.Random(SEED ^ 0xBEEF))
    random_control = {
        "name": "one_seeded_random_permutation_control",
        "q_E": 2,
        "q_P": 0,
        "target_hex": f"{rand_target:02x}",
        "target_rule": "target = P(1) xor P(0)",
        "samples": N_KEY_SAMPLES,
        "accept_rate_empirical": rand_accept / N_KEY_SAMPLES,
        "exact_real_accept_probability": rand_counts[rand_target] / N,
        "ideal_random_permutation_accept_probability": ideal_accept,
        "advantage_exact_for_this_event": rand_counts[rand_target] / N - ideal_accept,
        "note": "This is one fixed random P and one event, not an average theorem; it illustrates only the qP=0 target-level behavior.",
    }

    # Random-permutation sample: exact DDT/TV for Delta=1 over nonzero output
    # differences when the full codebook is available (q_P=N evaluations).
    # For every permutation, the number of DDT support values is at most N/2,
    # hence the optimal full-codebook 2-query TV is at least the universal
    # lower bound below.
    tv_rows = []
    for seed in range(1000, 1000 + N_RANDOM_PERMUTATIONS):
        p = random_perm(seed)
        counts = ddt_for_delta(p)
        supp = sum(1 for b in range(1, N) if counts[b] > 0)
        tv = 0.5 * sum(abs(counts[b] / N - 1.0 / (N - 1)) for b in range(1, N))
        tv_rows.append({
            "seed": seed,
            "fixed_delta": 1,
            "ddt_nonzero_support": supp,
            "ddt_max_count": max(counts),
            "tv_real_difference_vs_uniform_nonzero": tv,
        })
    universal_lb = (N - 2) / (2 * (N - 1))
    codebook = {
        "q_E": 2,
        "q_P_full_codebook_evaluations": N,
        "fixed_delta": 1,
        "per_random_permutation": tv_rows,
        "random_P_mean_tv": sum(r["tv_real_difference_vs_uniform_nonzero"] for r in tv_rows) / len(tv_rows),
        "random_P_min_tv": min(r["tv_real_difference_vs_uniform_nonzero"] for r in tv_rows),
        "random_P_max_tv": max(r["tv_real_difference_vs_uniform_nonzero"] for r in tv_rows),
        "identity_ddt_nonzero_support": sum(1 for b in range(1, N) if ddt_for_delta(p_id)[b] > 0),
        "identity_exact_tv": 1.0 - ideal_accept,
        "universal_lower_bound_tv_for_every_permutation": universal_lb,
        "universal_lower_bound_formula": "(N-2)/(2*(N-1))",
        "note": "This is the full-codebook (q_P=N) q_E=2 distinguisher. It is a different model from q_P=0 and applies to every fixed P; hence there is no nontrivial 2-query bound at q_P~N even for an ideal random permutation.",
    }

    support_attack = {
        "setting": "arbitrary fixed P, support(K_in) subset S, |S|=M; two E queries",
        "distinguisher": "D=E(0) xor E(Delta); accept iff D in {P(z) xor P(z xor Delta): z in S}",
        "real_accept": 1.0,
        "ideal_accept_upper_bound": "M/(N-1)",
        "advantage_lower_bound": "1 - M/(N-1)",
        "note": "P-independent support lemma (G3.8 lineage). With full support M=N, the right side is trivial; H512's 2^512 enumeration reaches the full-codebook threshold, not a proof below it.",
    }

    result = {
        "schema": "argoseal-g313-fixedpt-counterexamples-v1",
        "generated_local": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "toy_parameters": {"n_bits": N_BITS, "N": N, "Delta": DELTA, "seed": SEED,
                           "n_key_samples": N_KEY_SAMPLES, "n_random_permutations": N_RANDOM_PERMUTATIONS},
        "fixed_P_qP0_simple_counterexamples": practical,
        "fixed_P_qP0_random_control": random_control,
        "full_codebook_qE2_lower_bound": codebook,
        "support_limited_two_query_lemma": support_attack,
        "all_permutations_valid": all(check_perm(p) for p in (p_id, p_rot, p_trans, p_plant, p_rand)),
        "notes": [
            "n=8 is a toy; the simple attacks depend only on the displayed P structure and lift to n=512.",
            "The P=identity/linear/translation/planted examples have q_E=2 advantage exactly 1-1/(N-1) with full uniform independent keys.",
            "The random-P control is one sampled permutation/event, not a theorem about random P.",
            "The full-codebook lower bound is proved for every fixed P; it explains the q_P~N barrier and is not a P_T-specific structural failure.",
            "No production code, T64-2, HMAC/H512, or security claim is implemented here.",
        ],
    }
    out = HERE / "fixed_pt_counterexamples_results.json"
    log = HERE / "fixed_pt_counterexamples.log"
    out.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    lines = [
        "command: python review/g313_fixedpt/fixed_pt_counterexamples.py",
        "n_bits=8 N=256 Delta=1 key_samples=%d random_perm_samples=%d" % (N_KEY_SAMPLES, N_RANDOM_PERMUTATIONS),
        "all_permutations_valid=%s" % result["all_permutations_valid"],
        "P=identity/linear/translation/planted qP=0 empirical accept rates: "
        + ", ".join("%s=%.6f" % (r["name"], r["accept_rate_empirical"]) for r in practical),
        "exact advantage of simple fixed-P counterexamples: %.9f" % (1.0 - ideal_accept),
        "random-P control qP=0 accept rate: %.6f" % random_control["accept_rate_empirical"],
        "random-P full-codebook mean TV: %.9f (min %.9f, max %.9f)"
        % (codebook["random_P_mean_tv"], codebook["random_P_min_tv"], codebook["random_P_max_tv"]),
        "universal full-codebook TV lower bound at qP=N: %.9f" % universal_lb,
        "results: " + str(out),
    ]
    log.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
