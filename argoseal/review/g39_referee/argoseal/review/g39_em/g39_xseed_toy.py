#!/usr/bin/env python3
"""G3.9 P0-A: finite toy checks for X-Seed full-support whitening keys.

No production code, no real T64-2 computation, and no 2^256 or 2^512
enumeration is performed here.  The only numerical checks are n=8 and n=12
random-permutation toys, plus exact finite formulas for the real-parameter
budget comparison.
"""

import json
import math
import platform
import random
import statistics
from pathlib import Path


HERE = Path(__file__).resolve().parent


def image_for(p, candidates, delta):
    return {p[z] ^ p[z ^ delta] for z in candidates}


def all_derivatives(p, delta):
    return [p[z] ^ p[z ^ delta] for z in range(len(p))]


def best_subset_attack(p, candidates):
    """Best non-zero XOR-derivative image test over all deltas (small toy only)."""
    nbits = len(p).bit_length() - 1
    n = 1 << nbits
    best = (-1.0, None, None)
    for delta in range(1, n):
        img = image_for(p, candidates, delta)
        # Real acceptance is 1 because candidates is the full support.
        # Ideal acceptance is |image|/(N-1), uniformly over non-zero values.
        ideal = len(img) / (n - 1)
        adv = 1.0 - ideal
        if adv > best[0]:
            best = (adv, delta, len(img))
    return best


def run_n(n, root_bits_old, perm_count):
    n = int(n)
    N = 1 << n
    old_m = 1 << root_bits_old
    old_support = list(range(old_m))
    new_support = list(range(N))
    old_rows = []
    new_rows = []
    equal_budget_rows = []
    for seed in range(perm_count):
        p = list(range(N))
        random.Random(7000 + 31 * n + seed).shuffle(p)

        old_adv, old_delta, old_img = best_subset_attack(p, old_support)
        old_rows.append(
            {
                "P_seed": seed,
                "advantage": old_adv,
                "delta": old_delta,
                "image_size": old_img,
                "ideal_accept": old_img / (N - 1),
            }
        )

        delta = 1
        der = all_derivatives(p, delta)
        new_img = len(set(der))
        new_adv = 1.0 - new_img / (N - 1)
        new_rows.append(
            {
                "P_seed": seed,
                "delta": delta,
                "image_size": new_img,
                "image_fraction": new_img / N,
                "ideal_accept_exact": new_img / (N - 1),
                "ideal_accept_upper_half": 0.5 * N / (N - 1),
                "advantage_exact": new_adv,
                "naive_M_bound": 1.0 - N / (N - 1),
            }
        )

        # Same offline budget as the full old-support enumeration, but the
        # key is now uniform on all N values.  Sample a candidate subset of
        # size old_m and measure the membership test's actual real accept
        # probability over all uniform K_in and its ideal accept probability.
        rng = random.Random(9000 + n * 101 + seed)
        subset = rng.sample(range(N), old_m)
        img = image_for(p, subset, delta)
        covered = sum(1 for z in range(N) if der[z] in img) / N
        ideal_accept = len(img) / (N - 1)
        equal_budget_rows.append(
            {
                "P_seed": seed,
                "candidate_budget": old_m,
                "coverage_probability": old_m / N,
                "ideal_accept_upper_bound": old_m / (N - 1),
                "real_accept_exact": covered,
                "ideal_accept_exact": ideal_accept,
                "signed_advantage": covered - ideal_accept,
                "absolute_advantage": abs(covered - ideal_accept),
            }
        )

    def summarize_old(rows):
        return {
            "full_old_support_cost": old_m,
            "cost_log2": int(math.log2(old_m)),
            "mean_advantage": statistics.mean(r["advantage"] for r in rows),
            "min_advantage": min(r["advantage"] for r in rows),
            "max_advantage": max(r["advantage"] for r in rows),
            "mean_ideal_accept": statistics.mean(r["ideal_accept"] for r in rows),
        }

    def summarize_new(rows):
        return {
            "full_new_support_cost": N,
            "cost_log2": int(math.log2(N)),
            "delta": 1,
            "mean_image_size": statistics.mean(r["image_size"] for r in rows),
            "mean_ideal_accept_exact": statistics.mean(r["ideal_accept_exact"] for r in rows),
            "mean_ideal_accept_upper_half": statistics.mean(
                r["ideal_accept_upper_half"] for r in rows
            ),
            "mean_advantage_exact": statistics.mean(r["advantage_exact"] for r in rows),
            "min_advantage_exact": min(r["advantage_exact"] for r in rows),
            "max_advantage_exact": max(r["advantage_exact"] for r in rows),
            "all_image_sizes_le_N_over_2": all(
                r["image_size"] <= N // 2 for r in rows
            ),
            "naive_g38_M_equals_N_bound": 1.0 - N / (N - 1),
        }

    def summarize_equal(rows):
        return {
            "candidate_budget": old_m,
            "cost_log2": int(math.log2(old_m)),
            "delta": 1,
            "mean_coverage_probability": statistics.mean(r["coverage_probability"] for r in rows),
            "mean_ideal_accept_upper_bound": statistics.mean(
                r["ideal_accept_upper_bound"] for r in rows
            ),
            "mean_real_accept_exact": statistics.mean(r["real_accept_exact"] for r in rows),
            "mean_ideal_accept_exact": statistics.mean(r["ideal_accept_exact"] for r in rows),
            "mean_signed_advantage": statistics.mean(r["signed_advantage"] for r in rows),
            "mean_absolute_advantage": statistics.mean(r["absolute_advantage"] for r in rows),
        }

    return {
        "n": n,
        "N": N,
        "root_bits_old": root_bits_old,
        "number_of_random_P": perm_count,
        "old_derived_support_full_scan": summarize_old(old_rows),
        "new_full_support_scan_delta_1": summarize_new(new_rows),
        "new_support_same_old_budget_partial_scan": summarize_equal(equal_budget_rows),
        "old_rows": old_rows,
        "new_rows": new_rows,
        "equal_budget_rows": equal_budget_rows,
    }


def real_parameter_table():
    n = 512
    N = 1 << n
    old_m = 1 << 256
    return [
        {
            "setting": "ACTUAL rev.1: G3.8 current rev.1, full support scan",
            "n": n,
            "key_support_bits": 256,
            "candidate_budget_bits": 256,
            "candidate_budget": "2^256",
            "real_accept_coverage": "1 (support fully covered)",
            "ideal_false_accept_bound": "M/(N-1) = 2^256/(2^512-1) ~= 2^-256",
            "advantage_lower": "1 - 2^256/(2^512-1) > 1 - 2^-255",
        },
        {
            "setting": "ACTUAL G3.9 AK-wrapped X-Seed: enumerate AK candidates and decrypt xseed_ct",
            "n": n,
            "effective_key_candidate_bits": 256,
            "candidate_budget_bits": 256,
            "candidate_budget": "2^256",
            "real_accept_coverage": "1 (true AK gives true X and true K_in)",
            "ideal_false_accept_bound": "at most 2^256/(2^512-1) ~= 2^-256 for S_h^all",
            "advantage_lower": "1 - 2^256/(2^512-1) > 1 - 2^-255",
            "comment": "REDTEAM CORRECTION: this is the actual proposal with K_wrap derived from 256-bit AK; the 2^512 direct-X analysis below is counterfactual only.",
        },
        {
            "setting": "COUNTERFACTUAL: X-Seed keys obtained directly with no public 256-bit-AK wrapping, partial scan at old 2^256 budget",
            "n": n,
            "key_support_bits": 512,
            "candidate_budget_bits": 256,
            "candidate_budget": "2^256",
            "real_accept_coverage": "T/N = 2^-256 for the covered-key branch",
            "ideal_false_accept_bound": "T/(N-1) ~= 2^-256",
            "advantage_lower": "coverage and false-accept bounds cancel to O(T/N); no constant-advantage certificate from this scan",
            "comment": "The real accept probability can exceed coverage because of P-specific collisions; that residual is not analyzed here for actual P_T.",
        },
        {
            "setting": "COUNTERFACTUAL: X-Seed keys obtained directly with no public 256-bit-AK wrapping, full 2^512 support scan",
            "n": n,
            "key_support_bits": 512,
            "candidate_budget_bits": 512,
            "candidate_budget": "2^512",
            "real_accept_coverage": "1",
            "ideal_false_accept_bound": "naive M/(N-1)>1 is trivial; image size <=N/2 gives <= N/(2(N-1)) ~= 1/2",
            "advantage_lower": "at least 1 - N/(2(N-1)) ~= 1/2",
            "comment": "This is the usual public-codebook/birthday threshold q_P ~= N, not a sub-2^512 break and not a nontrivial 2-query security bound at that work.",
        },
    ]


def main():
    results = {
        "schema": "g39-xseed-toy-v1",
        "revision": "redteam-corrected-v2",
        "retraction_notice": "The original P0-A cost claim (G3.8 support attack moved from 2^256 to 2^512 by the proposed AK-wrapped X-Seed) is WITHDRAWN. xseed_ct is public and K_wrap is derived from the 256-bit AK, so enumerating AK gives at most 2^256 K_in candidates. The 2^512 rows here are counterfactual full-support mathematics only; see G3.9_XSEED_EM.md and G3.9_EM_REDTEAM.md.",
        "python": platform.python_version(),
        "scope": "finite n=8 and n=12 random-permutation toys; analytical n=512 budget table; no real T64-2 attack",
        "toy_n8": run_n(8, 4, 32),
        "toy_n12": run_n(12, 6, 16),
        "n512_budget_table": real_parameter_table(),
        "hkdf_domain_separation_audit": {
            "note": "X-Seed v2 formulas in the report are a design proposal, not an implemented KAT",
            "required": [
                "X_in and X_out are 64-byte CSPRNG outputs, independent of AK and of each other",
                "separate fixed labels for whitening derivation; no reuse of rev.1 K_in/K_out labels",
                "wrapping key label and AAD must be new and bind the new suite/version",
                "header_tag and H_full cover the new xseed_nonce/xseed_ct fields in a new version only",
            ],
        },
    }
    out = HERE / "g39_xseed_toy_results.json"
    with out.open("w", encoding="utf-8") as f:
        json.dump(results, f, indent=2, sort_keys=True)
        f.write("\n")

    for key in ("toy_n8", "toy_n12"):
        r = results[key]
        o = r["old_derived_support_full_scan"]
        w = r["new_full_support_scan_delta_1"]
        e = r["new_support_same_old_budget_partial_scan"]
        print("%s: N=%d, old M=%d, P=%d" % (key, r["N"], o["full_old_support_cost"], r["number_of_random_P"]))
        print("  old full-support best-delta advantage mean=%.6f min=%.6f max=%.6f"
              % (o["mean_advantage"], o["min_advantage"], o["max_advantage"]))
        print("  new full-support delta=1 advantage mean=%.6f min=%.6f max=%.6f; ideal accept mean=%.6f; image<=N/2: %s; naive M-bound=%.6f"
              % (w["mean_advantage_exact"], w["min_advantage_exact"], w["max_advantage_exact"],
                 w["mean_ideal_accept_exact"], w["all_image_sizes_le_N_over_2"],
                 w["naive_g38_M_equals_N_bound"]))
        print("  new support, same old budget T=%d: coverage mean=%.6f, ideal-upper mean=%.6f, actual real mean=%.6f, actual ideal mean=%.6f, abs-adv mean=%.6f"
              % (e["candidate_budget"], e["mean_coverage_probability"], e["mean_ideal_accept_upper_bound"],
                 e["mean_real_accept_exact"], e["mean_ideal_accept_exact"], e["mean_absolute_advantage"]))
    print("n=512 budget table:")
    for row in results["n512_budget_table"]:
        print("  -", row["setting"], "|", row["candidate_budget"], "|", row["advantage_lower"])
    print("results written to", out)


if __name__ == "__main__":
    main()
