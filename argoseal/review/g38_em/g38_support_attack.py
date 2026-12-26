#!/usr/bin/env python3
"""G3.8: two-query EM support-membership distinguisher and toy checks.

Only the Python standard library is used.  The first check independently
recomputes the published T64-2 rev.1 K_in/K_out KAT values.  The remaining
checks are finite toy experiments (n=8, four-bit root), NOT attacks on the
real 512-bit instance.
"""

import hashlib
import hmac
import json
import random
import statistics
from pathlib import Path


HERE = Path(__file__).resolve().parent
ARGOSEAL = HERE.parents[1]
N = 256
M = 16
DELTA = 1
PERMUTATION_SEEDS = list(range(32))
BASELINE_SUBSETS = 32


def sha512_hmac(key, msg):
    return hmac.new(key, msg, hashlib.sha512).digest()


def check_kat():
    with (ARGOSEAL / "docs" / "vectors-a2-t64.json").open(encoding="utf-8") as f:
        vec = json.load(f)
    kat = vec["kat"]
    ak = bytes.fromhex(kat["ak_hex"])
    h_full = bytes.fromhex(kat["h_full_hex"])
    prk = sha512_hmac(h_full, ak)  # HKDF-Extract: key=salt, msg=IKM
    kin = sha512_hmac(prk, bytes.fromhex(kat["info_in_hex"]) + b"\x01")
    kout = sha512_hmac(prk, bytes.fromhex(kat["info_out_hex"]) + b"\x01")
    out = {
        "revision": vec["revision"],
        "kat_schema": vec["schema"],
        "ak_bytes": len(ak),
        "h_full_is_32_bytes": len(h_full) == 32,
        "extract": "HMAC-SHA512(key=H_full, msg=AK); the public salt is the HMAC key",
        "one_expand_block_because_L_equals_64": True,
        "kin_matches_kat": kin == bytes.fromhex(kat["k_in_hex"]),
        "kout_matches_kat": kout == bytes.fromhex(kat["k_out_hex"]),
        "info_in_bytes": len(bytes.fromhex(kat["info_in_hex"])),
        "info_out_bytes": len(bytes.fromhex(kat["info_out_hex"])),
        "labels_differ": kat["info_in_hex"] != kat["info_out_hex"],
    }
    if not (out["kin_matches_kat"] and out["kout_matches_kat"]):
        raise AssertionError("KAT derivation check failed")
    return out


def toy_derived(h, seed):
    """A deliberately simple two-output toy KDF from a four-bit root.

    It is bijective in seed for K_in and also makes K_out depend on the same
    seed.  The point is to model a full-entropy-looking 8-bit whitening key
    whose information-theoretic support is only 16 values.
    """
    kin = (seed * 37 + h * 91 + 5) & 0xFF
    kout = (seed * 53 + h * 17 + 9) & 0xFF
    return kin, kout


def random_permutation(seed):
    p = list(range(N))
    random.Random(seed).shuffle(p)
    return p


def derivative_set(p, support, delta):
    return {p[z] ^ p[z ^ delta] for z in support}


def full_key_tv(p, delta):
    """TV(D_delta P(U), Uniform(nonzero)) for a uniform full 8-bit shift."""
    counts = {}
    for z in range(N):
        d = p[z] ^ p[z ^ delta]
        counts[d] = counts.get(d, 0) + 1
    tv = 0.5 * sum(
        abs(counts.get(d, 0) / N - 1.0 / (N - 1))
        for d in range(1, N)
    )
    return tv


def baseline_subsample_advantage(p, delta, subsets, rng):
    """Same 16-candidate offline budget, but K_in is uniform on all 256 values.

    The attacker fixes a 16-value candidate subset T, builds D_delta(P(T)),
    and accepts when the observed difference is in that set.  Under the real
    full-key game this hits iff the unknown K_in lies in the preimage set.
    The television between the accept probabilities is the signed advantage.
    """
    rows = []
    for _ in range(subsets):
        t = rng.sample(range(N), M)
        ds = derivative_set(p, t, delta)
        coverage = sum(
            1 for z in range(N) if (p[z] ^ p[z ^ delta]) in ds
        )
        real_accept = coverage / N
        ideal_accept = len(ds) / (N - 1)
        rows.append(abs(real_accept - ideal_accept))
    return statistics.mean(rows)


def toy_experiment(h=1, delta=DELTA):
    supports = []
    kin_list = []
    kout_list = []
    for seed in range(M):
        ki, ko = toy_derived(h, seed)
        kin_list.append(ki)
        kout_list.append(ko)
        supports.append(seed)
    s = sorted(set(kin_list))
    if len(s) != M:
        raise AssertionError("toy K_in support is not 16")
    if len(set(kout_list)) != M or len(set(kin_list) & set(kout_list)) == 0:
        # No requirement here; only record what the toy schedule looks like.
        pass

    derived_rows = []
    full_key_rows = []
    baseline_rows = []
    real_accept_checks = 0
    real_total_checks = 0
    for perm_seed in PERMUTATION_SEEDS:
        p = random_permutation(perm_seed)
        all_delta = []
        for d in range(1, N):
            ds = derivative_set(p, s, d)
            # Real always accepts: all 16 derived K_in values are in S.
            # Ideal: the difference is uniform on the N-1 nonzero values.
            all_delta.append((1.0 - len(ds) / (N - 1), d, len(ds)))
        best = max(all_delta)
        idx = all_delta.index(best)
        derived_rows.append(
            {"perm_seed": perm_seed, "adv": best[0], "delta": best[1], "ideal_accept": best[2] / (N - 1)}
        )
        # The designated delta=1 attack: check every derived root.
        ds = derivative_set(p, s, delta)
        for seed in range(M):
            ki, ko = toy_derived(h, seed)
            d_obs = (p[ki] ^ ko) ^ (p[(ki ^ delta)] ^ ko)
            real_total_checks += 1
            real_accept_checks += int(d_obs in ds)
        full_key_rows.append(max(full_key_tv(p, d) for d in range(1, N)))
        baseline_rows.append(
            baseline_subsample_advantage(p, delta, BASELINE_SUBSETS, random.Random(1000 + perm_seed))
        )

    # Toy KI support test: real K_in is in S; a uniform 8-bit key is in S
    # with probability 16/256.  This enumerates all possible uniform keys.
    ki_adv = 1.0 - len(s) / N
    return {
        "n": 8,
        "N": N,
        "root_bits": 4,
        "support_size": len(s),
        "h": h,
        "support": s,
        "delta_for_two_query_attack": delta,
        "theoretical_derived_attack": {
            "real_accept": 1.0,
            "ideal_accept_upper": len(derivative_set(random_permutation(0), s, delta)) / (N - 1),
            "note": "ideal acceptance is evaluated per P as |D_delta(S)|/(N-1)",
        },
        "derived_support_attack_best_delta": {
            "number_of_random_P": len(PERMUTATION_SEEDS),
            "mean_advantage": statistics.mean(r["adv"] for r in derived_rows),
            "min_advantage": min(r["adv"] for r in derived_rows),
            "max_advantage": max(r["adv"] for r in derived_rows),
            "mean_ideal_accept": statistics.mean(r["ideal_accept"] for r in derived_rows),
            "rows": derived_rows,
        },
        "derived_support_attack_delta_1": {
            "real_accept_on_all_16_roots_all_P": real_accept_checks / real_total_checks,
            "checks": real_total_checks,
            "note": "every nonempty support value yields an accepting real transcript",
        },
        "full_key_independent_uniform_q2_optimal_TV": {
            "mean_advantage": statistics.mean(full_key_rows),
            "min_advantage": min(full_key_rows),
            "max_advantage": max(full_key_rows),
            "note": "optimal two-query XOR-difference advantage for uniform 8-bit K_in; K_out cancels",
        },
        "same_16_candidate_budget_with_full_key_Kin": {
            "mean_advantage": statistics.mean(baseline_rows),
            "min_advantage": min(baseline_rows),
            "max_advantage": max(baseline_rows),
            "note": "illustrative fixed-subset membership test, not an upper bound on full-key attacks",
        },
        "toy_KI_support_advantage": ki_adv,
    }


def toy_scaling_check(h=1, delta=1, n=12, root_bits=6, permutations=16):
    """A second finite toy at delta=1, to show the n=8 picture is not fragile."""
    size = 1 << n
    support_size = 1 << root_bits
    roots = list(range(support_size))
    kin = [(seed * 37 + h * 91 + 5) & (size - 1) for seed in roots]
    if len(set(kin)) != support_size:
        raise AssertionError("toy K_in support is not full")
    derived = []
    full_key = []
    for perm_seed in range(permutations):
        p = list(range(size))
        random.Random(100000 + perm_seed).shuffle(p)
        ds = {p[z] ^ p[z ^ delta] for z in kin}
        derived.append(1.0 - len(ds) / (size - 1))
        counts = {}
        for z in range(size):
            d = p[z] ^ p[z ^ delta]
            counts[d] = counts.get(d, 0) + 1
        tv = 0.5 * sum(
            abs(counts.get(d, 0) / size - 1.0 / (size - 1))
            for d in range(1, size)
        )
        full_key.append(tv)
    return {
        "n": n,
        "N": size,
        "root_bits": root_bits,
        "support_size": support_size,
        "number_of_random_P": permutations,
        "delta": delta,
        "derived_attack_advantage": {
            "mean": statistics.mean(derived),
            "min": min(derived),
            "max": max(derived),
            "lower_bound_1_minus_M_over_N_minus_1": 1.0 - support_size / (size - 1),
        },
        "full_key_independent_uniform_q2_optimal_TV_at_delta": {
            "mean": statistics.mean(full_key),
            "min": min(full_key),
            "max": max(full_key),
        },
        "note": "finite observations only; the full-key figure reflects public full-codebook image membership at q_E=2",
    }


def main():
    kat = check_kat()
    toy = toy_experiment()
    scaling = toy_scaling_check()
    payload = {
        "schema": "g38-em-support-attack-v1",
        "scope": "toy n=8,m=4 plus KAT derivation audit; no real T64-2 block was attacked",
        "kat": kat,
        "toy": toy,
        "toy_scaling": scaling,
        "real_parameter_note": {
            "n": 512,
            "M": 2 ** 256,
            "online_E_queries": 2,
            "offline_KDF_evaluations": "at most 2^256",
            "offline_P_evaluations": "at most 2 * 2^256 (forward only)",
            "memory": "O(1) candidate scanning (store the two online outputs and one candidate state)",
            "ideal_accept_upper": "2^256/(2^512-1) < 2^-255",
            "claimed_real_advantage_lower": "1 - 2^256/(2^512-1) > 1 - 2^-255",
            "not_an_archive_attack": "The E oracle is not exposed by A2-X; outer AEAD must be modeled separately",
        },
    }
    with (HERE / "g38_support_results.json").open("w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, sort_keys=True)
        f.write("\n")

    t = toy
    print("G3.8 support-membership toy / KAT audit")
    print("KAT:", json.dumps(kat, ensure_ascii=False))
    print("toy n=%d M=%d support=%s" % (t["n"], t["support_size"], t["support"]))
    a = t["derived_support_attack_best_delta"]
    b = t["full_key_independent_uniform_q2_optimal_TV"]
    c = t["same_16_candidate_budget_with_full_key_Kin"]
    print("derived support test (best delta, 32 random P): mean adv=%.6f min=%.6f max=%.6f"
          % (a["mean_advantage"], a["min_advantage"], a["max_advantage"]))
    print("delta=1 derived real-accept checks: %d/%d"
          % (int(t["derived_support_attack_delta_1"]["real_accept_on_all_16_roots_all_P"]
                 * t["derived_support_attack_delta_1"]["checks"]),
             t["derived_support_attack_delta_1"]["checks"]))
    print("full-key independent-uniform optimal 2-query TV: mean=%.6f min=%.6f max=%.6f"
          % (b["mean_advantage"], b["min_advantage"], b["max_advantage"]))
    print("same-budget 16-candidate membership with full-key K_in: mean adv=%.6f"
          % c["mean_advantage"])
    print("toy KI membership advantage=%.6f" % t["toy_KI_support_advantage"])
    sc = scaling
    print("toy n=12,m=6,delta=1 (16 random P): derived mean adv=%.6f, full-key optimal TV mean=%.6f"
          % (sc["derived_attack_advantage"]["mean"],
             sc["full_key_independent_uniform_q2_optimal_TV_at_delta"]["mean"]))
    print("results written to", HERE / "g38_support_results.json")


if __name__ == "__main__":
    main()
