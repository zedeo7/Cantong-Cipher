#!/usr/bin/env python3
"""G3.14 T3 toy: support-only resolution and H512 v1.2 K_ak checks.

This is a finite toy/consistency script, not a security proof.

It checks:
  A. v1.2 draft labels: unique, one terminal NUL, no label is a prefix of another.
  B. v1.2 K_ak KAT: first 32 bytes of HMAC-SHA512(K_raw, L_H512V2_AK||ctx)
     for the fixed v1.2 core KAT input.
  C. v1.2 same-family structural relations over random keys: no equality of
     K_ak with prefixes of K_pad/K_tag, and no K_pad=K_tag, in sampled trials.
  D. Same-family K_ak truncation toy: a 256-bit output constraint leaves many
     preimages; in a small random-function model mean bucket ~N/2^256 ratio,
     any preimage is cheap but the true key is not identified.
  E. H512 sampling vs candidate image: actual X sampling has full support N^2,
     while the enumerable candidate image has support ~0.632N.  The C1 attack
     has zero advantage under the actual independent-uniform key law, but has
     the predicted high advantage under a C1-shaped low-entropy seed law.
  F. A C2-shaped low-entropy seed law (K_in=K_out=R) recovers the C2 counterexample.

Run from argoseal/: python review/g314_support/g314_support_toy.py
"""

from __future__ import annotations

import hashlib
import hmac
import json
import random
import statistics
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
REVIEW = HERE.parent
OUT = HERE / "g314_support_toy_results.json"
SPEC_PATH = REVIEW / "g314_spec" / "h512_spec_v1_2.json"
KAT_PATH = REVIEW / "g314_spec" / "h512_kat_core_v1_2.json"

L_PADKEY = b"ARGSEAL4/h512/pad-key/v1\x00"
L_TAGKEY = b"ARGSEAL4/h512/tag-key/v1\x00"
L_AK_V2 = b"ARGSEAL4/h512/ak-wrap-key/v2\x00"
L_AK_V1 = b"ARGSEAL4/h512/ak-wrap-key/v1\x00"


def h512(key: bytes, msg: bytes) -> bytes:
    return hmac.new(key, msg, hashlib.sha512).digest()


def h256(key: bytes, msg: bytes) -> bytes:
    return hmac.new(key, msg, hashlib.sha256).digest()


def rand_perm(n: int, rng: random.Random) -> list[int]:
    p = list(range(n))
    rng.shuffle(p)
    return p


def labels_check(spec: dict) -> dict:
    labels = [(x["name"], x["ascii_with_nul"]) for x in spec["labels"]]
    names = [n for n, _ in labels]
    vals = [v for _, v in labels]
    prefix_pairs = [
        (names[i], names[j])
        for i, x in enumerate(vals)
        for j, y in enumerate(vals)
        if i != j and x.startswith(y)
    ]
    return {
        "label_count": len(labels),
        "all_unique": len(set(vals)) == len(vals),
        "all_one_terminal_nul": all(v.endswith("\x00") and v.count("\x00") == 1 for v in vals),
        "prefix_pairs": prefix_pairs,
        "L_H512V2_AK": [v for n, v in labels if n == "L_H512V2_AK"],
        "L_H512_PADKEY": [v for n, v in labels if n == "L_H512_PADKEY"],
        "L_H512_TAGKEY": [v for n, v in labels if n == "L_H512_TAGKEY"],
        "changed_labels": spec.get("label_policy", {}).get("changed_labels", []),
        "unchanged_labels": spec.get("label_policy", {}).get("unchanged_shared_kdf_labels", []),
        "note": "Prefix-free byte labels are necessary for injective HMAC messages; fixed-length/version-distinct labels are the design's domain separation.",
    }


def v12_kat_check(kat: dict) -> dict:
    inp = kat["inputs"]
    exp = kat["expected_outputs"]
    kraw = bytes.fromhex(inp["ss1_hex"]) + bytes.fromhex(inp["ss2_hex"])
    ctx = bytes.fromhex(inp["ctx_hex"])
    kpad = h512(kraw, L_PADKEY + ctx)
    ktag = h512(kraw, L_TAGKEY + ctx)
    kak_v2 = h512(kraw, L_AK_V2 + ctx)[:32]
    kak_v1 = h256(kraw, L_AK_V1 + ctx)
    return {
        "kraw_matches": kraw.hex() == exp["K_raw_hex"],
        "kpad_matches_expected": kpad.hex() == exp["K_pad_hex"],
        "ktag_matches_expected": ktag.hex() == exp["K_tag_hex"],
        "kak_v2_matches_expected": kak_v2.hex() == exp["K_ak_hex"],
        "kak_v2": kak_v2.hex(),
        "kak_v1_sha256": kak_v1.hex(),
        "v1_v2_kak_equal": kak_v1 == kak_v2,
        "kak_v2_equals_kpad_prefix": kak_v2 == kpad[:32],
        "kak_v2_equals_ktag_prefix": kak_v2 == ktag[:32],
        "note": "Only K_ak changes in the fixed direct-ctx core KAT; K_pad/K_tag are byte-identical to v1.1 by the unchanged /v1 core labels.",
    }


def same_family_relations(trials: int = 2000, seed: int = 14001) -> dict:
    rng = random.Random(seed)
    counts = Counter()
    for _ in range(trials):
        kraw = rng.getrandbits(512).to_bytes(64, "big")
        ctx = rng.getrandbits(272).to_bytes(34, "big")
        kp = h512(kraw, L_PADKEY + ctx)
        kt = h512(kraw, L_TAGKEY + ctx)
        ka = h512(kraw, L_AK_V2 + ctx)[:32]
        if kp == kt:
            counts["Kpad_eq_Ktag"] += 1
        if ka == kp[:32]:
            counts["Kak_eq_prefix32_Kpad"] += 1
        if ka == kt[:32]:
            counts["Kak_eq_prefix32_Ktag"] += 1
        if kp[:32] == kt[:32]:
            counts["prefix32_Kpad_eq_prefix32_Ktag"] += 1
        if ka == h256(kraw, L_AK_V1 + ctx):
            counts["Kak_v2_eq_Kak_v1_sha256"] += 1
    return {
        "trials": trials,
        "counts": {k: counts.get(k, 0) for k in [
            "Kpad_eq_Ktag", "Kak_eq_prefix32_Kpad", "Kak_eq_prefix32_Ktag",
            "prefix32_Kpad_eq_prefix32_Ktag", "Kak_v2_eq_Kak_v1_sha256"]},
        "note": "Empirical structural sanity check only. Domain separation plus HMAC-SHA512 PRF is the formal argument; collisions are not asserted impossible, only negligible (~2^-256 / 2^-512).",
    }


def truncation_preimage_toy(domain: int = 4096, out_bits: int = 6, seed: int = 14002) -> dict:
    """Small random-function model for a 512->256-bit K_ak-like output.

    Scaled so domain=2^12 and output=2^6 (a 2x bit reduction, whereas real
    K_ak is 256-bit from a 512-bit domain, also a 2x bit reduction).
    """
    rng = random.Random(seed)
    out_n = 1 << out_bits
    H = [rng.randrange(out_n) for _ in range(domain)]
    cnt = Counter(H)
    buckets = list(cnt.values())
    # A uniformly random K_ak target (conditioned on being hit) has the
    # average bucket size.  Collect the real target buckets from all keys.
    key_bucket = [cnt[H[k]] for k in range(domain)]
    return {
        "domain_N": domain, "output_size": out_n, "output_bits": out_bits,
        "mean_bucket": domain / out_n,
        "observed_mean_bucket": statistics.mean(buckets),
        "min_bucket": min(buckets), "max_bucket": max(buckets),
        "expected_trials_to_find_any_preimage": out_n,
        "expected_trials_to_find_true_key": domain,
        "true_key_fraction_for_random_consistent_key": 1 / domain,
        "note": "A small K_ak output only restricts K_raw to a large bucket. Finding one preimage is cheap relative to finding the true K_raw; with known X, each false preimage is rejected by Pad/Tag, and all preimages would require scanning the 512-bit domain. This is the IFM intuition, not a real HMAC theorem.",
    }


def h512_sampling_vs_cover(n: int = 6, trials: int = 300, seed: int = 14003) -> dict:
    """H512-like F0:N->N and G:N->N^2 candidate image, vs true sampling law U_{N^2}."""
    rng = random.Random(seed)
    N = 1 << n
    image_sizes = []
    projection_in = []
    projection_out = []
    tvs = []
    for _ in range(trials):
        F0 = [rng.randrange(N) for _ in range(N)]
        G = [rng.randrange(N * N) for _ in range(N)]
        xs = [G[F0[k]] for k in range(N)]
        SX = set(xs)
        image_sizes.append(len(SX))
        projection_in.append(len({x & (N - 1) for x in SX}))
        projection_out.append(len({x >> n for x in SX}))
        cnt = Counter(xs)
        tvs.append(0.5 * sum(abs(c / N - 1 / len(SX)) for c in cnt.values()))
    log2N = n
    return {
        "n": n, "N": N, "trials": trials,
        "true_key_distribution_support": N * N,
        "mean_candidate_X_image": statistics.mean(image_sizes),
        "mean_candidate_Kin_projection": statistics.mean(projection_in),
        "mean_candidate_Kout_projection": statistics.mean(projection_out),
        "mean_TV_pushforward_vs_uniform_on_image": statistics.mean(tvs),
        "note": "Candidate image is the range of k -> C xor Pad(k) / G(F0(k)); true X is sampled U_{N^2}. A set is not a probability law: the image law weighted by uniform K_raw has preimage weights, and uniform-on-image is a further artificial choice.",
    }


def support_resolution_attacks(n: int = 6, trials: int = 20000, seed: int = 14004) -> dict:
    """C1/C2 attacks under actual D0 vs C1/C2-shaped low-entropy seed laws."""
    rng = random.Random(seed)
    N = 1 << n

    # C1 attack under D0: y=E(0), z=P(0), accept y xor z in B (|B|=4).
    B = set(range(4))
    real_accepts = ideal_accepts = 0
    for _ in range(trials):
        P = rand_perm(N, rng)
        Pi = rand_perm(N, rng)
        a = rng.randrange(N)
        b = rng.randrange(N)
        y = P[a] ^ b
        z = P[0]
        if (y ^ z) in B:
            real_accepts += 1
        if ((Pi[0] ^ P[0]) in B):
            ideal_accepts += 1
    d0_real = real_accepts / trials
    d0_ideal = ideal_accepts / trials

    # C1-shaped low-entropy seed law: K_in=0, K_out uniform B.
    seed_real = 1.0
    seed_ideal = len(B) / N
    c1_seed_adv = seed_real - seed_ideal

    # C2 attack under D0 and under C2-shaped seed law (K_in=K_out=R in A).
    M = 8
    A = set(range(M))
    Z = list(range(0, M, 2))
    T = len(Z)
    c2_d0_real_acc = c2_d0_ideal_acc = 0
    c2_low_real_acc = c2_low_ideal_acc = 0
    for _ in range(trials):
        P = rand_perm(N, rng)
        Pi = rand_perm(N, rng)
        # D0
        a = rng.randrange(N)
        b = rng.randrange(N)
        e0 = P[a] ^ b
        e1 = P[a ^ 1] ^ b
        if any(P[z] == (e0 ^ z) or P[z] == (e1 ^ (z ^ 1)) for z in Z):
            c2_d0_real_acc += 1
        y0, y1 = Pi[0], Pi[1]
        if any(P[z] == (y0 ^ z) or P[z] == (y1 ^ (z ^ 1)) for z in Z):
            c2_d0_ideal_acc += 1
        # C2-shaped seed
        a2 = rng.randrange(M)
        e0b = P[a2] ^ a2
        e1b = P[a2 ^ 1] ^ a2
        if any(P[z] == (e0b ^ z) or P[z] == (e1b ^ (z ^ 1)) for z in Z):
            c2_low_real_acc += 1
        if any(P[z] == (y0 ^ z) or P[z] == (y1 ^ (z ^ 1)) for z in Z):
            c2_low_ideal_acc += 1

    return {
        "n": n, "N": N, "trials": trials,
        "D0_support": N * N,
        "C1_low_seed_support": len(B),
        "C2_low_seed_support": M,
        "C1_attack_under_D0": {"real_accept": d0_real, "ideal_accept": d0_ideal,
                                "advantage": d0_real - d0_ideal, "exact_expected_adv": 0.0},
        "C1_attack_under_C1_seed_law": {"real_accept": seed_real, "ideal_accept": seed_ideal,
                                         "advantage": c1_seed_adv},
        "C2_attack_under_D0": {"real_accept": c2_d0_real_acc / trials,
                                "ideal_accept": c2_d0_ideal_acc / trials,
                                "advantage": (c2_d0_real_acc - c2_d0_ideal_acc) / trials},
        "C2_attack_under_C2_seed_law": {"real_accept": c2_low_real_acc / trials,
                                         "ideal_accept": c2_low_ideal_acc / trials,
                                         "advantage": (c2_low_real_acc - c2_low_ideal_acc) / trials,
                                         "theoretical_lower_bound": 1 - M / N},
        "note": "D0 is the actual H512 X sampling law (independent uniform N^2). The C1/C2 attacks are near-perfect only for their matching shaped laws; the same attack under D0 has the ideal/random acceptance rate (advantage 0 in C1).",
    }


def main() -> None:
    spec = json.loads(SPEC_PATH.read_text(encoding="utf-8"))
    kat = json.loads(KAT_PATH.read_text(encoding="utf-8"))
    result = {
        "purpose": "G3.14 T3 finite toy: H512 support-only resolution and v1.2 same-family K_ak checks; not a security proof.",
        "v12_labels": labels_check(spec),
        "v12_kat": v12_kat_check(kat),
        "v12_same_family_relations": same_family_relations(),
        "truncation_preimage_toy": truncation_preimage_toy(),
        "h512_sampling_vs_cover": h512_sampling_vs_cover(),
        "support_resolution_attacks": support_resolution_attacks(),
        "notes": [
            "Actual H512 sampling: X uniform 1024 bits, K_in/K_out independent uniform 512 bits; candidate image ~0.632N is not a sampling distribution.",
            "In the jPRF ideal hybrid, C/T are independent of X and the EM keys are independent uniform; the Codex baseline applies only there.",
            "C1/C2-shaped low-entropy seed definitions can reproduce the counterexamples, but the canonical v1.1/v1.2 X sampling does not.",
            "v1.2 same-family argument still relies on HMAC-SHA512 multi-query/nested PRF and domain separation; it does not prove HMAC PRF or eliminate fixed P_T/A6 obligations.",
        ],
    }
    OUT.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
