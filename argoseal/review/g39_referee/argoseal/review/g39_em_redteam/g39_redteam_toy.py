#!/usr/bin/env python3
"""G3.9 independent EM red-team toys for the X-Seed proposal.

Standard library only (Python 3.12).  These are toy random-permutation
calculations, NOT attacks on the real 512-bit T64-2 construction and NOT a
proof about actual P_T.  They illustrate four points:

1. Wrapped-seed support re-enumeration: if xseed_ct is encrypted under a key
   derived from a 256-bit AK, an attacker can enumerate AK candidates and
   decrypt to obtain candidate (K_in,K_out) values.  With a-bits of AK the
   candidate set size is at most 2^a, not the entropy of the wrapped seed.
   This toy uses a-bits = n/2 (analog of 256 vs 512).
2. A symmetric attack for a low-support K_out: enumerate K_out candidates,
   invert the public P to recover K_in, and check the second E query.
3. Full-support public-codebook difference-image test: even when K_in,K_out
   are uniform full-support, a fixed public P admits a q_E=2 test with offline
   work N=2^n and constant advantage (image size <= N/2).
4. A deterministic hash-based KDF from n seed bits to n key bits need not be
   uniform or surjective; toy image sizes illustrate why X-Seed-H needs its
   own HKDF-PRG assumption (the exact real function is not tested here).

Run from argoseal/:  python review/g39_em_redteam/g39_redteam_toy.py
Writes g39_redteam_toy_results.json in this directory.
"""

from __future__ import annotations

import hashlib
import json
import math
import random
import statistics
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUT = HERE / "g39_redteam_toy_results.json"


def rand_perm(n: int, seed: int) -> list[int]:
    N = 1 << n
    p = list(range(N))
    random.Random(seed).shuffle(p)
    return p


def inv_perm(p: list[int]) -> list[int]:
    inv = [0] * len(p)
    for i, v in enumerate(p):
        inv[v] = i
    return inv


def image(p: list[int], S, delta: int) -> set[int]:
    return {p[z] ^ p[z ^ delta] for z in S}


def pad_bits(a: int, bits: int, domain: bytes = b"xseed-wrap-pad") -> int:
    raw = hashlib.sha256(domain + a.to_bytes(4, "big")).digest()
    return int.from_bytes(raw[: (bits + 7) // 8], "big") & ((1 << bits) - 1)


def tag_bits(a: int, x: int, bits: int, domain: bytes = b"xseed-wrap-tag") -> int:
    d = hashlib.sha256(domain + a.to_bytes(4, "big") + x.to_bytes(4, "big")).digest()
    return int.from_bytes(d[: (bits + 7) // 8], "big") >> (8 * ((bits + 7) // 8) - bits)


def toy_wrapped_seed(n: int = 8, ak_bits: int = 4, samples: int = 16, tag_bits_: int = 4):
    """Toy AEAD-like wrap under a key derived from an ak_bits secret.

    The seed X is 2n bits: two n-bit halves.  A deterministic hash-derived
    pad is the toy stream cipher; a truncated hash is the toy tag.  The real
    scheme uses 256-bit AK and a 1024-bit seed; the structural point is that
    candidate generation is over 2^ak_bits keys, not over 2^(2n) seeds.
    """
    N = 1 << n
    A = 1 << ak_bits
    Xbits = 2 * n
    assert Xbits <= 32
    rows = []
    for s in range(samples):
        rng = random.Random(51000 + 97 * n + s)
        P = rand_perm(n, 81000 + 13 * s)
        ak_true = rng.randrange(A)
        x_true = rng.randrange(1 << Xbits)
        c = x_true ^ pad_bits(ak_true, Xbits)

        delta = 1
        k_in_all = []
        k_in_valid = []
        for a in range(A):
            x_cand = c ^ pad_bits(a, Xbits)
            k_in = x_cand >> n
            k_in_all.append(k_in)
            if tag_bits(a, x_cand, tag_bits_) == tag_bits(ak_true, x_true, tag_bits_):
                k_in_valid.append(k_in)
        true_k_in = x_true >> n
        assert true_k_in in k_in_all
        assert true_k_in in k_in_valid
        S_all = set(k_in_all)
        S_valid = set(k_in_valid)
        I_all = image(P, S_all, delta)
        I_valid = image(P, S_valid, delta)
        rows.append(
            {
                "sample": s,
                "ak_true": ak_true,
                "S_all_size": len(S_all),
                "S_valid_size": len(S_valid),
                "I_all_size": len(I_all),
                "I_valid_size": len(I_valid),
                "ideal_accept_all": len(I_all) / (N - 1),
                "ideal_accept_valid": len(I_valid) / (N - 1),
                "advantage_all": 1.0 - len(I_all) / (N - 1),
                "advantage_valid": 1.0 - len(I_valid) / (N - 1),
            }
        )
    return {
        "n": n,
        "N": N,
        "ak_bits": ak_bits,
        "seed_bits": Xbits,
        "number_of_candidate_AK": A,
        "tag_bits_toy": tag_bits_,
        "samples": samples,
        "mean_S_all_size": statistics.mean(r["S_all_size"] for r in rows),
        "mean_S_valid_size": statistics.mean(r["S_valid_size"] for r in rows),
        "mean_advantage_all": statistics.mean(r["advantage_all"] for r in rows),
        "mean_advantage_valid": statistics.mean(r["advantage_valid"] for r in rows),
        "all_S_all_le_2_pow_ak": all(r["S_all_size"] <= A for r in rows),
        "rows": rows,
        "conclusion": "Enumerating the 2^ak_bits wrapping-key candidates yields candidate K_in values containing the true one; the support-set test runs with at most 2^ak_bits candidates, not 2^(seed_bits). AK tags only shrink the candidate set, not the enumeration cost.",
    }


def toy_kout_symmetric(n: int = 8, support_bits: int = 4, samples: int = 4, delta: int = 1):
    """Exact ideal acceptance of the low-support K_out attack for toy P.

    Real: query y0=E(0), y1=E(delta).  For every t in a known K_out support T,
    set z=P^{-1}(y0 xor t); accept if P(z xor delta) xor t == y1.  The true
    K_out makes this hold.  Ideal: (y0,y1) is a uniform ordered distinct pair;
    union-bound ideal acceptance <= |T|/(N-1).  We compute the exact count for
    the toy P and T.
    """
    N = 1 << n
    M = 1 << support_bits
    rows = []
    for s in range(samples):
        P = rand_perm(n, 71000 + 19 * s)
        Pinv = inv_perm(P)
        rng = random.Random(35100 + s)
        T = rng.sample(range(N), M)
        pairs = set()
        for t in T:
            for y0 in range(N):
                z = Pinv[y0 ^ t]
                y1 = P[z ^ delta] ^ t
                if y1 != y0:
                    pairs.add((y0, y1))
        ideal = len(pairs) / (N * (N - 1))
        rows.append(
            {
                "sample": s,
                "support_size": M,
                "ideal_accept_exact": ideal,
                "union_bound": M / (N - 1),
                "advantage_exact": 1.0 - ideal,
                "real_accept": 1.0,
            }
        )
    return {
        "n": n,
        "N": N,
        "delta": delta,
        "support_bits": support_bits,
        "support_size": M,
        "samples": samples,
        "mean_ideal_accept_exact": statistics.mean(r["ideal_accept_exact"] for r in rows),
        "mean_advantage_exact": statistics.mean(r["advantage_exact"] for r in rows),
        "all_ideal_le_union_bound": all(r["ideal_accept_exact"] <= r["union_bound"] for r in rows),
        "rows": rows,
        "conclusion": "If K_out has known support T, enumerating t in T and using P^{-1} gives a q_E=2 real-accept=1 test with ideal acceptance <= |T|/(N-1). Both whitening keys need large independent support, not only K_in.",
    }


def toy_full_support(n: int, samples: int, delta: int = 1):
    """Full-uniform-K difference-image test at offline cost N: image <= N/2."""
    N = 1 << n
    rows = []
    for s in range(samples):
        P = rand_perm(n, 91000 + 37 * n + s)
        I = image(P, range(N), delta)
        ideal = len(I) / (N - 1)
        rows.append(
            {
                "sample": s,
                "image_size": len(I),
                "image_fraction": len(I) / N,
                "ideal_accept_exact": ideal,
                "advantage_exact": 1.0 - ideal,
            }
        )
    return {
        "n": n,
        "N": N,
        "delta": delta,
        "samples": samples,
        "mean_image_size": statistics.mean(r["image_size"] for r in rows),
        "mean_image_fraction": statistics.mean(r["image_fraction"] for r in rows),
        "mean_ideal_accept_exact": statistics.mean(r["ideal_accept_exact"] for r in rows),
        "mean_advantage_exact": statistics.mean(r["advantage_exact"] for r in rows),
        "min_advantage_exact": min(r["advantage_exact"] for r in rows),
        "max_advantage_exact": max(r["advantage_exact"] for r in rows),
        "all_image_sizes_le_N_over_2": all(r["image_size"] <= N // 2 for r in rows),
        "rows": rows,
        "conclusion": "For any fixed P, S=all N keys has I_delta(S) of size <= N/2; real accept=1, ideal accept<=~1/2. Offline cost N=2^n. This is the public-codebook/birthday threshold, not a sub-2^n attack.",
    }


def toy_hash_support(n: int = 12, samples: int = 16, delta: int = 1):
    """Toy hash map from an n-bit seed to an n-bit K_in: image may be < N."""
    N = 1 << n
    # One deterministic toy hash per n; image size is exact for this toy function.
    img = set()
    num_bytes = (n + 7) // 8
    for x in range(N):
        d = hashlib.sha256(b"toy-KDF" + x.to_bytes(4, "big")).digest()
        img.add(int.from_bytes(d[:num_bytes], "big") >> (8 * num_bytes - n))
    rows = []
    for s in range(samples):
        P = rand_perm(n, 61000 + n * 23 + s)
        I = image(P, img, delta)
        ideal = len(I) / (N - 1)
        rows.append(
            {
                "sample": s,
                "image_size": len(img),
                "ideal_accept": ideal,
                "advantage": 1.0 - ideal,
            }
        )
    return {
        "n": n,
        "N": N,
        "delta": delta,
        "seed_bits": n,
        "key_bits": n,
        "toy_hash_image_size": len(img),
        "toy_hash_image_fraction": len(img) / N,
        "mean_ideal_accept": statistics.mean(r["ideal_accept"] for r in rows),
        "mean_advantage": statistics.mean(r["advantage"] for r in rows),
        "rows": rows,
        "conclusion": "A deterministic hash/KDF from n uniform seed bits to n key bits is not automatically uniform or surjective. This toy only illustrates the general issue; it is not a claim about real HKDF-SHA-512.",
    }


def real_parameter_notes():
    return {
        "rev1_support_attack": {
            "K_in_support_bits": 256,
            "offline_candidates": "2^256",
            "ideal_false_accept_bound": "2^256/(2^512-1) ~= 2^-256",
            "advantage_lower": "1 - 2^256/(2^512-1) ~= 1",
        },
        "xseed_as_specified_wrapped_under_AK": {
            "wrapping_key_space_bits": 256,
            "candidate_K_in_set_bound": "at most 2^256 (one candidate per AK input; tag-valid subset is smaller)",
            "candidate_generation_cost": "2^256 wrapping-key/decryption evaluations",
            "ideal_false_accept_bound_using_all_candidates": "2^256/(2^512-1) ~= 2^-256",
            "advantage_lower": "~1 at 2^256 offline work (plus 2 E queries)",
            "note": "This is the red-team objection: the 1024-bit X seed's ciphertext is public; enumerating the 256-bit AK yields candidate decryptions. The support-set attack is not moved to 2^512.",
        },
        "if_keys_truly_uniform_full_support": {
            "full_scan_candidates": "2^512",
            "image_size_bound": "N/2 = 2^511",
            "ideal_false_accept_bound": "<= (N/2)/(N-1) ~= 1/2",
            "advantage_lower": ">= ~1/2 at 2^512 offline work",
            "note": "Public-codebook/birthday threshold; not a sub-2^512 break. Fixed public P remains different from the random-P EM theorem.",
        },
        "symmetric_low_support_K_out": {
            "K_out_support_bits_if_left_256": 256,
            "offline_candidates": "2^256",
            "real_accept": 1,
            "ideal_false_accept_bound": "2^256/(2^512-1) ~= 2^-256",
            "note": "Uses P^{-1}; both K_in and K_out must be independent high-support.",
        },
        "overall_security_ceiling": "AK(256) brute force can decrypt X-Seed when K_wrap is AK-derived; whole-archive key-recovery ceiling remains about 2^256, not 2^512.",
    }


def main():
    result = {
        "schema": "g39-em-redteam-toys-v1",
        "scope": "toy n=8/12 random-permutation checks; no real T64-2 attack; no production code touched",
        "toy_wrapped_seed_support": toy_wrapped_seed(n=8, ak_bits=4, samples=16, tag_bits_=4),
        "toy_kout_symmetric": toy_kout_symmetric(n=8, support_bits=4, samples=4, delta=1),
        "toy_full_support_n8": toy_full_support(n=8, samples=16, delta=1),
        "toy_full_support_n12": toy_full_support(n=12, samples=8, delta=1),
        "toy_hash_support_n12": toy_hash_support(n=12, samples=8, delta=1),
        "real_parameter_notes": real_parameter_notes(),
    }
    OUT.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
