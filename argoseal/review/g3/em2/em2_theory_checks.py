#!/usr/bin/env python3
"""G3.5 EM theory checks (standard library only, Python 3.12).

Scope: toy verifications of statements used in review/G3.5_EM_THEORY.md.
Nothing here is a security proof for T64-2; no production file is touched.

Checks
------
1. Recompute the rev.1 KAT K_in/K_out from AK and H_full with an independent
   HMAC/HKDF implementation (SHA-512, RFC 5869 Extract then Expand).
2. n=2 exhaustive toy: for uniform random P and independent uniform K1,K2 the
   construction-only distribution of E_K is exactly uniform over all N! permutations;
   in particular q_P=0 gives exactly zero PRP advantage (for any E-query strategy).
3. n=2 exhaustive toy for P=identity: E_K is a uniform XOR-translation; the
   two-query test E(0) xor E(1) == 1 has advantage 1 - 1/(N-1). This exhibits a
   fixed public P for which no universal EM bound can hold. The n=512 value of the
   same expression is printed symbolically.
4. Toy support/entropy illustrations: (a) a key schedule with a b-bit root secret
   can have at most 2^b joint outputs, so its output cannot be statistically uniform
   on a larger space; (b) conditioning a 16-bit secret on an 8-bit public tag
   (ideal-MAC proxy) leaves about 256 candidates per tag. These are toy heuristics
   for the real 256-bit AK + 128-bit header_tag discussion, not statements about
   SHA-256 or XChaCha20-Poly1305.

Run from argoseal/:  python review/g3/em2/em2_theory_checks.py
Outputs: em2_theory_checks.json and (via the caller) a log.
"""
from __future__ import annotations

import hashlib
import hmac
import itertools
import json
import math
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
VEC = ROOT / "docs" / "vectors-a2-t64.json"
OUT = Path(__file__).with_suffix(".json")


def hkdf_extract(hashmod, salt: bytes, ikm: bytes) -> bytes:
    # RFC 5869: PRK = HMAC-Hash(salt, IKM); the salt is the HMAC key.
    return hmac.new(salt, ikm, hashmod).digest()


def hkdf_expand(hashmod, prk: bytes, info: bytes, length: int) -> bytes:
    out = b""
    t = b""
    i = 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashmod).digest()
        out += t
        i += 1
    return out[:length]


def hkdf(hashmod, ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    return hkdf_expand(hashmod, hkdf_extract(hashmod, salt, ikm), info, length)


def kat_check() -> dict:
    d = json.loads(VEC.read_text(encoding="utf-8"))
    k = d["kat"]
    ak = bytes.fromhex(k["ak_hex"])
    hfull = bytes.fromhex(k["h_full_hex"])
    p_t64 = bytes.fromhex(k["p_t64_hex"])
    info_in = bytes.fromhex(k["info_in_hex"])
    info_out = bytes.fromhex(k["info_out_hex"])

    label_in = b"ARGSEAL3/tensor64-v2/key-in/v1\x00"
    label_out = b"ARGSEAL3/tensor64-v2/key-out/v1\x00"
    assert info_in == label_in + p_t64
    assert info_out == label_out + p_t64
    assert hashlib.sha256(k["header_ascii"].encode()).hexdigest() == hfull.hex()
    assert len(ak) == 32 and len(hfull) == 32

    kin = hkdf(hashlib.sha512, ak, hfull, info_in, 64)
    kout = hkdf(hashlib.sha512, ak, hfull, info_out, 64)
    assert kin.hex() == k["k_in_hex"]
    assert kout.hex() == k["k_out_hex"]
    assert kin != kout
    return {
        "kat_ak_hex": ak.hex(),
        "kat_h_full_hex": hfull.hex(),
        "info_in_hex": info_in.hex(),
        "info_out_hex": info_out.hex(),
        "k_in_matches_vector": True,
        "k_out_matches_vector": True,
        "label_prefixes_differ": True,
        "salt_is_public_h_full_hex": hfull.hex(),
        "note": "HKDF-Extract's HMAC key is the public salt H_full; AK is the IKM (message).",
    }


def toy_uniformity(n: int = 2) -> dict:
    N = 1 << n
    perms = list(itertools.permutations(range(N)))

    # Construction-only distribution: all P, K1, K2.
    joint = Counter()
    for k1 in range(N):
        for k2 in range(N):
            for p in perms:
                e = tuple(p[x ^ k1] ^ k2 for x in range(N))
                joint[e] += 1
    assert set(joint) == set(perms)
    assert set(joint.values()) == {N * N}
    assert sum(joint.values()) == len(perms) * N * N

    # For every fixed (K1, K2), P -> E is a bijection on permutations.
    for k1 in range(N):
        for k2 in range(N):
            c = Counter(tuple(p[x ^ k1] ^ k2 for x in range(N)) for p in perms)
            assert set(c) == set(perms) and set(c.values()) == {1}

    # Even with K1 fixed and only K2 uniform, E is uniform over permutations.
    by_fixed_k1 = {}
    for k1 in range(N):
        c = Counter()
        for k2 in range(N):
            for p in perms:
                e = tuple(p[x ^ k1] ^ k2 for x in range(N))
                c[e] += 1
        assert set(c) == set(perms) and set(c.values()) == {N}
        by_fixed_k1[str(k1)] = N
    return {
        "n": n,
        "N": N,
        "permutations": len(perms),
        "joint_triples": len(perms) * N * N,
        "each_E_count": N * N,
        "for_every_fixed_K1_K2_P_to_E_is_a_bijection": True,
        "support_is_all_permutations": True,
        "uniform_for_each_fixed_K1_with_uniform_K2": True,
        "conclusion": "P uniform + K1,K2 uniform (or K1 fixed) => E exactly uniform when there is no P oracle; q_P=0 advantage is 0.",
    }


def toy_identity_counterexample(n: int = 2) -> dict:
    N = 1 << n
    perms = list(itertools.permutations(range(N)))

    # P = identity: E_K(x) = x xor (K1 xor K2), a uniform XOR-translation.
    dist = Counter()
    for k1 in range(N):
        for k2 in range(N):
            e = tuple(x ^ k1 ^ k2 for x in range(N))
            dist[e] += 1
    translations = set(dist)
    assert len(translations) == N
    assert all(v == N for v in dist.values())

    # Test T: query E(0), E(1); accept iff E(0) xor E(1) == 1.
    # Real (P=identity): always accepts. Ideal (uniform random permutation):
    # Pr[Pi(0) xor Pi(1) == 1] = 1/(N-1).
    real_accept = sum(v for e, v in dist.items() if e[0] ^ e[1] == 1) / sum(dist.values())
    ideal_accept = sum(1 for p in perms if p[0] ^ p[1] == 1) / len(perms)
    assert real_accept == 1.0
    advantage_toy = real_accept - ideal_accept

    # n=512 symbolic value.
    return {
        "n": n,
        "identity_E_support_size": len(translations),
        "identity_E_values": {str(e): c for e, c in sorted(dist.items())},
        "number_of_translations": N,
        "total_permutations": len(perms),
        "two_query_test": "query E(0), E(1); accept (real) iff E(0) xor E(1) == 1",
        "real_accept_prob_toy": real_accept,
        "ideal_accept_prob_toy": ideal_accept,
        "advantage_toy": advantage_toy,
        "n512_advantage": "1 - 1/(2**512 - 1)",
        "note": "This uses only E queries (no P oracle), so even the construction-only distribution is non-uniform for fixed P=identity at n=512.",
    }


def toy_fixed_public_prp(n: int = 2) -> dict:
    """One-query trivial PRP distinguisher for every fixed PUBLIC permutation."""
    N = 1 << n
    perms = list(itertools.permutations(range(N)))
    # B_P queries O(0) and accepts iff O(0) == P(0).  For fixed P:
    #   O = P : accepts with probability 1.
    #   O = pi uniform : Pr[pi(0) == P(0)] = (N-1)!/N! = 1/N.
    ideal = sum(1 for p in perms if p[0] == 0) / len(perms)  # WLOG P=identity
    assert ideal == 1.0 / N
    # For every possible public value P(0), exactly (N-1)! random permutations match it.
    match_counts = {v: sum(1 for q in perms if q[0] == v) for v in range(N)}
    assert set(match_counts.values()) == {ideal * len(perms)}
    return {
        "n": n,
        "queries": 1,
        "distinguisher": "query O(0); accept iff O(0) == P(0) for the public fixed P",
        "fixed_P_accept_prob": 1.0,
        "random_permutation_accept_prob": ideal,
        "advantage": 1.0 - ideal,
        "formula": "1 - 2**-n",
        "conclusion": "For every fixed public P (not just identity), Adv^prp_P(1) >= 1 - 2^-n; the P-PRP assumption is false, not OPEN.",
    }


def toy_entropy_cap() -> dict:
    # (a) support: 8-bit root secret -> 2x16-byte derived output, at most 256 outputs.
    root_bits = 8
    outputs = set()
    for ak in range(1 << root_bits):
        a = ak.to_bytes(2, "big")
        y1 = hkdf(hashlib.sha256, a, b"public-salt", b"label-1", 16)
        y2 = hkdf(hashlib.sha256, a, b"public-salt", b"label-2", 16)
        outputs.add(y1 + y2)
    support = len(outputs)
    assert support <= 1 << root_bits
    total_space = 1 << (32 * 8)
    # TV distance from uniform on the full 256-bit output space is >= 1 - support/total_space.
    tv_lower = 1.0 - support / total_space

    # (b) toy public-tag conditioning: 16-bit secret, 8-bit public tag.
    tag_bits = 8
    buckets: dict[int, list[int]] = {}
    for ak in range(1 << 16):
        tag = int.from_bytes(hashlib.sha256(b"tag" + ak.to_bytes(2, "big")).digest()[: tag_bits // 8], "big")
        buckets.setdefault(tag, []).append(ak)
    sizes = [len(v) for v in buckets.values()]
    avg = sum(sizes) / len(sizes)
    entropy_bits = -sum((s / (1 << 16)) * math.log2(s / (1 << 16)) for s in sizes)
    return {
        "support_toy": {
            "root_bits": root_bits,
            "derived_bytes": 32,
            "distinct_joint_outputs": support,
            "support_upper_bound": 1 << root_bits,
            "total_output_space": total_space,
            "TV_distance_from_uniform_lower_bound": tv_lower,
            "TV_distance_from_uniform_lower_bound_exact": "1 - 256/2**256 = 1 - 2**-248",
            "note": "A 256-bit root cannot be information-theoretically uniform on 1024/1280 output bits; only computational pseudorandomness is possible.",
        },
        "public_tag_toy": {
            "secret_bits": 16,
            "public_tag_bits": tag_bits,
            "average_candidates_per_tag": avg,
            "empirical_H(secret|tag)_bits": entropy_bits,
            "note": "Ideal-MAC proxy only: the real header_tag is 128 bits under AK; this toy illustrates the conditioning direction, not a theorem about SHA-256 or XChaCha20-Poly1305.",
        },
    }


def main() -> None:
    result = {
        "script": "review/g3/em2/em2_theory_checks.py",
        "status": "toy/verification only; not a security proof of T64-2",
        "kat": kat_check(),
        "toy_uniformity": toy_uniformity(2),
        "toy_identity_counterexample": toy_identity_counterexample(2),
        "toy_fixed_public_prp_trivial": toy_fixed_public_prp(2),
        "toy_entropy": toy_entropy_cap(),
    }
    OUT.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
