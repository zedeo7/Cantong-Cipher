#!/usr/bin/env python3
"""G3.10 independent red-team toys for X-Seed-DP2 and the C2 cascade.

Pure standard library.  These are small random-permutation toys; they are not
attacks on the real 512-bit construction and not proofs about actual P_T.

Toy parameterization: block bits n in {8,12}, each one of K1,K2 has k=n/2
bits, X has 2n bits (two n-bit halves), and the joint tag is an n-bit toy
HMAC-SHA512 image (real: 512-bit tag).  Thus k=4/6, pair space 2^(2k)=256/4096,
X space 2^(2n)=65536/16777216.  Pads use two HMAC-SHA256 blocks per key
(one n-bit block for each half of X).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import random
import statistics
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUT = HERE / "g310_redteam_toy_results.json"


def hm_bits(key: bytes, msg: bytes, bits: int, hashfn=hashlib.sha512) -> int:
    d = hmac.new(key, msg, hashfn).digest()
    nb = (bits + 7) // 8
    return int.from_bytes(d[:nb], "big") >> (8 * nb - bits)


def key_bytes(v: int, nbits: int) -> bytes:
    return v.to_bytes((nbits + 7) // 8, "big")


def toy_pad(key: int, role: int, nonce: int, n: int, k: int) -> int:
    """2n-bit toy Pad = two n-bit HMAC-SHA256 blocks (role-separated)."""
    kb = key_bytes(key, k)
    out = 0
    for c in range(2):
        msg = b"RT/DP2/pad" + bytes([role]) + key_bytes(nonce, 24) + bytes([c])
        out = (out << n) | hm_bits(kb, msg, n, hashlib.sha256)
    return out


def toy_tag(key: int, nbits_key: int, msg: bytes, bits: int) -> int:
    return hm_bits(key_bytes(key, nbits_key), msg, bits, hashlib.sha512)


def rand_perm(n: int, seed: int) -> list[int]:
    N = 1 << n
    p = list(range(N))
    random.Random(seed).shuffle(p)
    return p


def diff_image(p: list[int], S, delta: int = 1) -> set[int]:
    return {p[z] ^ p[z ^ delta] for z in S}


def dp2_toy(n: int, samples: int, seed_base: int) -> dict:
    N = 1 << n
    k = n // 2
    A = 1 << k
    rows = []
    for s in range(samples):
        rng = random.Random(seed_base + 101 * n + s)
        P = rand_perm(n, seed_base + 777 * n + s)
        k1 = rng.randrange(A)
        k2 = rng.randrange(A)
        nonce = rng.randrange(1 << 16)
        x = rng.randrange(1 << (2 * n))
        s1 = toy_pad(k1, 1, nonce, n, k)
        s2 = toy_pad(k2, 2, nonce, n, k)
        c = x ^ s1 ^ s2
        tag_msg = b"RT/DP2/tag" + key_bytes(nonce, 16) + key_bytes(c, 2 * n)
        t = toy_tag((k1 << k) | k2, 2 * k, tag_msg, n)

        S_kin = set()
        S_kout = set()
        S_x = set()
        valid_pairs = []
        valid_kin = set()
        for a in range(A):
            sa = toy_pad(a, 1, nonce, n, k)
            for b in range(A):
                sb = toy_pad(b, 2, nonce, n, k)
                xx = c ^ sa ^ sb
                S_x.add(xx)
                S_kin.add(xx >> n)
                S_kout.add(xx & (N - 1))
                if toy_tag((a << k) | b, 2 * k, tag_msg, n) == t:
                    valid_pairs.append((a, b))
                    valid_kin.add(xx >> n)
        I = diff_image(P, S_kin)
        ideal = len(I) / (N - 1)
        I_valid = diff_image(P, valid_kin) if valid_kin else set()

        # Old single-mask reference using only K1's pad.
        S_old = {(c ^ toy_pad(a, 1, nonce, n, k)) >> n for a in range(A)}
        I_old = diff_image(P, S_old)
        S_one_seed = set()
        for a in range(A):
            b = (5 * a + 3) % A
            S_one_seed.add((c ^ toy_pad(a, 1, nonce, n, k) ^ toy_pad(b, 2, nonce, n, k)) >> n)
        I_one_seed = diff_image(P, S_one_seed)

        rows.append(
            {
                "true_kin_in": (x >> n) in S_kin,
                "true_kout_in": (x & (N - 1)) in S_kout,
                "true_x_in": x in S_x,
                "S_kin_size": len(S_kin),
                "S_kout_size": len(S_kout),
                "S_x_size": len(S_x),
                "valid_pair_count": len(valid_pairs),
                "valid_kin_size": len(valid_kin),
                "I_size": len(I),
                "ideal_accept": ideal,
                "advantage": 1.0 - ideal,
                "I_valid_size": len(I_valid),
                "old_S_kin_size": len(S_old),
                "old_advantage": 1.0 - len(I_old) / (N - 1),
                "one_seed_S_kin_size": len(S_one_seed),
                "one_seed_advantage": 1.0 - len(I_one_seed) / (N - 1),
            }
        )

    def mean(key):
        return statistics.mean(r[key] for r in rows)

    return {
        "n": n,
        "N": N,
        "k": k,
        "A_key_space": A,
        "pair_space": A * A,
        "X_space": 1 << (2 * n),
        "samples": samples,
        "mean_S_kin_size": mean("S_kin_size"),
        "mean_S_kin_fraction_of_N": mean("S_kin_size") / N,
        "mean_S_kout_size": mean("S_kout_size"),
        "mean_S_x_size": mean("S_x_size"),
        "mean_valid_pair_count": mean("valid_pair_count"),
        "mean_valid_kin_size": mean("valid_kin_size"),
        "mean_I_size": mean("I_size"),
        "mean_ideal_accept": mean("ideal_accept"),
        "mean_advantage": mean("advantage"),
        "mean_I_valid_size": mean("I_valid_size"),
        "mean_old_S_kin_size": mean("old_S_kin_size"),
        "mean_old_advantage": mean("old_advantage"),
        "mean_one_seed_S_kin_size": mean("one_seed_S_kin_size"),
        "mean_one_seed_advantage": mean("one_seed_advantage"),
        "all_true_values_included": all(r["true_kin_in"] and r["true_kout_in"] and r["true_x_in"] for r in rows),
        "rows": rows,
    }


def cascade_toy(n: int, samples: int, tagbits: int, seed_base: int) -> dict:
    """Toy two-layer AEAD cascade C2; outer/inner tags are tagbits each.

    Keys are k=n/2 bits each; confidentiality is a toy HMAC-SHA256 stream.
    The outer ciphertext body is public; outer tag verification filters K2.
    """
    N = 1 << n
    k = n // 2
    A = 1 << k
    rows = []
    for s in range(samples):
        rng = random.Random(seed_base + 303 * n + s)
        k1 = rng.randrange(A)
        k2 = rng.randrange(A)
        x = rng.randrange(N)

        def stream(key: int, domain: bytes, bits: int) -> int:
            nb = (bits + 7) // 8
            out = b""
            cc = 0
            while len(out) < nb:
                out += hmac.new(key_bytes(key, k), domain + bytes([cc]), hashlib.sha256).digest()
                cc += 1
            return int.from_bytes(out[:nb], "big") >> (8 * nb - bits)

        inner_body = x ^ stream(k1, b"RT/C2/inner", n)
        inner_sig = toy_tag(k1, k, b"RT/C2/inner-tag" + key_bytes(inner_body, n), tagbits)
        inner_ct = (inner_body << tagbits) | inner_sig
        outer_body = inner_ct ^ stream(k2, b"RT/C2/outer", n + tagbits)
        outer_sig = toy_tag(k2, k, b"RT/C2/outer-tag" + key_bytes(outer_body, n + tagbits), tagbits)

        outer_valid = 0
        inner_trials = 0
        valid_pairs = 0
        candidate_x = set()
        true_in_candidate = False
        for b in range(A):
            if toy_tag(b, k, b"RT/C2/outer-tag" + key_bytes(outer_body, n + tagbits), tagbits) != outer_sig:
                continue
            outer_valid += 1
            inner_ct_cand = outer_body ^ stream(b, b"RT/C2/outer", n + tagbits)
            ib = inner_ct_cand >> tagbits
            isig = inner_ct_cand & ((1 << tagbits) - 1)
            for a in range(A):
                inner_trials += 1
                if toy_tag(a, k, b"RT/C2/inner-tag" + key_bytes(ib, n), tagbits) == isig:
                    valid_pairs += 1
                    xx = ib ^ stream(a, b"RT/C2/inner", n)
                    candidate_x.add(xx)
                    if a == k1 and b == k2 and xx == x:
                        true_in_candidate = True
        rows.append(
            {
                "outer_valid_K2": outer_valid,
                "inner_trials": inner_trials,
                "valid_pairs": valid_pairs,
                "candidate_x_size": len(candidate_x),
                "true_in_candidate": true_in_candidate,
            }
        )
    return {
        "n": n,
        "N": N,
        "k_per_key": k,
        "tagbits": tagbits,
        "samples": samples,
        "mean_outer_valid_K2": statistics.mean(r["outer_valid_K2"] for r in rows),
        "mean_inner_trials": statistics.mean(r["inner_trials"] for r in rows),
        "mean_valid_pairs": statistics.mean(r["valid_pairs"] for r in rows),
        "mean_candidate_x_size": statistics.mean(r["candidate_x_size"] for r in rows),
        "all_true_in_candidate": all(r["true_in_candidate"] for r in rows),
        "rows": rows,
    }


def multi_recipient_toy(n: int, samples: int, seed_base: int) -> dict:
    """Two recipients share X, independent (K1,K2) pairs (toy)."""
    N = 1 << n
    k = n // 2
    A = 1 << k
    rows = []
    for s in range(samples):
        rng = random.Random(seed_base + 505 * n + s)
        x = rng.randrange(1 << (2 * n))
        sets_x = []
        sets_kin = []
        for rec in range(2):
            k1 = rng.randrange(A)
            k2 = rng.randrange(A)
            nonce = rng.randrange(1 << 16)
            c = x ^ toy_pad(k1, 1, nonce, n, k) ^ toy_pad(k2, 2, nonce, n, k)
            sx = set()
            skin = set()
            for a in range(A):
                sa = toy_pad(a, 1, nonce, n, k)
                for b in range(A):
                    sb = toy_pad(b, 2, nonce, n, k)
                    xx = c ^ sa ^ sb
                    sx.add(xx)
                    skin.add(xx >> n)
            sets_x.append(sx)
            sets_kin.append(skin)
        ix = sets_x[0] & sets_x[1]
        ik = sets_kin[0] & sets_kin[1]
        rows.append(
            {
                "full_X_set_sizes": [len(sets_x[0]), len(sets_x[1])],
                "full_X_intersection": len(ix),
                "true_X_in_intersection": x in ix,
                "K_in_set_sizes": [len(sets_kin[0]), len(sets_kin[1])],
                "K_in_intersection": len(ik),
                "true_K_in_in_intersection": (x >> n) in ik,
            }
        )
    return {
        "n": n,
        "N": N,
        "k": k,
        "samples": samples,
        "mean_full_X_set_sizes": [statistics.mean(r["full_X_set_sizes"][i] for r in rows) for i in range(2)],
        "mean_full_X_intersection": statistics.mean(r["full_X_intersection"] for r in rows),
        "mean_K_in_set_sizes": [statistics.mean(r["K_in_set_sizes"][i] for r in rows) for i in range(2)],
        "mean_K_in_intersection": statistics.mean(r["K_in_intersection"] for r in rows),
        "all_true_X_in_intersection": all(r["true_X_in_intersection"] for r in rows),
        "all_true_K_in_in_intersection": all(r["true_K_in_in_intersection"] for r in rows),
        "rows": rows,
    }


def known_x_mitm_toy(n: int, samples: int, seed_base: int) -> dict:
    """Given X (boundary), recover K1,K2 by a 2^256-style table intersection."""
    N = 1 << n
    k = n // 2
    A = 1 << k
    rows = []
    for s in range(samples):
        rng = random.Random(seed_base + 707 * n + s)
        k1, k2 = rng.randrange(A), rng.randrange(A)
        nonce = rng.randrange(1 << 16)
        x = rng.randrange(1 << (2 * n))
        c = x ^ toy_pad(k1, 1, nonce, n, k) ^ toy_pad(k2, 2, nonce, n, k)
        m = c ^ x
        table1 = {}
        for a in range(A):
            table1.setdefault(toy_pad(a, 1, nonce, n, k), []).append(a)
        matches = []
        for b in range(A):
            need = m ^ toy_pad(b, 2, nonce, n, k)
            if need in table1:
                for a in table1[need]:
                    matches.append((a, b))
        rows.append(
            {
                "matches": len(matches),
                "true_pair_in_matches": (k1, k2) in matches,
            }
        )
    return {
        "n": n,
        "k": k,
        "samples": samples,
        "mean_matches": statistics.mean(r["matches"] for r in rows),
        "all_true_pair_in_matches": all(r["true_pair_in_matches"] for r in rows),
        "table_size_A": A,
        "note": "Given X, enumerate A=2^k S1 values and A=2^k S2 values, match XOR; analogous to 2^256 time/memory for real k=256. X is not known in the P0 unknown-X model.",
    }


def main():
    result = {
        "schema": "g310-redteam-toys-v1",
        "scope": "toy only; no real 512-bit attack; not a proof about actual P_T",
        "dp2_n8": dp2_toy(8, 64, 31000),
        "dp2_n12": dp2_toy(12, 10, 32000),
        "cascade_t2_n8": cascade_toy(8, 128, 2, 33000),
        "cascade_t4_n8": cascade_toy(8, 128, 4, 34000),
        "cascade_t3_n12": cascade_toy(12, 16, 3, 35000),
        "multi_n8": multi_recipient_toy(8, 64, 36000),
        "multi_n12": multi_recipient_toy(12, 6, 37000),
        "known_x_mitm_n8": known_x_mitm_toy(8, 64, 38000),
        "known_x_mitm_n12": known_x_mitm_toy(12, 8, 39000),
    }
    OUT.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
