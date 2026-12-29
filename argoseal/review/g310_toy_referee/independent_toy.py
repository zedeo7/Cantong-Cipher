#!/usr/bin/env python3
"""Independent toy referee for G3.10 DP2 canonical v1.

Uses only Python's standard library and the literal domain labels/formulas from
the reports.  It is NOT a real X-Wing/HMAC implementation and proves no bound
at the 512-bit parameter: the key-input space is artificially A=2^(n/2), while
the HMAC key itself is encoded in 32 bytes.  The point is exact exhaustive
counting in small spaces and explicit misuse counterexamples.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import random
import statistics
from pathlib import Path

HERE = Path(__file__).resolve().parent
L_K1 = b"ARGSEAL4/dp2/xseed-key1/v1\x00"
L_K2 = b"ARGSEAL4/dp2/xseed-key2/v1\x00"
L_PAD = b"ARGSEAL4/dp2/pad/v1\x00"
L_TAG = b"ARGSEAL4/dp2/xseed-tag/v1\x00"
L_BAD_SINGLE_TAG = b"G310/REFEREE/known-bad-single-K1-tag\x00"


def hmac256(k: bytes, m: bytes) -> bytes:
    return hmac.new(k, m, hashlib.sha256).digest()


def hmac512(k: bytes, m: bytes) -> bytes:
    return hmac.new(k, m, hashlib.sha512).digest()


def trunc_top(raw: bytes, bits: int) -> int:
    return int.from_bytes(raw, "big") >> (len(raw) * 8 - bits)


def ss32(v: int) -> bytes:
    return v.to_bytes(32, "big")


def k1(a: int, ctx: bytes) -> bytes:
    return hmac256(ss32(a), L_K1 + ctx)


def k2(b: int, ctx: bytes) -> bytes:
    return hmac256(ss32(b), L_K2 + ctx)


def pad(k: bytes, role: int, ctx: bytes, nonce: bytes, xbits: int) -> int:
    raw = b"".join(
        hmac256(k, L_PAD + bytes([role]) + ctx + nonce + c.to_bytes(4, "big"))
        for c in range(4)
    )
    return trunc_top(raw, xbits)


def tag(k1v: bytes, k2v: bytes, ctx: bytes, nonce: bytes, c: int, xbits: int, bits: int) -> int:
    xbytes = (xbits + 7) // 8
    return trunc_top(
        hmac512(k1v + k2v, L_TAG + ctx + nonce + c.to_bytes(xbytes, "big")),
        bits,
    )


def bad_single_key_tag(k1v: bytes, ctx: bytes, nonce: bytes, c: int, xbits: int, bits: int) -> int:
    # Deliberately bad variant: tag depends on K1 only, K2 is not in its key.
    xbytes = (xbits + 7) // 8
    return trunc_top(
        hmac256(k1v, L_BAD_SINGLE_TAG + ctx + nonce + c.to_bytes(xbytes, "big")),
        bits,
    )


def run(n: int, samples: int) -> dict:
    N = 1 << n
    kbits = n // 2
    A = 1 << kbits
    xbits = 2 * n
    rows = []
    for s in range(samples):
        rng = random.Random(0x36A100 + 131 * n + s)
        ctx = hashlib.sha256(b"G310-REFEREE/ctx" + bytes([n]) + s.to_bytes(4, "big")).digest() + b"\x00\x01"
        nonce = hashlib.sha256(b"G310-REFEREE/nonce" + bytes([n]) + s.to_bytes(4, "big")).digest()[:24]
        true_a = rng.randrange(A)
        true_b = rng.randrange(A)
        x = rng.randrange(1 << xbits)
        K1 = [k1(a, ctx) for a in range(A)]
        K2 = [k2(b, ctx) for b in range(A)]
        P1 = [pad(K1[a], 1, ctx, nonce, xbits) for a in range(A)]
        P2 = [pad(K2[b], 2, ctx, nonce, xbits) for b in range(A)]
        C = x ^ P1[true_a] ^ P2[true_b]
        t = tag(K1[true_a], K2[true_b], ctx, nonce, C, xbits, n)

        Sx, Skin, Skout = set(), set(), set()
        valid_pairs, valid_X, valid_Kin = 0, set(), set()
        for a in range(A):
            for b in range(A):
                xx = C ^ P1[a] ^ P2[b]
                Sx.add(xx)
                Skin.add(xx >> n)
                Skout.add(xx & (N - 1))
                if tag(K1[a], K2[b], ctx, nonce, C, xbits, n) == t:
                    valid_pairs += 1
                    valid_X.add(xx)
                    valid_Kin.add(xx >> n)

        # known-X MITM: tabulate role-1 pads, scan role-2 pads.
        by_p1 = {}
        for a, v in enumerate(P1):
            by_p1.setdefault(v, []).append(a)
        target = C ^ x
        hits = []
        for b, v2 in enumerate(P2):
            for a in by_p1.get(target ^ v2, []):
                hits.append((a, b))
        mitm_true_found = (true_a, true_b) in hits

        # Misuse 1: one ss value feeds both labelled key derivations.  Only the
        # diagonal a=b is admissible, regardless of the distinct labels/roles.
        Cd = x ^ P1[true_a] ^ P2[true_a]
        td = tag(K1[true_a], K2[true_a], ctx, nonce, Cd, xbits, n)
        diag_x, diag_kin, diag_valid = set(), set(), 0
        for a in range(A):
            xx = Cd ^ P1[a] ^ P2[a]
            diag_x.add(xx)
            diag_kin.add(xx >> n)
            if tag(K1[a], K2[a], ctx, nonce, Cd, xbits, n) == td:
                diag_valid += 1

        # Misuse 2: same key and same role on both sides cancels masks.
        same_role_mask = pad(K1[true_a], 1, ctx, nonce, xbits)
        same_role_bad_C = x ^ same_role_mask ^ same_role_mask
        roles_differ_same_key = pad(K1[true_a], 1, ctx, nonce, xbits) != pad(K1[true_a], 2, ctx, nonce, xbits)

        # Misuse 3: a single-key K1 tag.  It filters K1 alone (expected A/2^n
        # false survivors), after which every K2 value still gives a candidate X.
        tt = bad_single_key_tag(K1[true_a], ctx, nonce, C, xbits, n)
        bad_survivors = [a for a in range(A) if bad_single_key_tag(K1[a], ctx, nonce, C, xbits, n) == tt]
        bad_pairs = [(a, b) for a in bad_survivors for b in range(A)]
        bad_X = {C ^ P1[a] ^ P2[b] for a, b in bad_pairs}

        # Nonce reuse: same (K1,K2), same nonce, two plaintexts.
        x2 = rng.randrange(1 << xbits)
        C2 = x2 ^ P1[true_a] ^ P2[true_b]

        rows.append({
            "sample": s,
            "true_a": true_a, "true_b": true_b,
            "candidate_pair_space": A * A,
            "S_all_X_size": len(Sx),
            "S_all_Kin_size": len(Skin),
            "S_all_Kout_size": len(Skout),
            "true_X_in_S_all": x in Sx,
            "true_Kin_in_S_all": (x >> n) in Skin,
            "true_Kout_in_S_all": (x & (N - 1)) in Skout,
            "valid_tag_pair_count": valid_pairs,
            "valid_tag_X_size": len(valid_X),
            "valid_tag_Kin_size": len(valid_Kin),
            "knownX_MITM_entries": 2 * A,
            "knownX_MITM_hits": len(hits),
            "knownX_MITM_has_true_pair": mitm_true_found,
            "one_ss_diagonal_space": A,
            "one_ss_diagonal_X_size": len(diag_x),
            "one_ss_diagonal_Kin_size": len(diag_kin),
            "one_ss_diagonal_valid_count": diag_valid,
            "one_ss_true_in_diagonal": x in diag_x,
            "same_key_same_role_gives_X": same_role_bad_C == x,
            "same_key_roles_differ": roles_differ_same_key,
            "single_K1_tag_survivor_count": len(bad_survivors),
            "single_K1_tag_candidate_pairs": len(bad_pairs),
            "single_K1_tag_candidate_X": len(bad_X),
            "single_K1_tag_true_X_included": x in bad_X,
            "nonce_reuse_XOR_leak": (C ^ C2) == (x ^ x2),
        })

    def mean(k):
        return statistics.mean(r[k] for r in rows)

    def frac(k):
        return mean(k) / N

    summary = {
        "samples": samples,
        "N": N,
        "k_bits_per_key": kbits,
        "one_key_space_A": A,
        "pair_space_A2": A * A,
        "mean_S_all_X_size": mean("S_all_X_size"),
        "mean_S_all_Kin_size": mean("S_all_Kin_size"),
        "mean_S_all_Kin_fraction_of_N": frac("S_all_Kin_size"),
        "mean_S_all_Kout_size": mean("S_all_Kout_size"),
        "mean_valid_tag_pair_count": mean("valid_tag_pair_count"),
        "mean_valid_tag_X_size": mean("valid_tag_X_size"),
        "mean_knownX_MITM_hits": mean("knownX_MITM_hits"),
        "mean_one_ss_diagonal_X_size": mean("one_ss_diagonal_X_size"),
        "mean_one_ss_diagonal_Kin_size": mean("one_ss_diagonal_Kin_size"),
        "mean_single_K1_tag_survivors": mean("single_K1_tag_survivor_count"),
        "mean_single_K1_tag_candidate_pairs": mean("single_K1_tag_candidate_pairs"),
        "mean_single_K1_tag_candidate_X": mean("single_K1_tag_candidate_X"),
        "all_true_in_full_pair_set": all(r["true_X_in_S_all"] and r["true_Kin_in_S_all"] and r["true_Kout_in_S_all"] for r in rows),
        "all_true_in_valid_tag_set": all(r["true_X_in_S_all"] for r in rows),
        "all_knownX_MITM_find_true_pair": all(r["knownX_MITM_has_true_pair"] for r in rows),
        "all_one_ss_true_in_diagonal": all(r["one_ss_true_in_diagonal"] for r in rows),
        "all_one_ss_diagonal_has_true_valid": all(r["one_ss_diagonal_valid_count"] >= 1 for r in rows),
        "all_same_key_same_role_gives_X": all(r["same_key_same_role_gives_X"] for r in rows),
        "all_same_key_roles_differ": all(r["same_key_roles_differ"] for r in rows),
        "all_single_K1_tag_true_X_included": all(r["single_K1_tag_true_X_included"] for r in rows),
        "all_nonce_reuse_XOR_leak": all(r["nonce_reuse_XOR_leak"] for r in rows),
    }
    return {"n": n, "summary": summary, "rows": rows}


def main():
    out = {
        "schema": "g310-dp2-toy-referee-independent-v1",
        "scope": "Independent finite exhaustive toy only; not real X-Wing/HMAC or a 512-bit attack.",
        "labels_hex": {"K1": L_K1.hex(), "K2": L_K2.hex(), "PAD": L_PAD.hex(), "TAG": L_TAG.hex()},
        "design": {
            "key_input": "A=2^(n/2) toy X-Wing ss values, encoded as 32-byte HMAC keys",
            "K1": "HMAC-SHA256(ss32, L_K1||ctx), full 32B",
            "K2": "HMAC-SHA256(ss32, L_K2||ctx), full 32B",
            "Pad": "4 HMAC-SHA256(K,L_PAD||role||ctx||nonce||BE32(c)), truncated to 2n bits",
            "tag": "HMAC-SHA512(K1||K2,L_TAG||ctx||nonce||C_to_2n_bits), truncated to n bits",
            "ctx": "SHA256(referee ctx || sample)||BE16(1)",
            "nonce": "SHA256(referee nonce || sample)[:24]",
        },
        "toy": [run(8, 64), run(10, 24), run(12, 8)],
    }
    (HERE / "independent_toy_results.json").write_text(json.dumps(out, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    for t in out["toy"]:
        s = t["summary"]
        print(json.dumps({"n": t["n"], **{k: s[k] for k in (
            "pair_space_A2", "mean_S_all_X_size", "mean_S_all_Kin_size",
            "mean_S_all_Kin_fraction_of_N", "mean_valid_tag_pair_count",
            "mean_knownX_MITM_hits", "mean_one_ss_diagonal_X_size",
            "mean_one_ss_diagonal_Kin_size", "mean_single_K1_tag_survivors",
            "mean_single_K1_tag_candidate_X")}}, sort_keys=True))


if __name__ == "__main__":
    main()
