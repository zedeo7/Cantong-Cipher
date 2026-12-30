#!/usr/bin/env python3
"""Independent finite H512 toy referee (standard library only).

Models K_raw pairs -> truncated K_pad/K_tag outputs of the SAME n-bit size as
the toy K_in space, so collisions in both derived-key maps are visible.  This
is a finite scaled toy, not an attack on real 512-bit X-Wing/HMAC.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import random
import statistics
from pathlib import Path

HERE = Path(__file__).resolve().parent
L_PADKEY = b"ARGSEAL4/h512/pad-key/v1\x00"
L_TAGKEY = b"ARGSEAL4/h512/tag-key/v1\x00"
L_AK = b"ARGSEAL4/h512/ak-wrap-key/v1\x00"
L_PAD = b"ARGSEAL4/h512/pad/v1\x00"
L_TAG = b"ARGSEAL4/h512/xseed-tag/v1\x00"


def hmac512(key: bytes, msg: bytes) -> bytes:
    return hmac.new(key, msg, hashlib.sha512).digest()


def hmac256(key: bytes, msg: bytes) -> bytes:
    return hmac.new(key, msg, hashlib.sha256).digest()


def topbits(raw: bytes, bits: int) -> int:
    return int.from_bytes(raw, "big") >> (len(raw) * 8 - bits)


def bts(v: int, bits: int) -> bytes:
    return v.to_bytes((bits + 7) // 8, "big")


def kraw(a: int, b: int) -> bytes:
    return a.to_bytes(32, "big") + b.to_bytes(32, "big")


def subkeys(a: int, b: int, ctx: bytes, n: int):
    kr = kraw(a, b)
    kp = topbits(hmac512(kr, L_PADKEY + ctx), n)
    kt = topbits(hmac512(kr, L_TAGKEY + ctx), n)
    ka = topbits(hmac256(kr, L_AK + ctx), max(1, n // 2))
    return kp, kt, ka


def pad(kp: int, ctx: bytes, nonce: bytes, xbits: int, n: int) -> int:
    key = bts(kp, n)
    raw = b"".join(
        hmac512(key, L_PAD + ctx + nonce + c.to_bytes(4, "big")) for c in (0, 1)
    )
    return topbits(raw, xbits)


def tag(kt: int, ctx: bytes, nonce: bytes, c: int, xbits: int, n: int) -> int:
    msg = L_TAG + ctx + nonce + bts(c, xbits)
    return topbits(hmac512(bts(kt, n), msg), n)


def run(n: int, samples: int) -> dict:
    N = 1 << n
    kbits = n // 2
    A = 1 << kbits
    xbits = 2 * n
    rows = []
    for s in range(samples):
        rng = random.Random(0x311A000 + 173 * n + s)
        perm = list(range(N))
        random.Random(0x311B000 + 97 * n + s).shuffle(perm)
        ctx = hashlib.sha256(b"G311-referee/ctx" + bytes([n]) + s.to_bytes(4, "big")).digest() + b"\x00\x02"
        nonce = hashlib.sha256(b"G311-referee/nonce" + bytes([n]) + s.to_bytes(4, "big")).digest()[:24]
        true_a, true_b = rng.randrange(A), rng.randrange(A)
        x = rng.randrange(1 << xbits)
        kp_true, kt_true, _ = subkeys(true_a, true_b, ctx, n)
        p_true = pad(kp_true, ctx, nonce, xbits, n)
        C = x ^ p_true
        T = tag(kt_true, ctx, nonce, C, xbits, n)
        M = C ^ x

        Sx, Skin, Skout, S_kp, S_kt = set(), set(), set(), set(), set()
        valid_pairs, valid_X = 0, set()
        kp_true_pre, kt_true_pre = 0, 0
        known_x_hits = 0
        pad_tab = {}
        for a in range(A):
            for b in range(A):
                kp, kt, _ = subkeys(a, b, ctx, n)
                S_kp.add(kp)
                S_kt.add(kt)
                pp = pad(kp, ctx, nonce, xbits, n)
                pad_tab[(a, b)] = pp
                xx = C ^ pp
                Sx.add(xx)
                Skin.add(xx >> n)
                Skout.add(xx & (N - 1))
                kp_true_pre += kp == kp_true
                kt_true_pre += kt == kt_true
                known_x_hits += pp == M
                if tag(kt, ctx, nonce, C, xbits, n) == T:
                    valid_pairs += 1
                    valid_X.add(xx)

        # Single-ss leak: ss1 is known; enumerate every possible ss2 only.
        leak_hits = 0
        for b in range(A):
            kp, _, _ = subkeys(true_a, b, ctx, n)
            leak_hits += pad(kp, ctx, nonce, xbits, n) == M

        # A two-table additive MITM needs Pad(a,b)=F(a) xor G(b), i.e.
        # Pad(a,b)^Pad(a,0)^Pad(0,b)^Pad(0,0)=0 for every rectangle.
        # Count nonzero mixed second differences as a direct failure of that
        # separable form in this toy (not a proof about all possible attacks).
        nonseparable = 0
        base = pad_tab[(0, 0)]
        for a in range(1, A):
            for b in range(1, A):
                nonseparable += (pad_tab[(a, b)] ^ pad_tab[(a, 0)] ^ pad_tab[(0, b)] ^ base) != 0

        # Full-Kpad-string enumeration: all N possible n-bit K_pad values,
        # regardless of whether they lie in the K_raw -> K_pad image.
        Fx, Fin, Fout = set(), set(), set()
        for kp in range(N):
            xx = C ^ pad(kp, ctx, nonce, xbits, n)
            Fx.add(xx)
            Fin.add(xx >> n)
            Fout.add(xx & (N - 1))

        def adv(S):
            I = {perm[z] ^ perm[z ^ 1] for z in S}
            return len(I) / (N - 1), 1.0 - len(I) / (N - 1)

        raw_accept, adv_pair = adv(Skin)
        full_accept, adv_full = adv(Fin)
        rows.append({
            "candidate_pair_space": A * A,
            "K_pad_image": len(S_kp),
            "K_tag_image": len(S_kt),
            "pair_X_image": len(Sx),
            "pair_Kin_image": len(Skin),
            "pair_Kout_image": len(Skout),
            "pair_valid_pairs": valid_pairs,
            "pair_valid_X": len(valid_X),
            "true_Kpad_preimages": kp_true_pre,
            "true_Ktag_preimages": kt_true_pre,
            "knownX_brute_hits": known_x_hits,
            "single_ss_leak_hits": leak_hits,
            "additive_separable_violations": nonseparable,
            "additive_separable_tests": (A - 1) ** 2,
            "fullKpad_X": len(Fx),
            "fullKpad_Kin": len(Fin),
            "fullKpad_Kout": len(Fout),
            "pair_raw_accept": raw_accept,
            "pair_adv": adv_pair,
            "full_raw_accept": full_accept,
            "full_adv": adv_full,
            "true_X_in_pair": x in Sx,
            "true_Kin_in_pair": (x >> n) in Skin,
            "true_Kout_in_pair": (x & (N - 1)) in Skout,
            "true_ss_pair_valid": tag(kt_true, ctx, nonce, C, xbits, n) == T,
        })

    def mean(key):
        return statistics.mean(r[key] for r in rows)

    summary = {
        "samples": samples, "N": N, "k_bits_per_ss": kbits, "A_one_ss": A,
        "pair_space": A * A,
        "mean_K_pad_image": mean("K_pad_image"),
        "mean_K_pad_image_fraction_N": mean("K_pad_image") / N,
        "mean_K_tag_image": mean("K_tag_image"),
        "mean_pair_X_image": mean("pair_X_image"),
        "mean_pair_X_fraction_N": mean("pair_X_image") / N,
        "mean_pair_Kin_image": mean("pair_Kin_image"),
        "mean_pair_Kin_fraction_N": mean("pair_Kin_image") / N,
        "mean_pair_Kout_image": mean("pair_Kout_image"),
        "mean_pair_valid_pairs": mean("pair_valid_pairs"),
        "mean_pair_valid_X": mean("pair_valid_X"),
        "mean_true_Kpad_preimages": mean("true_Kpad_preimages"),
        "mean_true_Ktag_preimages": mean("true_Ktag_preimages"),
        "mean_knownX_brute_hits": mean("knownX_brute_hits"),
        "mean_single_ss_leak_hits": mean("single_ss_leak_hits"),
        "additive_separable_violations_total": sum(r["additive_separable_violations"] for r in rows),
        "additive_separable_tests_total": sum(r["additive_separable_tests"] for r in rows),
        "mean_fullKpad_X": mean("fullKpad_X"),
        "mean_fullKpad_Kin": mean("fullKpad_Kin"),
        "mean_fullKpad_Kin_fraction_N": mean("fullKpad_Kin") / N,
        "mean_fullKpad_Kout": mean("fullKpad_Kout"),
        "mean_pair_advantage": mean("pair_adv"),
        "mean_full_advantage": mean("full_adv"),
        "all_true_in_pair": all(r["true_X_in_pair"] and r["true_Kin_in_pair"] and r["true_Kout_in_pair"] for r in rows),
        "all_true_ss_pair_valid": all(r["true_ss_pair_valid"] for r in rows),
        "all_knownX_find_true_pad": all(r["knownX_brute_hits"] >= 1 for r in rows),
        "all_single_ss_find_true_pad": all(r["single_ss_leak_hits"] >= 1 for r in rows),
        "knownX_cost_pairs": A * A, "single_ss_cost": A,
        "dp2_MITM_comparison_cost_two_tables": 2 * A,
    }
    return {"n": n, "summary": summary, "rows": rows}


def main():
    out = {
        "schema": "g311-h512-toy-referee-independent-v1",
        "scope": "Independent finite scaled toy only; not an attack/proof at real 512-bit parameters.",
        "design": {
            "K_raw": "32B repr(ss1)||32B repr(ss2), A=2^(n/2) pair values",
            "K_pad": "HMAC-SHA512(K_raw,L_H512_PADKEY||ctx), top n bits",
            "K_tag": "HMAC-SHA512(K_raw,L_H512_TAGKEY||ctx), top n bits",
            "Pad": "2 HMAC-SHA512 blocks under n-bit K_pad, top 2n bits",
            "T": "HMAC-SHA512 under n-bit K_tag, top n bits",
            "full_Kpad_superset": "all 2^n n-bit K_pad strings, no K_raw preimage/tag required",
        },
        "results": [run(8, 64), run(10, 24), run(12, 8)],
    }
    (HERE / "independent_h512_toy_results.json").write_text(json.dumps(out, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    for t in out["results"]:
        s = t["summary"]
        print(json.dumps({"n": t["n"], **{k: s[k] for k in summary_keys()}}, sort_keys=True))


def summary_keys():
    return (
        "pair_space", "mean_K_pad_image_fraction_N", "mean_pair_X_fraction_N",
        "mean_pair_Kin_fraction_N", "mean_pair_valid_pairs", "mean_pair_valid_X",
        "mean_true_Kpad_preimages", "mean_true_Ktag_preimages", "mean_knownX_brute_hits",
        "mean_single_ss_leak_hits", "mean_fullKpad_X", "mean_fullKpad_Kin_fraction_N",
        "mean_pair_advantage", "mean_full_advantage",
        "additive_separable_violations_total", "additive_separable_tests_total",
    )


if __name__ == "__main__":
    main()
