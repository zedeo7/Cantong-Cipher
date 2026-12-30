#!/usr/bin/env python3
"""G3.11 independent red-team toy: H512 key-length scaling and candidate sets.

The T1 H512 toy keeps K_pad/K_tag as full 64-byte HMAC-SHA512 outputs even
though its toy ss space is only 2k bits.  In the real construction K_raw has
512 bits and K_pad is also 512 bits, so K_pad has collisions/image ~0.632*N.
This script compares:

  scaled   : K_pad/K_tag truncated to 2k bits, K_ak to k bits (real ratios)
  full     : T1-style full-length HMAC outputs (no K_pad collisions)

for n=8/12.  It is a toy; not an attack on the real 512-bit H512.

Run from argoseal/: python review/g311_redteam/g311_redteam_toy.py
"""

from __future__ import annotations

import hashlib
import hmac
import json
import random
import statistics
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUT = HERE / "g311_redteam_toy_results.json"

L_PADKEY = b"ARGSEAL4/h512/pad-key/v1\x00"
L_TAGKEY = b"ARGSEAL4/h512/tag-key/v1\x00"
L_AK = b"ARGSEAL4/h512/ak-wrap-key/v1\x00"
L_PAD = b"ARGSEAL4/h512/pad/v1\x00"
L_TAG = b"ARGSEAL4/h512/xseed-tag/v1\x00"


def hi(key, msg, bits, hmod):
    raw = hmac.new(key, msg, hmod).digest()
    nb = (bits + 7) // 8
    return int.from_bytes(raw[:nb], "big") >> (8 * nb - bits)


def keybytes(ss1: int, ss2: int) -> bytes:
    return ss1.to_bytes(2, "big") + ss2.to_bytes(2, "big")


def trunc_bytes(raw: bytes, bits: int) -> bytes:
    nb = (bits + 7) // 8
    v = int.from_bytes(raw[:nb], "big") >> (8 * nb - bits)
    return v.to_bytes(nb, "big")


def rand_perm(n: int, seed: int) -> list[int]:
    p = list(range(1 << n))
    random.Random(seed).shuffle(p)
    return p


def diff_image(p: list[int], S, delta: int = 1) -> set[int]:
    return {p[z] ^ p[z ^ delta] for z in S}


def run(n: int, samples: int, scaled: bool, seed_base: int) -> dict:
    N = 1 << n
    k = n // 2
    A = 1 << k
    XBITS = 2 * n
    rows = []
    for s in range(samples):
        rng = random.Random(seed_base + 101 * n + s)
        P = rand_perm(n, seed_base + 777 * n + s)
        ctx = hashlib.sha256(b"G311RT/HBIND" + s.to_bytes(4, "big")).digest() + b"\x00\x01"
        nonce = hashlib.sha256(b"G311RT/nonce" + s.to_bytes(4, "big")).digest()[:24]
        ss1 = rng.randrange(A)
        ss2 = rng.randrange(A)
        x = rng.randrange(1 << XBITS)
        kr = keybytes(ss1, ss2)
        kp_full = hmac.new(kr, L_PADKEY + ctx, hashlib.sha512).digest()
        kt_full = hmac.new(kr, L_TAGKEY + ctx, hashlib.sha512).digest()
        ka_full = hmac.new(kr, L_AK + ctx, hashlib.sha256).digest()
        if scaled:
            kp = trunc_bytes(kp_full, 2 * k)
            kt = trunc_bytes(kt_full, 2 * k)
            # keep a toy-sized prefix of K_ak (its output is 256 bits real; k bits toy)
            ka = trunc_bytes(ka_full, k)
        else:
            kp, kt, ka = kp_full, kt_full, ka_full

        def pad(kpad, nonce, XBITS):
            raw = hmac.new(kpad, L_PAD + ctx + nonce + (0).to_bytes(4, "big"), hashlib.sha512).digest()
            raw += hmac.new(kpad, L_PAD + ctx + nonce + (1).to_bytes(4, "big"), hashlib.sha512).digest()
            nb = (XBITS + 7) // 8
            return int.from_bytes(raw[:nb], "big") >> (8 * nb - XBITS)

        def tag(ktag, nonce, c, n):
            return hi(ktag, L_TAG + ctx + nonce + c.to_bytes(2 * n // 8 or 1, "big"), n, hashlib.sha512)

        # tag() input needs fixed C bytes; use a byte encoding of XBITS bits.
        cint = x ^ pad(kp, nonce, XBITS)

        def tag_int(ktag, c):
            cb = c.to_bytes((XBITS + 7) // 8, "big")
            return hi(ktag, L_TAG + ctx + nonce + cb, n, hashlib.sha512)

        true_tag = tag_int(kt, cint)
        Sx, Skin, Skout, valid_kin = set(), set(), set(), set()
        valid_pairs = 0
        for a in range(A):
            for b in range(A):
                kr2 = keybytes(a, b)
                kp2f = hmac.new(kr2, L_PADKEY + ctx, hashlib.sha512).digest()
                kt2f = hmac.new(kr2, L_TAGKEY + ctx, hashlib.sha512).digest()
                if scaled:
                    kp2 = trunc_bytes(kp2f, 2 * k)
                    kt2 = trunc_bytes(kt2f, 2 * k)
                else:
                    kp2, kt2 = kp2f, kt2f
                xx = cint ^ pad(kp2, nonce, XBITS)
                Sx.add(xx)
                Skin.add(xx >> n)
                Skout.add(xx & (N - 1))
                if tag_int(kt2, cint) == true_tag:
                    valid_pairs += 1
                    valid_kin.add(xx >> n)
        I = diff_image(P, Skin)
        rows.append(
            {
                "S_X": len(Sx),
                "S_kin": len(Skin),
                "S_kout": len(Skout),
                "valid_pairs": valid_pairs,
                "valid_kin": len(valid_kin),
                "I_kin": len(I),
                "ideal_accept": len(I) / (N - 1),
                "advantage": 1.0 - len(I) / (N - 1),
                "true_x_in": x in Sx,
                "true_kin_in": (x >> n) in Skin,
                "true_kout_in": (x & (N - 1)) in Skout,
            }
        )

    def mean(key):
        return statistics.mean(r[key] for r in rows)

    return {
        "n": n,
        "N": N,
        "k": k,
        "A": A,
        "pair_space": A * A,
        "X_space": 1 << (2 * n),
        "mode": "scaled" if scaled else "full_length_Kpad",
        "samples": samples,
        "mean_S_X": mean("S_X"),
        "mean_S_kin": mean("S_kin"),
        "mean_S_kout": mean("S_kout"),
        "mean_S_kin_fraction_N": mean("S_kin") / N,
        "mean_valid_pairs": mean("valid_pairs"),
        "mean_valid_kin": mean("valid_kin"),
        "mean_I_kin": mean("I_kin"),
        "mean_ideal_accept": mean("ideal_accept"),
        "mean_advantage": mean("advantage"),
        "all_true_included": all(r["true_x_in"] and r["true_kin_in"] and r["true_kout_in"] for r in rows),
        "rows": rows,
    }


def main():
    result = {
        "schema": "g311-redteam-toy-v1",
        "scope": "toy comparison of H512 K_pad key-length scaling; not actual 512-bit attack/proof",
        "H512_scaled_n8": run(8, 64, True, 51000),
        "H512_scaled_n12": run(12, 16, True, 52000),
        "H512_fullKpad_n8": run(8, 64, False, 53000),
        "H512_fullKpad_n12": run(12, 16, False, 54000),
        "note": "Real H512 has K_raw=512 bits and K_pad=512 bits; K_pad image is ~0.632*2^512 under the random-PRF heuristic, so scaled (truncated K_pad to K_raw length) is the more faithful toy. T1 toy kept full 64B K_pad and therefore does not reveal these collisions.",
    }
    OUT.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
