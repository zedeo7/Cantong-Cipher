#!/usr/bin/env python3
"""G3.12 saturated attack toy for H512 (toy scale only).

This script does not claim a real 512-bit attack.  It models:
  * unknown-X candidate enumeration and tag-valid counts;
  * known-X K_raw brute force and the K_ak-prior bucket size;
  * nonce reuse;
  * K_tag/K_pad image collisions and tag-valid pair counts;
  * multi-recipient same-X intersections.

Toy scaling: k bits per ss, K_raw=2k bits, K_pad=K_tag=2k bits,
K_ak=k bits, X=4k bits (n=2k), tag=2k bits.  Real: k=256, K_pad/K_tag=512,
K_ak=256, X=1024, tag=512.

Run from argoseal/: python review/g312_attacks/g312_attack_toy.py
"""

from __future__ import annotations

import hashlib
import hmac
import json
import random
import statistics
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUT = HERE / "g312_attack_toy_results.json"

L_PADKEY = b"ARGSEAL4/h512/pad-key/v1\x00"
L_TAGKEY = b"ARGSEAL4/h512/tag-key/v1\x00"
L_AK = b"ARGSEAL4/h512/ak-wrap-key/v1\x00"
L_PAD = b"ARGSEAL4/h512/pad/v1\x00"
L_TAG = b"ARGSEAL4/h512/xseed-tag/v1\x00"


def trunc_bytes(raw: bytes, bits: int) -> bytes:
    nb = (bits + 7) // 8
    v = int.from_bytes(raw[:nb], "big") >> (8 * nb - bits)
    return v.to_bytes(nb, "big")


def trunc_int(raw: bytes, bits: int) -> int:
    nb = (bits + 7) // 8
    return int.from_bytes(raw[:nb], "big") >> (8 * nb - bits)


def keybytes(a: int, b: int) -> bytes:
    return a.to_bytes(2, "big") + b.to_bytes(2, "big")


def sha512(key: bytes, msg: bytes) -> bytes:
    return hmac.new(key, msg, hashlib.sha512).digest()


def sha256(key: bytes, msg: bytes) -> bytes:
    return hmac.new(key, msg, hashlib.sha256).digest()


def rand_perm(n: int, seed: int) -> list[int]:
    p = list(range(1 << n))
    random.Random(seed).shuffle(p)
    return p


def diff_image(p: list[int], S, delta: int = 1) -> set[int]:
    return {p[z] ^ p[z ^ delta] for z in S}


def subkeys(a: int, b: int, ctx: bytes, k: int):
    kr = keybytes(a, b)
    kp = trunc_bytes(sha512(kr, L_PADKEY + ctx), 2 * k)
    kt = trunc_bytes(sha512(kr, L_TAGKEY + ctx), 2 * k)
    ka = trunc_bytes(sha256(kr, L_AK + ctx), k)
    return kr, kp, kt, ka


def pad(kp: bytes, ctx: bytes, nonce: bytes, xbits: int) -> int:
    raw = sha512(kp, L_PAD + ctx + nonce + (0).to_bytes(4, "big"))
    raw += sha512(kp, L_PAD + ctx + nonce + (1).to_bytes(4, "big"))
    return trunc_int(raw, xbits)


def tag(kt: bytes, ctx: bytes, nonce: bytes, c: int, cbytes: int, nbits: int) -> int:
    return trunc_int(sha512(kt, L_TAG + ctx + nonce + c.to_bytes(cbytes, "big")), nbits)


def one_sample(k: int, seed: int):
    n = 2 * k
    A = 1 << k
    N = 1 << n
    XB = 2 * n
    CB = (XB + 7) // 8
    rng = random.Random(seed)
    ctx = hashlib.sha256(b"G312/H512/ctx" + seed.to_bytes(8, "big")).digest() + b"\x00\x01"
    nonce = hashlib.sha256(b"G312/H512/nonce" + seed.to_bytes(8, "big")).digest()[:24]
    a0, b0 = rng.randrange(A), rng.randrange(A)
    x = rng.randrange(1 << XB)
    kr, kp, kt, ka = subkeys(a0, b0, ctx, k)
    M = pad(kp, ctx, nonce, XB)
    c = x ^ M
    target_tag = tag(kt, ctx, nonce, c, CB, n)
    return dict(seed=seed, k=k, n=n, A=A, N=N, XB=XB, CB=CB, ctx=ctx, nonce=nonce,
                true_a=a0, true_b=b0, x=x, kr=kr, kp=kp, kt=kt, ka=ka, M=M, c=c,
                target_tag=target_tag)


def unknown_x_toy(k: int, samples: int, seed_base: int) -> dict:
    rows = []
    A = 1 << k
    n = 2 * k
    N = 1 << n
    for s in range(samples):
        st = one_sample(k, seed_base + s)
        P = rand_perm(n, seed_base + 9000 + s)
        Sx, Skin, Skout, valid_x = set(), set(), set(), set()
        valid_pairs = 0
        for a in range(A):
            for b in range(A):
                _, kp, kt, _ = subkeys(a, b, st["ctx"], k)
                xx = st["c"] ^ pad(kp, st["ctx"], st["nonce"], st["XB"])
                Sx.add(xx)
                Skin.add(xx >> n)
                Skout.add(xx & (N - 1))
                if tag(kt, st["ctx"], st["nonce"], st["c"], st["CB"], n) == st["target_tag"]:
                    valid_pairs += 1
                    valid_x.add(xx)
        I = diff_image(P, Skin)
        rows.append(dict(Sx=len(Sx), Skin=len(Skin), Skout=len(Skout),
                         valid_pairs=valid_pairs, valid_x=len(valid_x),
                         I=len(I), advantage=1 - len(I) / (N - 1),
                         true_in=(st["x"] in Sx and (st["x"] >> n) in Skin)))
    return dict(k=k, samples=samples, mean_Sx=statistics.mean(r["Sx"] for r in rows),
                mean_Skin=statistics.mean(r["Skin"] for r in rows),
                mean_Skout=statistics.mean(r["Skout"] for r in rows),
                mean_valid_pairs=statistics.mean(r["valid_pairs"] for r in rows),
                mean_valid_x=statistics.mean(r["valid_x"] for r in rows),
                mean_advantage=statistics.mean(r["advantage"] for r in rows),
                all_true_in=all(r["true_in"] for r in rows), rows=rows)


def known_x_kak_toy(k: int, samples: int, seed_base: int) -> dict:
    """Enumerate all K_raw; record K_ak bucket, true K_raw, and K_pad matches."""
    rows = []
    A = 1 << k
    n = 2 * k
    N = 1 << n
    for s in range(samples):
        st = one_sample(k, seed_base + s)
        bucket = []
        matching_kpad = []
        matching_x = []
        for a in range(A):
            for b in range(A):
                _, kp, kt, ka = subkeys(a, b, st["ctx"], k)
                if ka == st["ka"]:
                    bucket.append((a, b))
                if kp == st["kp"]:
                    matching_kpad.append((a, b))
                if pad(kp, st["ctx"], st["nonce"], st["XB"]) == st["M"]:
                    matching_x.append((a, b))
        true = (st["true_a"], st["true_b"])
        rows.append(dict(bucket_size=len(bucket), true_in_bucket=true in bucket,
                         matching_kpad=len(matching_kpad), true_in_kpad=True if true in matching_kpad else False,
                         matching_x=len(matching_x), true_in_x=true in matching_x))
    return dict(k=k, samples=samples, mean_bucket_size=statistics.mean(r["bucket_size"] for r in rows),
                mean_matching_kpad=statistics.mean(r["matching_kpad"] for r in rows),
                mean_matching_x=statistics.mean(r["matching_x"] for r in rows),
                all_true_in_bucket=all(r["true_in_bucket"] for r in rows),
                all_true_in_kpad=all(r["true_in_kpad"] for r in rows),
                all_true_in_x=all(r["true_in_x"] for r in rows), rows=rows)


def nonce_reuse_toy(k: int, seed_base: int) -> dict:
    A = 1 << k
    n = 2 * k
    XB = 2 * n
    st = one_sample(k, seed_base)
    rng = random.Random(seed_base + 77)
    x1 = rng.randrange(1 << XB)
    x2 = rng.randrange(1 << XB)
    c1 = x1 ^ st["M"]
    c2 = x2 ^ st["M"]
    return dict(same_kraw_nonce=True, c1_xor_c2_equals_x1_xor_x2=(c1 ^ c2) == (x1 ^ x2),
                x1_xor_x2=x1 ^ x2, note="same K_raw and nonce reused for two X leaks XOR; fresh nonce prevents this toy.")


def image_collisions_toy(k: int, samples: int, seed_base: int) -> dict:
    A = 1 << k
    rows = []
    for s in range(samples):
        st = one_sample(k, seed_base + s)
        kp_set, kt_set, tag_set = set(), set(), set()
        for a in range(A):
            for b in range(A):
                _, kp, kt, _ = subkeys(a, b, st["ctx"], k)
                kp_set.add(kp)
                kt_set.add(kt)
                tag_set.add(tag(kt, st["ctx"], st["nonce"], st["c"], st["CB"], 2 * k))
        rows.append(dict(kp_image=len(kp_set), kt_image=len(kt_set), tag_image=len(tag_set),
                         pair_space=A * A))
    return dict(k=k, samples=samples, mean_kp_image=statistics.mean(r["kp_image"] for r in rows),
                mean_kt_image=statistics.mean(r["kt_image"] for r in rows),
                mean_tag_image=statistics.mean(r["tag_image"] for r in rows),
                mean_pair_space=rows[0]["pair_space"], rows=rows)


def multi_recipient_toy(k: int, samples: int, seed_base: int) -> dict:
    A = 1 << k
    n = 2 * k
    N = 1 << n
    XB = 2 * n
    rows = []
    for s in range(samples):
        rng = random.Random(seed_base + s)
        x = rng.randrange(1 << XB)
        sets_x, sets_kin = [], []
        for rec in range(2):
            ctx = hashlib.sha256(b"G312/multi/ctx" + s.to_bytes(4, "big") + bytes([rec])).digest() + b"\x00\x01"
            nonce = hashlib.sha256(b"G312/multi/nonce" + s.to_bytes(4, "big") + bytes([rec])).digest()[:24]
            a, b = rng.randrange(A), rng.randrange(A)
            _, kp, _, _ = subkeys(a, b, ctx, k)
            m = pad(kp, ctx, nonce, XB)
            c = x ^ m
            sx, skin = set(), set()
            for aa in range(A):
                for bb in range(A):
                    _, kp2, _, _ = subkeys(aa, bb, ctx, k)
                    xx = c ^ pad(kp2, ctx, nonce, XB)
                    sx.add(xx)
                    skin.add(xx >> n)
            sets_x.append(sx)
            sets_kin.append(skin)
        ix = sets_x[0] & sets_x[1]
        ik = sets_kin[0] & sets_kin[1]
        rows.append(dict(X_intersection=len(ix), true_X_in=x in ix,
                         Kin_intersection=len(ik), true_Kin_in=(x >> n) in ik,
                         X_sizes=[len(sets_x[0]), len(sets_x[1])],
                         Kin_sizes=[len(sets_kin[0]), len(sets_kin[1])]))
    return dict(k=k, samples=samples,
                mean_X_intersection=statistics.mean(r["X_intersection"] for r in rows),
                mean_Kin_intersection=statistics.mean(r["Kin_intersection"] for r in rows),
                all_true_X_in=all(r["true_X_in"] for r in rows),
                all_true_Kin_in=all(r["true_Kin_in"] for r in rows), rows=rows)


def multi_target_known_x_toy(k: int, Rvals, samples: int, seed_base: int) -> dict:
    """Known-X multi-target test for R slots.

    For each candidate K_pad string, testing it against any of R slots requires
    checking that slot's slot-specific Pad(K_pad,ctx_i,nonce_i), so the per-
    candidate cost is R Pad evaluations.  Measure the actual work to first hit
    any of the R true K_pad values; this tests the N-fold '2^504' claim.
    """
    n = 2 * k
    N = 1 << n
    A = 1 << k
    XB = 2 * n
    out = {}
    for R in Rvals:
        rows = []
        for s in range(samples):
            rng = random.Random(seed_base + 1000 * R + s)
            slots = []
            for i in range(R):
                ctx = hashlib.sha256(b"G312/mt/ctx" + R.to_bytes(2, "big") + i.to_bytes(2, "big") + s.to_bytes(4, "big")).digest() + b"\x00\x01"
                nonce = hashlib.sha256(b"G312/mt/nonce" + R.to_bytes(2, "big") + i.to_bytes(2, "big") + s.to_bytes(4, "big")).digest()[:24]
                true_kp = rng.randrange(N)
                target_pad = pad(true_kp.to_bytes((n + 7) // 8, "big"), ctx, nonce, XB)
                slots.append((true_kp, ctx, nonce, target_pad))
            order = list(range(N))
            rng.shuffle(order)
            pos = 0
            pad_evals = 0
            found = False
            for pos, cand in enumerate(order, 1):
                cb = cand.to_bytes((n + 7) // 8, "big")
                for true_kp, ctx, nonce, target_pad in slots:
                    pad_evals += 1
                    if pad(cb, ctx, nonce, XB) == target_pad:
                        found = True
                        break
                if found:
                    break
            rows.append(dict(R=R, first_hit_candidate=pos, pad_evals=pad_evals, found=found))
        out[str(R)] = dict(R=R, samples=samples,
                           mean_first_hit_candidate=statistics.mean(r["first_hit_candidate"] for r in rows),
                           mean_pad_evals=statistics.mean(r["pad_evals"] for r in rows),
                           all_found=all(r["found"] for r in rows), rows=rows)
    return dict(k=k, N=N, Rvals=list(Rvals), results=out,
                note="Testing a candidate K_pad against all R slot-specific Pad functions costs R evaluations; the R target set does not make the function common. Expected first-hit candidate index ~N/(R+1), so expected Pad evaluations ~N*R/(R+1) ≈N, not N/R.")


def main():
    result = {
        "schema": "g312-h512-attack-toy-v1",
        "scope": "toy scale only; no real 512-bit attack/proof",
        "unknown_X_k6": unknown_x_toy(6, 8, 90000),
        "known_X_kak_k6": known_x_kak_toy(6, 24, 91000),
        "image_collisions_k6": image_collisions_toy(6, 8, 92000),
        "nonce_reuse_k6": nonce_reuse_toy(6, 93000),
        "multi_recipient_k6": multi_recipient_toy(6, 4, 94000),
        "multi_target_known_X_k6": multi_target_known_x_toy(6, [1, 2, 4, 16, 64, 256], 8, 95000),
        "notes": [
            "K_ak bucket size in toy is ~2^k (=64 for k=6), analogous to ~2^256 real; it is not a free attacker list.",
            "matching_kpad / matching_x counts are ~1-2 (true pair plus collisions), not a reduced search in a fixed time budget.",
            "S_X/K_in counts are for K_raw-pair enumeration with K_pad/K_tag truncated to 2k bits (real 512-bit ratio).",
            "No toy implements HMAC-SHA512 internal key-splitting; no such attack is known.",
        ],
    }
    OUT.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
