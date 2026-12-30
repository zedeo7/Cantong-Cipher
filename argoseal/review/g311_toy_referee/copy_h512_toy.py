#!/usr/bin/env python3
"""G3.11 H512 toy using real HMAC-SHA512/256 labels, truncated for n=8/12.

Not an implementation of X-Wing or of the full v4 format.  The toy verifies:
* H512 unknown-X candidate counts and difference-image attack counts;
* H512 known-X key recovery by all-pair brute force at toy scale;
* H512 single-ss-leak brute force at toy scale;
* DP2 comparison (unknown-X pair counts and known-X 2*A meet-in-the-middle).

Real H512 uses 32-byte ss halves and a 128-byte X.  Here each ss is k=4/6
bits (kept as a 2-byte string for HMAC), X is 2n bits, Pad/Tag are truncated
from full HMAC-SHA512 outputs to 2n/n bits.  K_pad, K_tag, K_ak are full
32/64-byte HMAC outputs as specified in the report.
"""

import hashlib
import hmac
import json
import platform
import random
import statistics
from pathlib import Path


HERE = Path(__file__).resolve().parent

# H512 labels proposed/frozen in G3.11_H512.md.
H_L_PADKEY = b"ARGSEAL4/h512/pad-key/v1\x00"
H_L_TAGKEY = b"ARGSEAL4/h512/tag-key/v1\x00"
H_L_AK = b"ARGSEAL4/h512/ak-wrap-key/v1\x00"
H_L_PAD = b"ARGSEAL4/h512/pad/v1\x00"
H_L_TAG = b"ARGSEAL4/h512/xseed-tag/v1\x00"

# DP2 canonical v1 labels used only for comparison.
D_L_K1 = b"ARGSEAL4/dp2/xseed-key1/v1\x00"
D_L_K2 = b"ARGSEAL4/dp2/xseed-key2/v1\x00"
D_L_PAD = b"ARGSEAL4/dp2/pad/v1\x00"
D_L_TAG = b"ARGSEAL4/dp2/xseed-tag/v1\x00"


def trunc(raw, bits):
    nbytes = (bits + 7) // 8
    return int.from_bytes(raw[:nbytes], "big") >> (8 * nbytes - bits)


def h256(key, msg):
    return hmac.new(key, msg, hashlib.sha256).digest()


def h512(key, msg):
    return hmac.new(key, msg, hashlib.sha512).digest()


def ss_bytes(ss, nbytes=2):
    return ss.to_bytes(nbytes, "big")


def h512_subkeys(ss1, ss2, ctx):
    kraw = ss_bytes(ss1) + ss_bytes(ss2)  # toy 32-bit; real is 64-byte ss1||ss2
    kpad = h512(kraw, H_L_PADKEY + ctx)
    ktag = h512(kraw, H_L_TAGKEY + ctx)
    kak = h256(kraw, H_L_AK + ctx)
    return kraw, kpad, ktag, kak


def h512_pad(kpad, ctx, nonce, XBITS):
    raw = b"".join(
        h512(kpad, H_L_PAD + ctx + nonce + c.to_bytes(4, "big")) for c in (0, 1)
    )  # 2 x 64B = 128B in real
    return trunc(raw, XBITS)


def h512_tag(ktag, ctx, nonce, cval, n):
    raw = h512(ktag, H_L_TAG + ctx + nonce + cval.to_bytes(4, "big"))
    return trunc(raw, n)


def dp2_subkeys(ss1, ss2, ctx):
    k1 = h256(ss_bytes(ss1), D_L_K1 + ctx)
    k2 = h256(ss_bytes(ss2), D_L_K2 + ctx)
    return k1, k2


def dp2_pad(k, role, ctx, nonce, XBITS):
    raw = b"".join(
        h256(k, D_L_PAD + bytes([role]) + ctx + nonce + c.to_bytes(4, "big"))
        for c in range(4)
    )
    return trunc(raw, XBITS)


def run_n(n, samples):
    N = 1 << n
    k = n // 2
    A = 1 << k
    XBITS = 2 * n
    rows = []
    for s in range(samples):
        rng = random.Random(41100 + 101 * n + s)
        p = list(range(N))
        random.Random(42100 + 43 * n + s).shuffle(p)
        delta = 1
        ctx = hashlib.sha256(b"G311/H512/HBIND-toy" + s.to_bytes(4, "big")).digest() + b"\x00\x01"
        nonce = hashlib.sha256(b"G311/H512/nonce-toy" + s.to_bytes(4, "big")).digest()[:24]

        ss1 = rng.randrange(A)
        ss2 = rng.randrange(A)
        x = rng.randrange(1 << XBITS)
        kraw, kpad, ktag, kak = h512_subkeys(ss1, ss2, ctx)
        true_pad = h512_pad(kpad, ctx, nonce, XBITS)
        c = x ^ true_pad
        true_tag = h512_tag(ktag, ctx, nonce, c, n)
        m_known = c ^ x

        # Enumerate all A*A ss pairs for H512.
        all_x = []
        all_kin = []
        all_kout = []
        valid_pairs = []
        valid_x = []
        known_x_hits = []
        single_ss_leak_hits = []
        for a in range(A):
            for b in range(A):
                kr, kp, kt, ka = h512_subkeys(a, b, ctx)
                xx = c ^ h512_pad(kp, ctx, nonce, XBITS)
                all_x.append(xx)
                all_kin.append(xx >> n)
                all_kout.append(xx & (N - 1))
                if h512_tag(kt, ctx, nonce, c, n) == true_tag:
                    valid_pairs.append((a, b))
                    valid_x.append(xx)
                if h512_pad(kp, ctx, nonce, XBITS) == m_known:
                    known_x_hits.append((a, b))
                if a == ss1 and h512_pad(kp, ctx, nonce, XBITS) == m_known:
                    single_ss_leak_hits.append((a, b))

        S_h_x = set(all_x)
        S_h_kin = set(all_kin)
        S_h_kout = set(all_kout)
        S_h_valid_kin = {xx >> n for xx in valid_x}
        I_kin = {p[z] ^ p[z ^ delta] for z in S_h_kin}
        adv_h = 1.0 - len(I_kin) / (N - 1)

        # DP2 comparison using the same toy ctx/nonce/ss/key spaces.
        dpad1 = [
            dp2_pad(h256(ss_bytes(a), D_L_K1 + ctx), 1, ctx, nonce, XBITS)
            for a in range(A)
        ]
        dpad2 = [
            dp2_pad(h256(ss_bytes(b), D_L_K2 + ctx), 2, ctx, nonce, XBITS)
            for b in range(A)
        ]
        cd = x ^ dpad1[ss1] ^ dpad2[ss2]
        d_x = []
        d_kin = []
        d_kout = []
        for a in range(A):
            for b in range(A):
                xx = cd ^ dpad1[a] ^ dpad2[b]
                d_x.append(xx)
                d_kin.append(xx >> n)
                d_kout.append(xx & (N - 1))
        S_d_x = set(d_x)
        S_d_kin = set(d_kin)
        S_d_kout = set(d_kout)
        I_d = {p[z] ^ p[z ^ delta] for z in S_d_kin}
        adv_dp2 = 1.0 - len(I_d) / (N - 1)

        # DP2 known-X MITM: table Pad1 values (A), scan Pad2 values (A).
        m_dp2 = cd ^ x
        by_pad1 = {}
        for a in range(A):
            by_pad1.setdefault(dpad1[a], []).append(a)
        dp2_mitm_hits = []
        for b in range(A):
            for a in by_pad1.get(m_dp2 ^ dpad2[b], []):
                dp2_mitm_hits.append((a, b))

        rows.append(
            {
                "sample": s,
                "ss1": ss1,
                "ss2": ss2,
                "pair_space": A * A,
                "H512_SX_size": len(S_h_x),
                "H512_Skin_size": len(S_h_kin),
                "H512_Skout_size": len(S_h_kout),
                "H512_true_x_in_set": x in S_h_x,
                "H512_true_kin_in_set": (x >> n) in S_h_kin,
                "H512_true_kout_in_set": (x & (N - 1)) in S_h_kout,
                "H512_valid_pair_count": len(valid_pairs),
                "H512_valid_kin_size": len(S_h_valid_kin),
                "H512_advantage_kin": adv_h,
                "H512_known_X_brute_hits": len(known_x_hits),
                "H512_known_X_brute_finds_true": (ss1, ss2) in known_x_hits,
                "H512_known_X_brute_cost": A * A,
                "H512_single_ss_leak_hits": len(single_ss_leak_hits),
                "H512_single_ss_leak_finds_true": (ss1, ss2) in single_ss_leak_hits,
                "H512_single_ss_leak_cost": A,
                "H512_kpad_ne_ktag": kpad != ktag,
                "H512_subkeys_full_length": (len(kraw), len(kpad), len(ktag), len(kak)),
                "DP2_SX_size": len(S_d_x),
                "DP2_Skin_size": len(S_d_kin),
                "DP2_Skout_size": len(S_d_kout),
                "DP2_true_x_in_set": x in S_d_x,
                "DP2_advantage_kin": adv_dp2,
                "DP2_known_X_MITM_hits": len(dp2_mitm_hits),
                "DP2_known_X_MITM_finds_true": (ss1, ss2) in dp2_mitm_hits,
                "DP2_known_X_MITM_cost": 2 * A,
            }
        )

    def mean(key):
        return statistics.mean(r[key] for r in rows)

    summary = {
        "mean_H512_SX_size": mean("H512_SX_size"),
        "mean_H512_Skin_size": mean("H512_Skin_size"),
        "mean_H512_Skout_size": mean("H512_Skout_size"),
        "mean_H512_valid_pair_count": mean("H512_valid_pair_count"),
        "mean_H512_advantage_kin": mean("H512_advantage_kin"),
        "mean_H512_known_X_brute_hits": mean("H512_known_X_brute_hits"),
        "H512_known_X_brute_cost": A * A,
        "mean_H512_single_ss_leak_hits": mean("H512_single_ss_leak_hits"),
        "H512_single_ss_leak_cost": A,
        "mean_DP2_SX_size": mean("DP2_SX_size"),
        "mean_DP2_Skin_size": mean("DP2_Skin_size"),
        "mean_DP2_Skout_size": mean("DP2_Skout_size"),
        "mean_DP2_advantage_kin": mean("DP2_advantage_kin"),
        "mean_DP2_known_X_MITM_hits": mean("DP2_known_X_MITM_hits"),
        "DP2_known_X_MITM_cost": 2 * A,
        "all_H512_true_included": all(
            r["H512_true_x_in_set"] and r["H512_true_kin_in_set"] and r["H512_true_kout_in_set"]
            for r in rows
        ),
        "all_H512_known_X_brute_find_true": all(r["H512_known_X_brute_finds_true"] for r in rows),
        "all_H512_single_ss_leak_find_true": all(r["H512_single_ss_leak_finds_true"] for r in rows),
        "all_H512_domain_subkeys_distinct": all(r["H512_kpad_ne_ktag"] for r in rows),
        "all_DP2_true_x_included": all(r["DP2_true_x_in_set"] for r in rows),
        "all_DP2_known_X_MITM_find_true": all(r["DP2_known_X_MITM_finds_true"] for r in rows),
    }
    return {"n": n, "N": N, "k_bits_per_ss": k, "A_one_ss_space": A, "pair_space": A * A, "X_bits": XBITS, "samples": samples, "summary": summary, "rows": rows}


def run_pair_image_scaled(n, samples):
    """Model the real K_raw-pair image: K_pad has n output bits, like K_in.

    In real H512 both K_raw pair space and K_pad output space have 2^512
    elements.  Truncating toy K_pad to n bits (rather than retaining its full
    64-byte output) reproduces the 512->512 occupancy collision that was
    missing from the full-K_pad-string superset experiment.
    """
    N = 1 << n
    k = n // 2
    A = 1 << k
    XBITS = 2 * n
    rows = []
    for s in range(samples):
        rng = random.Random(51100 + 101 * n + s)
        p = list(range(N))
        random.Random(52100 + 43 * n + s).shuffle(p)
        delta = 1
        ctx = hashlib.sha256(b"G311/H512/scaled/HBIND-toy" + s.to_bytes(4, "big")).digest() + b"\x00\x01"
        nonce = hashlib.sha256(b"G311/H512/scaled/nonce-toy" + s.to_bytes(4, "big")).digest()[:24]
        ss1 = rng.randrange(A)
        ss2 = rng.randrange(A)
        x = rng.randrange(1 << XBITS)

        def scaled_subkeys(a, b):
            raw, kp_full, kt_full, _ka = h512_subkeys(a, b, ctx)
            # real K_pad has 512 key bits = toy n bits
            kp = trunc(kp_full, n).to_bytes((n + 7) // 8, "big")
            kt = trunc(kt_full, n).to_bytes((n + 7) // 8, "big")  # analogous toy scaling
            return kp, kt

        kp_true, kt_true = scaled_subkeys(ss1, ss2)
        true_pad = h512_pad(kp_true, ctx, nonce, XBITS)
        c = x ^ true_pad
        true_tag = h512_tag(kt_true, ctx, nonce, c, n)
        m_known = c ^ x

        all_x = []
        all_kin = []
        all_kout = []
        kpad_set = set()
        valid_pairs = []
        known_x_hits = []
        for a in range(A):
            for b in range(A):
                kp, kt = scaled_subkeys(a, b)
                kpad_set.add(kp)
                pad = h512_pad(kp, ctx, nonce, XBITS)
                xx = c ^ pad
                all_x.append(xx)
                all_kin.append(xx >> n)
                all_kout.append(xx & (N - 1))
                if h512_tag(kt, ctx, nonce, c, n) == true_tag:
                    valid_pairs.append((a, b))
                if pad == m_known:
                    known_x_hits.append((a, b))

        SX = set(all_x)
        Skin = set(all_kin)
        Skout = set(all_kout)
        I = {p[z] ^ p[z ^ delta] for z in Skin}
        adv = 1.0 - len(I) / (N - 1)
        rows.append(
            {
                "sample": s,
                "pair_space": A * A,
                "K_pad_image_size": len(kpad_set),
                "X_image_size": len(SX),
                "K_in_image_size": len(Skin),
                "K_out_image_size": len(Skout),
                "valid_pair_count": len(valid_pairs),
                "I_Kin_size": len(I),
                "ideal_false_accept": len(I) / (N - 1),
                "advantage": adv,
                "known_X_brute_hits": len(known_x_hits),
                "known_X_brute_finds_true": (ss1, ss2) in known_x_hits,
                "true_included": x in SX and (x >> n) in Skin and (x & (N - 1)) in Skout,
            }
        )

    def mean(key):
        return statistics.mean(r[key] for r in rows)

    summary = {
        "mean_K_pad_image_size": mean("K_pad_image_size"),
        "mean_X_image_size": mean("X_image_size"),
        "mean_K_in_image_size": mean("K_in_image_size"),
        "mean_K_out_image_size": mean("K_out_image_size"),
        "mean_valid_pair_count": mean("valid_pair_count"),
        "mean_I_Kin_size": mean("I_Kin_size"),
        "mean_ideal_false_accept": mean("ideal_false_accept"),
        "mean_advantage": mean("advantage"),
        "known_X_brute_cost": A * A,
        "mean_known_X_brute_hits": mean("known_X_brute_hits"),
        "all_true_included": all(r["true_included"] for r in rows),
        "all_known_X_brute_find_true": all(r["known_X_brute_finds_true"] for r in rows),
        "scope": "K_pad truncated to n bits so |K_pad space|=N=|K_raw pair space|; models actual K_raw-pair image collisions",
    }
    return {"n": n, "N": N, "k_bits_per_ss": k, "A_one_ss_space": A, "pair_space": A * A, "X_bits": XBITS, "samples": samples, "summary": summary, "rows": rows}


def real_parameter_notes():
    return {
        "H512": {
            "ss_halves_bits": 256,
            "K_raw_bits": 512,
            "pair_candidate_upper": "2^512",
            "unknown_X_direct_enumeration": "about 2^512 HMAC/tag trials; average true-pair position about 2^511",
            "known_X_generic_key_recovery": "about 2^512 under ideal HMAC-SHA512 PRF/512-bit key-search assumption; no DP2 two-table additive MITM found",
            "single_ss_leak": "remaining 256-bit half -> about 2^256 brute force; X-Wing security target ~128-bit is lower in practice",
            "tag": "full 64B HMAC-SHA512 under HMAC-derived K_tag; direct brute force does not split key halves",
            "two_enumeration_supersets": {
                "direct_K_pad_string_superset": "enumerate all 2^512 K_pad strings: X~=N, K_in/Kout~=0.632N, full-scan advantage~=0.650 (toy)",
                "K_raw_pair_image": "enumerate 2^512 K_raw pairs: K_pad image ~=0.632N, X ~=0.632N, K_in/Kout~=0.468N, full-scan advantage~=0.696-0.699",
                "cost": "both strategies require about 2^512 trials; neither changes the narrow cost conclusion",
            },
        },
        "DP2": {
            "unknown_X_pair_space": "2^512",
            "known_X_MITM": "about 2^256 time/memory using two 2^256 Pad tables",
        },
        "system_boundaries": {
            "XWing_target_bits_approx": 128,
            "AK_bits": 256,
            "fixed_public_P_T": "OPEN; H512 does not prove EM/PRP for actual P_T",
        },
    }


def main():
    r8 = run_n(8, 32)
    r12 = run_n(12, 8)
    payload = {
        "schema": "g311-h512-toy-v1",
        "python": platform.python_version(),
        "scope": "toy n=8/12 real HMAC-SHA512/256 subkeys, truncated Pad/Tag; not actual X-Wing or real-parameter security proof",
        "labels_hex": {
            "H_L_PADKEY": H_L_PADKEY.hex(),
            "H_L_TAGKEY": H_L_TAGKEY.hex(),
            "H_L_AK": H_L_AK.hex(),
            "H_L_PAD": H_L_PAD.hex(),
            "H_L_TAG": H_L_TAG.hex(),
        },
        "toy_n8": r8,
        "toy_n12": r12,
        "toy_pair_image_n8": run_pair_image_scaled(8, 32),
        "toy_pair_image_n12": run_pair_image_scaled(12, 8),
        "real_parameter_notes": real_parameter_notes(),
    }
    out = HERE / "g311_h512_toy_results.json"
    with out.open("w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, sort_keys=True)
        f.write("\n")

    for name, r in (("n8", r8), ("n12", r12)):
        s = r["summary"]
        print("%s: N=%d, ss_bits=%d, pair_space=%d, samples=%d" % (name, r["N"], r["k_bits_per_ss"], r["pair_space"], r["samples"]))
        print("  H512: SX=%.3f Skin=%.3f Skout=%.3f validpair=%.3f adv=%.6f" % (
            s["mean_H512_SX_size"], s["mean_H512_Skin_size"], s["mean_H512_Skout_size"],
            s["mean_H512_valid_pair_count"], s["mean_H512_advantage_kin"]))
        print("  H512 known-X brute: cost=%d, mean_hits=%.4f, find_true=%s; single-ss leak cost=%d, mean_hits=%.4f" % (
            s["H512_known_X_brute_cost"], s["mean_H512_known_X_brute_hits"],
            s["all_H512_known_X_brute_find_true"], s["H512_single_ss_leak_cost"], s["mean_H512_single_ss_leak_hits"]))
        print("  DP2: SX=%.3f Skin=%.3f Skout=%.3f adv=%.6f; known-X MITM cost=%d mean_hits=%.4f" % (
            s["mean_DP2_SX_size"], s["mean_DP2_Skin_size"], s["mean_DP2_Skout_size"],
            s["mean_DP2_advantage_kin"], s["DP2_known_X_MITM_cost"], s["mean_DP2_known_X_MITM_hits"]))
        print("  inclusions H512=%s, domain subkeys distinct=%s" % (
            s["all_H512_true_included"], s["all_H512_domain_subkeys_distinct"]))
    for name, r in (("pair_image_n8", payload["toy_pair_image_n8"]), ("pair_image_n12", payload["toy_pair_image_n12"])):
        s = r["summary"]
        print("  %s: K_pad_img=%.3f X_img=%.3f Kin_img=%.3f Kout_img=%.3f valid=%.3f adv=%.6f" % (
            name, s["mean_K_pad_image_size"], s["mean_X_image_size"], s["mean_K_in_image_size"],
            s["mean_K_out_image_size"], s["mean_valid_pair_count"], s["mean_advantage"]))
    print("n=512 notes written; see report for assumptions and limits")
    print("results written to", out)


if __name__ == "__main__":
    main()
