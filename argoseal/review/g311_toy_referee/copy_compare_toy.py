#!/usr/bin/env python3
"""G3.11 T4 independent toy: X-Seed-H512 vs DP2, using real HMAC-SHA-2.

TOY ONLY.  We keep the real HMAC-SHA256/HMAC-SHA512 code (Python standard
library) but shrink the "X-Wing ss" input spaces: ss1,ss2 each k bits
(k=n/2), X is 2n bits, tags are truncated to n bits.  n=8/12.

Checks:
  1. unknown-X candidate support sizes under the T1 K_raw pair generation:
     H512 K_pad output is n-bit toy (so 2^n pairs collide in its n-bit
     output: X ~0.632*2^n, K_in/K_out ~0.468*2^n); DP2 full-X ~2^(2k) and
     K_in/K_out ~0.632*2^(2k); plus G3.8 difference-image toy advantage;
  2. known-X: H512 generic key search over 2^(2k) ss pairs, while DP2 has
     a 2^k+2^k two-table XOR MITM (found pairs counted);
  3. single-ss leak: fixing one ss leaves 2^k trials for both;
  4. tag-valid counts (truncated n-bit tag) ~ 1 + Poisson(1).

No production/SPEC/KAT files are touched.  This is not an implementation
of X-Wing, DP2, H512, nor a security proof.
"""
import hashlib
import hmac
import json
import os
import random
import time


def hm(key, msg, digest="sha512"):
    if digest == "sha512":
        return hmac.new(key, msg, hashlib.sha512).digest()
    return hmac.new(key, msg, hashlib.sha256).digest()


def bits_to_bytes(v, nbytes):
    return v.to_bytes(nbytes, "big")


def mask_to_int(d, nbits):
    return int.from_bytes(d, "big") >> (len(d) * 8 - nbits)


def rand_perm(rng, N):
    p = list(range(N))
    rng.shuffle(p)
    return p


def main():
    t0 = time.time()
    results = []
    for n, k, trials in ((8, 4, 40), (12, 6, 6)):
        pair_space = 1 << (2 * k)
        mask_bits = 2 * n          # X length in toy
        tag_bits = n               # truncated tag
        mask_bytes = (mask_bits + 7) // 8

        ctx = b"toy-ctx"
        L_K1 = b"DP2-K1"
        L_K2 = b"DP2-K2"
        L_DP2_PAD = b"DP2-PAD"
        L_TAG = b"TAG"
        L_RAW_PADKEY = b"H512-PADKEY"
        L_RAW_TAGKEY = b"H512-TAGKEY"
        L_H512_PAD = b"H512-PAD"

        # Precompute per-ss DP2 pad pieces and per-ss/ pair data.
        dp2_pad1 = []
        dp2_pad2 = []
        for a in range(1 << k):
            K1 = hm(bits_to_bytes(a, 32), L_K1 + ctx, "sha256")
            dp2_pad1.append(mask_to_int(
                hm(K1, L_DP2_PAD + b"\x01" + ctx, "sha256"), mask_bits))
            K2 = hm(bits_to_bytes(a, 32), L_K2 + ctx, "sha256")
            dp2_pad2.append(mask_to_int(
                hm(K2, L_DP2_PAD + b"\x02" + ctx, "sha256"), mask_bits))

        # H512 precompute per-pair pad and tag key (depends on ss1,ss2).
        # IMPORTANT for the T1 pair-generation convention: K_pad and K_tag
        # are n-bit toy outputs, so the 2^n pair inputs can collide in the
        # n-bit K_pad space (occupancy ~0.632*2^n), as in the real 512-bit
        # pair-to-K_pad image.  We then use the n-bit K_pad as an HMAC key
        # (zero-padded to 64B) for the 2n-bit Pad.
        h_pad = {}
        h_tagkey = {}
        for a in range(1 << k):
            sa = bits_to_bytes(a, 32)
            for b in range(1 << k):
                sb = bits_to_bytes(b, 32)
                K_raw = sa + sb
                K_pad_bits = mask_to_int(
                    hm(K_raw, L_RAW_PADKEY + ctx, "sha512"), n)
                K_pad_key = bits_to_bytes(K_pad_bits, 64)
                h_pad[(a, b)] = mask_to_int(
                    hm(K_pad_key, L_H512_PAD + ctx, "sha512"), mask_bits)
                K_tag_bits = mask_to_int(
                    hm(K_raw, L_RAW_TAGKEY + ctx, "sha512"), n)
                h_tagkey[(a, b)] = bits_to_bytes(K_tag_bits, 64)

        acc = {
            "toy_unknownX_candidates_H512": 0,
            "toy_unknownX_candidates_DP2": 0,
            "toy_tag_valid_H512": 0,
            "toy_tag_valid_DP2": 0,
            "toy_knownX_matches_H512_generic": 0,
            "toy_knownX_matches_DP2_mitm_pairs": 0,
            "toy_single_ss_leak_matches_H512": 0,
            "toy_single_ss_leak_matches_DP2": 0,
            "toy_H512_Kin_support_size": 0,
            "toy_DP2_Kin_support_size": 0,
            "toy_H512_diffimage_advantage_delta1": 0.0,
            "toy_DP2_diffimage_advantage_delta1": 0.0,
        }
        rng = random.Random(0x47333130 + n)
        for _ in range(trials):
            s1 = rng.randrange(1 << k)
            s2 = rng.randrange(1 << k)
            X = rng.randrange(1 << mask_bits)
            dp_pad_true = dp2_pad1[s1] ^ dp2_pad2[s2]
            C_dp = X ^ dp_pad_true
            C_h = X ^ h_pad[(s1, s2)]

            # tags (truncated) for the true values
            k1 = hm(bits_to_bytes(s1, 32), L_K1 + ctx, "sha256")
            k2 = hm(bits_to_bytes(s2, 32), L_K2 + ctx, "sha256")
            T_dp = mask_to_int(
                hm(k1 + k2, L_TAG + ctx + bits_to_bytes(C_dp, mask_bytes)),
                tag_bits)
            T_h = mask_to_int(
                hm(h_tagkey[(s1, s2)],
                   L_TAG + ctx + bits_to_bytes(C_h, mask_bytes)),
                tag_bits)

            # unknown-X candidates and tag-valid counts
            cand_h = set()
            cand_dp = set()
            tv_h = 0
            tv_dp = 0
            for a in range(1 << k):
                for b in range(1 << k):
                    xh = C_h ^ h_pad[(a, b)]
                    xdp = C_dp ^ dp2_pad1[a] ^ dp2_pad2[b]
                    cand_h.add(xh)
                    cand_dp.add(xdp)
                    th = mask_to_int(
                        hm(h_tagkey[(a, b)],
                           L_TAG + ctx + bits_to_bytes(C_h, mask_bytes)),
                        tag_bits)
                    if th == T_h:
                        tv_h += 1
                    k1a = hm(bits_to_bytes(a, 32), L_K1 + ctx, "sha256")
                    k2b = hm(bits_to_bytes(b, 32), L_K2 + ctx, "sha256")
                    tdp = mask_to_int(
                        hm(k1a + k2b,
                           L_TAG + ctx + bits_to_bytes(C_dp, mask_bytes)),
                        tag_bits)
                    if tdp == T_dp:
                        tv_dp += 1
            acc["toy_unknownX_candidates_H512"] += len(cand_h)
            acc["toy_unknownX_candidates_DP2"] += len(cand_dp)
            acc["toy_tag_valid_H512"] += tv_h
            acc["toy_tag_valid_DP2"] += tv_dp

            # K_in support projections and a G3.8 difference-image toy
            # advantage (delta=1, random public permutation P).
            kin_h = {xh >> n for xh in cand_h}
            kin_dp = {xdp >> n for xdp in cand_dp}
            acc["toy_H512_Kin_support_size"] += len(kin_h)
            acc["toy_DP2_Kin_support_size"] += len(kin_dp)
            Pp = rand_perm(rng, 1 << n)
            img_h = {Pp[z] ^ Pp[z ^ 1] for z in kin_h}
            img_dp = {Pp[z] ^ Pp[z ^ 1] for z in kin_dp}
            acc["toy_H512_diffimage_advantage_delta1"] += (
                1.0 - len(img_h) / ((1 << n) - 1))
            acc["toy_DP2_diffimage_advantage_delta1"] += (
                1.0 - len(img_dp) / ((1 << n) - 1))

            # known-X: H512 generic search over all 2^(2k) ss pairs
            target_h = C_h ^ X
            mh = sum(1 for a in range(1 << k) for b in range(1 << k)
                     if h_pad[(a, b)] == target_h)
            acc["toy_knownX_matches_H512_generic"] += mh

            # known-X: DP2 two-table MITM over 2^k + 2^k entries
            target_dp = C_dp ^ X
            left = {}
            for a in range(1 << k):
                left.setdefault(dp2_pad1[a], []).append(a)
            hits = 0
            for b in range(1 << k):
                for a in left.get(target_dp ^ dp2_pad2[b], []):
                    hits += 1
            acc["toy_knownX_matches_DP2_mitm_pairs"] += hits

            # single-ss leak (ss1 known): enumerate ss2, fixed true ss1
            ssh = 0
            for b in range(1 << k):
                if h_pad[(s1, b)] == target_h:
                    ssh += 1
            acc["toy_single_ss_leak_matches_H512"] += ssh
            ssdp = 0
            for b in range(1 << k):
                if (dp2_pad1[s1] ^ dp2_pad2[b]) == target_dp:
                    ssdp += 1
            acc["toy_single_ss_leak_matches_DP2"] += ssdp

        row = {
            "n_bits": n,
            "k_bits_per_ss": k,
            "ss_pair_space": pair_space,
            "trials": trials,
            "avg": {key: val / trials for key, val in acc.items()},
            "cost_notes": {
                "H512_knownX_generic_key_trials_per_sample": pair_space,
                "DP2_knownX_MITM_table_entries_per_side": 1 << k,
                "H512_unknownX_scan_pairs": pair_space,
                "DP2_unknownX_scan_pairs": pair_space,
                "single_ss_leak_trials": 1 << k,
            },
        }
        results.append(row)
        print(json.dumps(row, indent=1))

    out = {
        "toy": True,
        "note": (
            "TOY only. Real HMAC-SHA256/SHA512 (stdlib) with k-bit ss toy "
            "spaces, X=2n bits, tag truncated to n bits. Unknown-X candidate "
            "counts and single-ss leak counts are scaling checks, not claims "
            "about X-Wing/DP2/H512 at n=512. H512 K_pad/K_tag are truncated "
            "to n-bit toy outputs, modeling the T1 K_raw-pair -> 512-bit "
            "K_pad image (occupancy ~0.632*2^n); direct K_pad-string "
            "enumeration would give X~2^n and K_in/K_out~0.632*2^n."
        ),
        "results": results,
        "elapsed_s": round(time.time() - t0, 2),
    }
    dst = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                       "g311_h512_toy_results.json")
    with open(dst, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=1)
    print("TOTAL_ELAPSED", out["elapsed_s"])


if __name__ == "__main__":
    main()
