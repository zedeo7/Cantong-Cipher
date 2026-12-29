#!/usr/bin/env python3
"""G3.10 DP2 canonical v1 finite toy.

This toy uses the same label strings and secret-key-HMAC structure as
G3.10_DP2_ENVELOPE.md canonical v1, truncated to n=8/12-bit random
permutations and k=4/6-bit toy X-Wing shared secrets.  It is NOT a real
X-Wing/HMAC DP2 implementation and proves nothing about the 512-bit instance.
"""

import hashlib
import hmac
import json
import platform
import random
import statistics
from pathlib import Path


HERE = Path(__file__).resolve().parent

# Exact canonical v1 labels (ASCII, trailing NUL included).
L_K1 = b"ARGSEAL4/dp2/xseed-key1/v1\x00"
L_K2 = b"ARGSEAL4/dp2/xseed-key2/v1\x00"
L_PAD = b"ARGSEAL4/dp2/pad/v1\x00"
L_TAG = b"ARGSEAL4/dp2/xseed-tag/v1\x00"


def _truncate(raw, bits):
    nbytes = (bits + 7) // 8
    return int.from_bytes(raw[:nbytes], "big") >> (8 * nbytes - bits)


def h256(key, msg):
    return hmac.new(key, msg, hashlib.sha256).digest()


def h512(key, msg):
    return hmac.new(key, msg, hashlib.sha512).digest()


def key_from_ss(ss, label, ctx, k):
    # Full 32B HMAC output, as canonical v1.  The toy small space is the
    # k-bit ss input space (A values), not the K1/K2 output length.
    return h256(ss.to_bytes(2, "big"), label + ctx)


def pad(key, role, ctx, nonce, XBITS):
    out = b"".join(
        h256(key, L_PAD + bytes([role]) + ctx + nonce + c.to_bytes(4, "big"))
        for c in range(4)
    )
    return _truncate(out, XBITS)


def tag(k1, k2, ctx, nonce, cval, n):
    key = k1 + k2
    raw = h512(key, L_TAG + ctx + nonce + cval.to_bytes(4, "big"))
    return _truncate(raw, n)


def run_n(n, samples):
    N = 1 << n
    k = n // 2
    A = 1 << k
    XBITS = 2 * n
    rows = []
    for s in range(samples):
        rng = random.Random(31000 + 101 * n + s)
        p = list(range(N))
        random.Random(32000 + 43 * n + s).shuffle(p)
        delta = 1

        # Canonical ctx_i = HBIND_v2 || BE16(i); toy substitutes fixed-size
        # deterministic bytes for HBIND_v2. K1/K2 derivation omits nonce (as v1).
        ctx = hashlib.sha256(b"G310/DP2/HBIND-toy" + s.to_bytes(4, "big")).digest() + b"\x00\x01"
        nonce = hashlib.sha256(b"G310/DP2/nonce-toy" + s.to_bytes(4, "big")).digest()[:24]
        ss1 = rng.randrange(A)
        ss2 = rng.randrange(A)
        k1 = key_from_ss(ss1, L_K1, ctx, k)
        k2 = key_from_ss(ss2, L_K2, ctx, k)
        x = rng.randrange(1 << XBITS)
        pads1 = [pad(key_from_ss(a, L_K1, ctx, k), 1, ctx, nonce, XBITS) for a in range(A)]
        pads2 = [pad(key_from_ss(b, L_K2, ctx, k), 2, ctx, nonce, XBITS) for b in range(A)]
        c = x ^ pads1[ss1] ^ pads2[ss2]

        # Canonical DP2: enumerate the A*A ordered pair of independent ss values.
        all_x = []
        all_kin = []
        all_kout = []
        valid_pairs = []
        valid_x = []
        true_tag = tag(k1, k2, ctx, nonce, c, n)
        for a in range(A):
            ka1 = key_from_ss(a, L_K1, ctx, k)
            p1 = pads1[a]
            for b in range(A):
                kb2 = key_from_ss(b, L_K2, ctx, k)
                xx = c ^ p1 ^ pads2[b]
                all_x.append(xx)
                all_kin.append(xx >> n)
                all_kout.append(xx & (N - 1))
                if tag(ka1, kb2, ctx, nonce, c, n) == true_tag:
                    valid_pairs.append((a, b))
                    valid_x.append(xx)
        S_kin = set(all_kin)
        S_kout = set(all_kout)
        S_joint = set(all_x)
        S_valid_kin = {xx >> n for xx in valid_x}
        I_kin = {p[z] ^ p[z ^ delta] for z in S_kin}
        adv_kin = 1.0 - len(I_kin) / (N - 1)

        # Old single-key comparison: a separate ciphertext with one canonical
        # role-1 mask; enumerate the A possible ss1 values.
        x_old = rng.randrange(1 << XBITS)
        c_old = x_old ^ pads1[ss1]
        old_kin = {(c_old ^ p1) >> n for p1 in pads1}
        I_old = {p[z] ^ p[z ^ delta] for z in old_kin}
        adv_old = 1.0 - len(I_old) / (N - 1)

        # Misuse: one ss value, two HMAC labels. Ordered candidates only A.
        x_one = rng.randrange(1 << XBITS)
        c_one = x_one ^ pads1[ss1] ^ pads2[ss1]
        one_seed_kin = {(c_one ^ pads1[a] ^ pads2[a]) >> n for a in range(A)}
        I_one = {p[z] ^ p[z ^ delta] for z in one_seed_kin}
        adv_one = 1.0 - len(I_one) / (N - 1)

        # Known-X MITM against the canonical two-mask ciphertext:
        # C xor X = Pad(K1,1) xor Pad(K2,2). Tabulate S1 and scan S2.
        target_m = c ^ x
        s1_by_val = {}
        for a in range(A):
            s1_by_val.setdefault((key_from_ss(a, L_K1, ctx, k), pads1[a]), []).append(a)
        by_pad1 = {}
        for a in range(A):
            by_pad1.setdefault(pads1[a], []).append(a)
        known_x_hits = []
        for b in range(A):
            for a in by_pad1.get(target_m ^ pads2[b], []):
                known_x_hits.append((a, b))
        known_x_true = (ss1, ss2) in known_x_hits

        # Failed no-role/same-domain cancellation: same key and role both sides.
        same_role_pad = pad(k1, 0, ctx, nonce, XBITS)
        bad_c = x ^ same_role_pad ^ same_role_pad
        canonical_roles_differ = pad(k1, 1, ctx, nonce, XBITS) != pad(k1, 2, ctx, nonce, XBITS)

        rows.append(
            {
                "sample": s,
                "ss1": ss1,
                "ss2": ss2,
                "candidate_pair_space": A * A,
                "old_single_key_candidates": A,
                "S_kin_size": len(S_kin),
                "S_kout_size": len(S_kout),
                "S_joint_size": len(S_joint),
                "one_seed_S_kin_size": len(one_seed_kin),
                "tag_bits": n,
                "valid_pair_count": len(valid_pairs),
                "valid_kin_size": len(S_valid_kin),
                "true_kin_in_S_kin": (x >> n) in S_kin,
                "true_kout_in_S_kout": (x & (N - 1)) in S_kout,
                "true_x_in_S_joint": x in S_joint,
                "I_kin_size": len(I_kin),
                "ideal_false_accept_kin": len(I_kin) / (N - 1),
                "advantage_kin": adv_kin,
                "old_S_kin_size": len(old_kin),
                "old_I_kin_size": len(I_old),
                "old_ideal_false_accept": len(I_old) / (N - 1),
                "old_advantage_kin": adv_old,
                "one_seed_I_kin_size": len(I_one),
                "one_seed_advantage_kin": adv_one,
                "known_X_mitm_matches": len(known_x_hits),
                "known_X_mitm_finds_true_pair": known_x_true,
                "known_X_mitm_expected_cost": 2 * A,
                "bad_same_role_cancellation_gives_X": bad_c == x,
                "canonical_roles_differ": canonical_roles_differ,
            }
        )

    def mean(key):
        return statistics.mean(r[key] for r in rows)

    return {
        "n": n,
        "N": N,
        "k_bits_per_key": k,
        "A_one_key_space": A,
        "pair_space": A * A,
        "X_bits": XBITS,
        "samples": samples,
        "summary": {
            "mean_S_kin_size": mean("S_kin_size"),
            "mean_S_kout_size": mean("S_kout_size"),
            "mean_S_joint_X_size": mean("S_joint_size"),
            "expected_S_kin_fraction_N": mean("S_kin_size") / N,
            "mean_valid_pair_count": mean("valid_pair_count"),
            "mean_valid_kin_size": mean("valid_kin_size"),
            "mean_I_kin_size": mean("I_kin_size"),
            "mean_ideal_false_accept_kin": mean("ideal_false_accept_kin"),
            "mean_advantage_kin": mean("advantage_kin"),
            "mean_old_S_kin_size": mean("old_S_kin_size"),
            "mean_old_advantage_kin": mean("old_advantage_kin"),
            "mean_one_seed_S_kin_size": mean("one_seed_S_kin_size"),
            "mean_one_seed_advantage_kin": mean("one_seed_advantage_kin"),
            "all_true_kin_included": all(r["true_kin_in_S_kin"] for r in rows),
            "all_true_kout_included": all(r["true_kout_in_S_kout"] for r in rows),
            "all_true_x_included": all(r["true_x_in_S_joint"] for r in rows),
            "all_valid_tag_has_true": all(r["valid_pair_count"] >= 1 for r in rows),
            "all_bad_same_role_cancellations": all(r["bad_same_role_cancellation_gives_X"] for r in rows),
            "all_canonical_roles_differ": all(r["canonical_roles_differ"] for r in rows),
            "mean_known_X_mitm_matches": mean("known_X_mitm_matches"),
            "all_known_X_mitm_find_true_pair": all(r["known_X_mitm_finds_true_pair"] for r in rows),
            "known_X_mitm_cost_in_this_toy": 2 * A,
        },
        "rows": rows,
    }


def real_parameter_notes():
    return {
        "canonical_v1_formulas": {
            "K1": "HMAC-SHA256(key=ss1_i, msg=L_DP2_K1 || ctx_i), 32B",
            "K2": "HMAC-SHA256(key=ss2_i, msg=L_DP2_K2 || ctx_i), 32B",
            "K_ak": "HMAC-SHA256(key=ss1_i||ss2_i, msg=L_DP2_AK || ctx_i), 32B",
            "Pad": "4 x HMAC-SHA256(K, L_DP2_PAD || role_byte || ctx_i || slot_nonce_i || BE32(c)), c=0..3, 128B total",
            "C": "X xor Pad(K1,1,ctx_i,nonce_i) xor Pad(K2,2,ctx_i,nonce_i), 128B",
            "T": "HMAC-SHA512(key=K1||K2, msg=L_DP2_TAG || ctx_i || slot_nonce_i || C), 64B",
            "ctx_i": "HBIND_v2 || BE16(i)",
        },
        "rev1_single_key": {
            "work": "2^256",
            "K_in_candidates": "<=2^256",
            "ideal_false_accept_upper": "2^256/(2^512-1) ~= 2^-256",
            "advantage_proved": ">1-2^-255",
        },
        "DP2_independent_pair": {
            "pair_space": "2^256 x 2^256 = 2^512",
            "key_in_candidate_upper": "2^512",
            "key_out_candidate_upper": "2^512",
            "full_pair_enumeration_work": "2^512 tag/mask trials; expected true-pair position about 2^511 if scanning uniformly",
            "partial_budget_2^256": "coverage about 2^-256; ideal false-accept bound about 2^-256; no constant-advantage certificate for this coverage branch",
            "full_scan_public_image": "with |S|~=0.632N, real accept=1 and ideal accept<=N/(2(N-1))~=1/2 after 2^512 P evaluations; public-codebook threshold",
            "tag512": "complete direct HMAC-SHA512(K1||K2,...); expected about one false valid pair after scanning all 2^512 wrong pairs, plus true; does not lower scan below 2^512",
            "single_key_leak": "revealing K1 or K2 leaves one 2^256 search; not a 512-bit confidentiality claim",
            "known_X_MITM": "2^256 time/memory by tabulating Pad(K1,1) and scanning Pad(K2,2); any recipient/leak knows X and can recover other slots' keys per recipient",
            "security_level_warning": "X-Wing draft target is about 128-bit (NIST PQC level 1); 32B ss length is not 256/512-bit security. 2^512 is pair-enumeration cost only.",
        },
        "cascade_C2_public_outer_tag": {
            "outer_tag_bits_128": "about 2^128 outer-valid K2 candidates; 2^256 K1 scans per => about 2^384 X candidates, below 2^512",
            "outer_tag_bits_ge_256": "K2 near unique; then K1 scan => about 2^257, below 2^512",
            "conclusion": "C2 is a failed alternative unless outer tag is hidden/removed",
        },
    }


def main():
    r8 = run_n(8, 32)
    r12 = run_n(12, 8)
    payload = {
        "schema": "g310-dp2-canonical-v1-toy",
        "python": platform.python_version(),
        "scope": "canonical-v1 secret-key HMAC formulas truncated to n=8/12 toy; no real X-Wing/HMAC DP2 implementation or 512-bit attack",
        "labels_hex": {
            "L_K1": L_K1.hex(),
            "L_K2": L_K2.hex(),
            "L_PAD": L_PAD.hex(),
            "L_TAG": L_TAG.hex(),
        },
        "toy_n8": r8,
        "toy_n12": r12,
        "real_parameter_notes": real_parameter_notes(),
    }
    out = HERE / "g310_dp2_toy_results.json"
    with out.open("w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, sort_keys=True)
        f.write("\n")
    for name, r in (("n8", r8), ("n12", r12)):
        s = r["summary"]
        print(
            "%s: N=%d, k=%d, pair_space=%d, samples=%d"
            % (name, r["N"], r["k_bits_per_key"], r["pair_space"], r["samples"])
        )
        print(
            "  DP2: mean S_kin=%.3f/%.3fN, S_kout=%.3f, S_joint=%.3f, valid_pairs=%.3f, valid_kin=%.3f"
            % (
                s["mean_S_kin_size"],
                s["expected_S_kin_fraction_N"],
                s["mean_S_kout_size"],
                s["mean_S_joint_X_size"],
                s["mean_valid_pair_count"],
                s["mean_valid_kin_size"],
            )
        )
        print(
            "  DP2 difference-image: mean I=%d, ideal_false_accept=%.6f, mean_advantage=%.6f"
            % (
                s["mean_I_kin_size"],
                s["mean_ideal_false_accept_kin"],
                s["mean_advantage_kin"],
            )
        )
        print(
            "  old single: S_kin=%.3f, adv=%.6f; one-seed dual-label: S_kin=%.3f, adv=%.6f"
            % (
                s["mean_old_S_kin_size"],
                s["mean_old_advantage_kin"],
                s["mean_one_seed_S_kin_size"],
                s["mean_one_seed_advantage_kin"],
            )
        )
        print(
            "  known-X MITM: cost=%d table+scan entries, mean matches=%.4f, true_pair_found=%s"
            % (
                s["known_X_mitm_cost_in_this_toy"],
                s["mean_known_X_mitm_matches"],
                s["all_known_X_mitm_find_true_pair"],
            )
        )
        print(
            "  inclusions=%s/%s/%s, bad same-role cancellation=%s, canonical roles differ=%s"
            % (
                s["all_true_kin_included"],
                s["all_true_kout_included"],
                s["all_true_x_included"],
                s["all_bad_same_role_cancellations"],
                s["all_canonical_roles_differ"],
            )
        )
    print("canonical-v1 n=512 notes written; see report for assumptions and limits")
    print("results written to", out)


if __name__ == "__main__":
    main()
