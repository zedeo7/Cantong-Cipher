#!/usr/bin/env python3
"""G3.12 T4 independent arithmetic check: KEM sizes, H512 slot/Header growth,
and the current X-Wing -> H512 security-ceiling bookkeeping.

This script does not implement any KEM.  It only combines published/Go-
documented component sizes with the H512 canonical v1 slot layout:
  hint16 + nonce24 + ct1 + ct2 + wrapped_ak48 + C128 + T64
  = slot 280 + 2*ciphertext_size bytes; header 64 + 2520*N (H512).

TOY/arithmetic only; no production files are touched.
"""
import json
import os


def main():
    # ML-KEM sizes from Go crypto/mlkem (FIPS 203): 768/1024.
    ml768_ct, ml768_ek = 1088, 1184
    ml1024_ct, ml1024_ek = 1568, 1568
    xwing_ct, xwing_ek = ml768_ct + 32, ml768_ek + 32  # X25519 ek/ct = 32
    x448_pk_or_ct = 56
    p521_pk_or_ct = 133  # uncompressed point, 1+2*66

    # H512 canonical v1 slot with two per-recipient KEM ciphertexts.
    H512_SLOT_FIXED = 16 + 24 + 48 + 128 + 64  # hint+nonce+wrap+C+T
    # prefix 48 + header_tag 16 = header overhead 64
    HEADER_OVERHEAD = 64

    def slot_size(ct):
        return H512_SLOT_FIXED + 2 * ct

    def header_size(ct, n):
        return HEADER_OVERHEAD + n * slot_size(ct)

    # Current A2-S: one X-Wing ct, slot 1208 = 16+24+1120+48, header 64+1208N.
    a2_slot = 16 + 24 + xwing_ct + 48
    assert a2_slot == 1208, a2_slot
    assert slot_size(xwing_ct) == 2520
    assert header_size(xwing_ct, 1) == 2584
    assert header_size(xwing_ct, 256) == 645184

    routes = [
        {
            "name": "xwing_768_x25519 (current)",
            "component": "ML-KEM-768 + X25519 + SHA3-256 (draft-07)",
            "ct_bytes": xwing_ct,
            "pk_bytes": xwing_ek,
            "ss_bytes": 32,
            "target_note": "~128-bit overall (X25519 ~128; ML-KEM-768 NIST cat.3)",
            "go_status": "vendored filippo.io/mlkem768/xwing; stdlib crypto/mlkem + crypto/ecdh",
        },
        {
            "name": "mlkem1024_x448",
            "component": "ML-KEM-1024 + X448 + combiner (IETF TLS draft)",
            "ct_bytes": ml1024_ct + x448_pk_or_ct,
            "pk_bytes": ml1024_ek + x448_pk_or_ct,
            "ss_bytes": 32 + 56,
            "target_note": "ML-KEM-1024 cat.5; X448 ~224-bit classical; hybrid draft targets cat.5/AES-256; not a general KEM API",
            "go_status": "ML-KEM-1024 in stdlib crypto/mlkem; X448 not in Go stdlib/x/crypto (third-party needed)",
        },
        {
            "name": "mlkem1024_x448_one_recipient_ss_concatenated",
            "component": "same sizes as above; one hybrid encapsulation per recipient",
            "ct_bytes": ml1024_ct + x448_pk_or_ct,
            "pk_bytes": ml1024_ek + x448_pk_or_ct,
            "ss_bytes": 32 + 56,
            "target_note": "sizes only; H512's K_raw=ss1||ss2 would need redesign if only one encapsulation",
            "go_status": "same as above",
        },
        {
            "name": "mlkem1024_p521_custom",
            "component": "ML-KEM-1024 + P-521 ECDH + custom combiner",
            "ct_bytes": ml1024_ct + p521_pk_or_ct,
            "pk_bytes": ml1024_ek + p521_pk_or_ct,
            "ss_bytes": 32 + 66,
            "target_note": "ML-KEM-1024 cat.5 PQ; P-521 ~256-bit classical; no standard general hybrid; combiner/proof needed",
            "go_status": "both primitives in Go stdlib (crypto/mlkem, crypto/ecdh P-521); combiner is custom",
        },
        {
            "name": "mlkem1024_only",
            "component": "ML-KEM-1024 alone (pure PQ)",
            "ct_bytes": ml1024_ct,
            "pk_bytes": ml1024_ek,
            "ss_bytes": 32,
            "target_note": "NIST cat.5 PQ; no classical hybrid hedge",
            "go_status": "Go stdlib crypto/mlkem",
        },
        {
            "name": "mlkem1024_only_two_encapsulations",
            "component": "two independent ML-KEM-1024 encapsulations (to keep 2-component structure)",
            "ct_bytes": ml1024_ct,
            "pk_bytes": ml1024_ek,
            "ss_bytes": 32,
            "target_note": "two encapsulations still target cat.5 (not additive); no classical hedge",
            "go_status": "Go stdlib crypto/mlkem",
        },
    ]

    for r in routes:
        r["h512_slot_bytes"] = slot_size(r["ct_bytes"])
        r["h512_header_n1"] = header_size(r["ct_bytes"], 1)
        r["h512_header_n2"] = header_size(r["ct_bytes"], 2)
        r["h512_header_n256"] = header_size(r["ct_bytes"], 256)
        r["h512_slot_growth_vs_xwing"] = slot_size(r["ct_bytes"]) - 2520
        r["h512_header_n256_growth_vs_xwing"] = (
            header_size(r["ct_bytes"], 256) - 645184)

    out = {
        "note": (
            "Arithmetic only. Sizes: ML-KEM-1024 ct/ek 1568/1568; ML-KEM-768 "
            "1088/1184; X25519 32; X448 56; P-521 uncompressed 133. "
            "H512 slot=280+2*ct, header=64+slot*N. No KEM/hybrid implemented."
        ),
        "a2_slot_xwing_one_ct": a2_slot,
        "h512_slot_xwing_two_ct": slot_size(xwing_ct),
        "security_bookkeeping": {
            "xwing_target_bits": 128,
            "two_independent_xwing_kem_attack_bits_approx": 129,
            "single_ss_known_remaining_raw_bits": 256,
            "k_ak_bits": 256,
            "ak_and_outer_aead_key_bits": 256,
            "h512_unknown_x_candidate_space_bits": 512,
            "h512_known_x_hmac_generic_search_bits_under_prf": 512,
            "note": (
                "128 and 512 are different notions: KEM security target vs "
                "candidate-space / HMAC key-search cost. Two independent "
                "X-Wing components do not become 256/512-bit security. "
                "1+1 in the 129 estimate is a heuristic sum for breaking both "
                "components; 128 is the conservative hybrid target."
            ),
        },
        "routes": routes,
    }
    dst = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                       "g312_kem_budget_results.json")
    with open(dst, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=1)
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
