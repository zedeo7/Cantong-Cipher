#!/usr/bin/env python3
"""G3.14 T4 arithmetic: fixed-P_T route budgets and primitive sizes.

Arithmetic only.  The q_P examples use the conditional standard random-P
baseline quoted in G3.13_H512_G4_PROOF (bad transcript <= 2 q_E q_P/N;
for q_E=2: min{1, 4 q_P/N}).  This is a conditional model baseline, not
a bound for the actual fixed P_T; its exact constants still need G4
literature verification.
"""
import json
import os


def main():
    N = 1 << 512
    budgets = {}
    for b in (64, 128, 256, 384, 496, 500, 508, 510, 511, 512):
        qp = 1 << b
        v = min(1, 4 * qp / N)
        budgets[f"qP=2^{b}"] = {
            "baseline_bound_min_1_4qP_over_N": v,
            "bound_log2_approx": None if v >= 1 else b + 2 - 512,
        }

    routes = [
        {
            "route": "A_ideal_permutation_model",
            "assumption": "P_T is explicitly modeled as a uniform public random permutation A4",
            "real_object_proof": False,
            "code_or_format_change": "none (model/declaration only)",
            "qP_budget_note": (
                "conditional random-P baseline only; q_P must be far below N; "
                "fixed public P_T can be evaluated offline and no actual bound"
            ),
        },
        {
            "route": "B1_keyed_Threefish512",
            "assumption": "Threefish-512 keyed tweakable PRP / ideal cipher heuristic; no formal PRP proof",
            "real_object_proof": False,
            "key_bytes": 64,
            "block_bytes": 64,
            "tweak_bytes": 16,
            "x_bytes": 128,
            "blocks_for_X": 2,
            "standard": "Skein core, SHA-3 finalist; not a NIST final cipher/standard",
            "code_or_format_change": "new KEM/suite fields; replace H512 pad/EM core; K_enc/tag/ctx",
            "cca": "not an AEAD by itself; EtM/verify full HMAC-SHA512 tag before decrypt",
        },
        {
            "route": "B2_keyed_AES256",
            "assumption": "AES-256 PRP/PRF or AES-256-GCM AEAD; standard cipher assumption",
            "real_object_proof": False,
            "key_bytes": 32,
            "block_bytes": 16,
            "x_bytes": 128,
            "blocks_for_X": 8,
            "standard": "AES is standard/FIPS 197, widely analyzed; block/key size differs from 512-bit EM",
            "code_or_format_change": "replace EM/P_T core by AES mode/AEAD; new nonce/tag design; key entropy <=256",
            "cca": "use AES-GCM or EtM with a standard AEAD; raw CTR/ECB is not CCA",
        },
        {
            "route": "C_drop_independent_EM",
            "assumption": "outer XChaCha20-Poly1305 standard AEAD with K_aead/KDF assumptions",
            "real_object_proof": False,
            "key_bytes": 32,
            "block_bytes": 64,
            "x_bytes": 0,
            "standard": "XChaCha20-Poly1305 standard construction/analysis (A2 outer AEAD)",
            "code_or_format_change": "remove/disable T64-2/H512 independent EM layer; keep outer AEAD",
            "note": "avoids fixed-P_T requirement; does not prove P_T; suite5 stays experimental/default-off",
        },
    ]

    out = {
        "note": (
            "Arithmetic/route table only; not a security proof. qP baseline is "
            "the conditional random-P transcript baseline quoted in G3.13 G4 "
            "proof (bad event <=2 q_E q_P/N); exact literature constants are "
            "not independently verified here."
        ),
        "qP_examples": budgets,
        "routes": routes,
    }
    dst = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                       "g314_route_check_results.json")
    with open(dst, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=1)
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
