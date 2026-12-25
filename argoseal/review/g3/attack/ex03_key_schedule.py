#!/usr/bin/env python3
"""G3.2 attack work, exercise 3: key schedule / EM interface checks.

 - independent recomputation of the T64-2 KAT (HKDF-SHA-512, K_in, K_out, EM)
   against the read-only vector file docs/vectors-a2-t64.json
 - selected-Header / multi-salt behaviour: keys from the same AK and different
   H_full; look for low-weight XOR relations, lambda/Fix(Lambda) coincidences
 - same-AK two-label structure (joint support <= 2^256): statistics only, no
   attack claim
 - small-key-space checks for the special whitening keys that would make the
   known invariant-permutation / sliding argument apply (K in Fix(lambda),
   K_out = lambda K_in, ...): none in tested samples
 - no attack is derived: these are negative / accounting checks

JSON to stdout.
"""
from __future__ import annotations

import hashlib
import json
import random
import sys
import time

sys.path.insert(0, "review/g3/attack")
import attack_model as A  # noqa: E402

SEED = 0x47332D5354525543
OUT = {}


def hamming(a: bytes, b: bytes) -> int:
    return A.bitwt(A.bxor(a, b))


def main():
    t0 = time.time()
    rnd = random.Random(SEED)
    zero = bytes(64)

    with open("docs/vectors-a2-t64.json", encoding="utf-8") as f:
        V = json.load(f)
    kat = V["kat"]
    ak = bytes.fromhex(kat["ak_hex"])
    hfull = hashlib.sha256(kat["header_ascii"].encode()).digest()
    kin, kout = A.derive_keys(ak, hfull)
    xkat = bytes.fromhex(kat["input_hex"])
    emout = A.em_enc(kin, kout, xkat)
    OUT["kat_recomputation"] = {
        "h_full_matches": hfull.hex() == kat["h_full_hex"],
        "k_in_matches": kin.hex() == kat["k_in_hex"],
        "k_out_matches": kout.hex() == kat["k_out_hex"],
        "em_output_matches": emout.hex() == kat["output_hex"],
        "em_inverse_roundtrip": A.em_dec(kin, kout, emout) == xkat,
        "note": "vector JSON read only; arithmetic/domain-label check, not a security result",
    }
    for name, cond in [("h_full", OUT["kat_recomputation"]["h_full_matches"]),
                       ("k_in", OUT["kat_recomputation"]["k_in_matches"]),
                       ("k_out", OUT["kat_recomputation"]["k_out_matches"]),
                       ("em_output", OUT["kat_recomputation"]["em_output_matches"])]:
        assert cond, name

    # ---- selected Header / multi-salt from one fixed AK
    N_H = 64
    headers = [f"G3.2 selected header {i}".encode() for i in range(N_H)]
    salts = [hashlib.sha256(h).digest() for h in headers]
    keys = [A.derive_keys(ak, h) for h in salts]
    kout_all = [k[1] for k in keys]
    kin_all = [k[0] for k in keys]
    d_pair = [hamming(kin_all[i], kin_all[j]) for i in range(N_H) for j in range(i + 1, N_H)]
    d_pair_kout = [hamming(kout_all[i], kout_all[j]) for i in range(N_H) for j in range(i + 1, N_H)]
    d_cross = [hamming(kin_all[i], kout_all[j]) for i in range(N_H) for j in range(N_H)]
    d_lam = [hamming(kin_all[i], A.lam_word(kin_all[j])) for i in range(N_H) for j in range(N_H)]
    d_lam_out = [hamming(kout_all[i], A.lam_word(kout_all[j])) for i in range(N_H) for j in range(N_H)]

    def stats(ds):
        return {"pairs": len(ds), "mean": sum(ds) / len(ds), "min": min(ds), "max": max(ds),
                "expected_random_mean": 256.0}

    special = {
        "K_in_in_Fix_lambda": sum(1 for k in kin_all if A.lam_word(k) == k),
        "K_out_in_Fix_lambda": sum(1 for k in kout_all if A.lam_word(k) == k),
        "K_in_in_Fix_Lambda": sum(1 for k in kin_all if A.lam(k) == k),
        "K_out_in_Fix_Lambda": sum(1 for k in kout_all if A.lam(k) == k),
        "K_out_eq_lambda_K_in": sum(1 for a, b in keys if b == A.lam_word(a)),
        "K_out_eq_K_in": sum(1 for a, b in keys if a == b),
    }
    # does a lambda-twisted key pair land in the 8-dim fixed space?
    twist_fix = sum(1 for a, b in keys if len(set(A.bxor(b, A.lam_word(a)))) == 1)
    special["K_out_xor_lambda_K_in_in_Fix_Lambda"] = twist_fix
    # for same-H, check K_in xor K_out weight
    same_h_xor_weight = [A.bitwt(A.bxor(a, b)) for a, b in keys]
    OUT["multi_salt_selected_headers"] = {
        "fixed_AK": ak.hex(),
        "headers": N_H,
        "distinct_H_full": len(set(salts)),
        "K_in_pairwise_hamming": stats(d_pair),
        "K_out_pairwise_hamming": stats(d_pair_kout),
        "K_in_vs_K_out_hamming": stats(d_cross),
        "K_in_vs_lambda(K_in)_hamming": stats(d_lam),
        "K_out_vs_lambda(K_out)_hamming": stats(d_lam_out),
        "same_header_K_in_xor_K_out_bitweight_mean": sum(same_h_xor_weight) / N_H,
        "special_key_coincidences": special,
    }

    # ---- KAT / random-key special coincidences
    N_K = 2000
    cnt = {"K_in_in_Fix_lambda": 0, "K_out_in_Fix_lambda": 0, "K_out_eq_lambda_K_in": 0,
           "K_in_in_Fix_Lambda": 0, "K_out_in_Fix_Lambda": 0}
    for i in range(N_K):
        a = rnd.randbytes(32)
        h = rnd.randbytes(32)
        ka, kb = A.derive_keys(a, h)
        if A.lam_word(ka) == ka:
            cnt["K_in_in_Fix_lambda"] += 1
        if A.lam_word(kb) == kb:
            cnt["K_out_in_Fix_lambda"] += 1
        if kb == A.lam_word(ka):
            cnt["K_out_eq_lambda_K_in"] += 1
        if A.lam(ka) == ka:
            cnt["K_in_in_Fix_Lambda"] += 1
        if A.lam(kb) == kb:
            cnt["K_out_in_Fix_Lambda"] += 1
    OUT["random_key_special_coincidences"] = {"samples": N_K, "counts": cnt,
                                              "expected_K_in_in_Fix_lambda": N_K / 2 ** 256,
                                              "expected_K_in_in_Fix_Lambda": N_K / 2 ** 504}

    # ---- selected-header keys are not linearly related in an obvious way
    # (rank over GF(2) of {K_in(H_i) xor K_in(H_0)} i=1..63 and check no zero/low-rank)
    diffs = [A.bxor(k, kin_all[0]) for k in kin_all[1:]]
    OUT["multi_salt_linear_independence"] = {
        "diffs": len(diffs),
        "weight_mean": sum(A.bitwt(v) for v in diffs) / len(diffs),
        "gf2_rank_of_differences": A.rank_of(A.bytes_to_int(v) for v in diffs),
        "distinct": len(set(diffs)),
    }
    # full-pair differences (K_in,K_out) also rank
    pdiffs = [A.int_to_bytes(A.bytes_to_int(A.bxor(kin_all[0], a)) |
                             (A.bytes_to_int(A.bxor(kout_all[0], b)) << 512))
              for a, b in list(zip(kin_all, kout_all))[1:]]
    OUT["multi_salt_linear_independence"]["gf2_rank_of_full_pair_differences"] = A.rank_of(
        A.bytes_to_int(v) for v in pdiffs)

    # ---- "known H_full" / brute force accounting
    # Knowing H_full, the only secret input is the 256-bit AK.  One block gives
    # (K_in,K_out) in the image of a deterministic map from 2^256 AKs, so no
    # information-theoretic independence is available; we record the support cap.
    OUT["key_space_accounting"] = {
        "AK_bits": 256,
        "joint_key_support_for_fixed_H": "at most 2^256 pairs (K_in,K_out)",
        "generic_key_search_work_floor": "2^256 evaluations of HKDF (not performed)",
        "comment": ("No preimage/computation shortcut was tested beyond the HKDF arithmetic; "
                    "this is an accounting statement, not an attack."),
    }

    # ---- E_K linear-structure / slide check on a few sample keys
    # E_K(x xor d) = E_K(x) xor e for all x  <=>  P_T(x xor d) = P_T(x) xor e (same d,e).
    # Only natural d candidates; ex02 tested P_T globally, here we confirm for E_K.
    words = [A.apply_byte_perm(A.int_to_bytes(1), A.word_translation(dr, dc)).hex()
             for dr in range(4) for dc in range(4) if (dr, dc) != (0, 0)]
    # use the same natural delta vectors as ex02 (unit-word directions etc.)
    deltas = [A.int_to_bytes(1)] + [A.apply_byte_perm(A.int_to_bytes(1), A.word_translation(dr, dc))
                                    for dr in range(4) for dc in range(4) if (dr, dc) != (0, 0)]
    deltas += [A.RC0, A.RC1, A.bnot(zero), bytes([1]) * 64, bytes([0xA5]) * 64]
    slides = []
    for si in range(5):
        k1, k2 = keys[si]
        hits = []
        probes = [rnd.randbytes(64) for _ in range(6)]
        for idx, delta in enumerate(deltas):
            eps = A.bxor(A.em_enc(k1, k2, delta), A.em_enc(k1, k2, zero))
            if all(A.bxor(A.em_enc(k1, k2, A.bxor(x, delta)), A.em_enc(k1, k2, x)) == eps
                   for x in probes):
                hits.append(idx)
        slides.append({"header_index": si, "delta_candidates": len(deltas), "hits": hits})
    OUT["EM_linear_structure_candidates"] = slides

    OUT["elapsed_s"] = round(time.time() - t0, 3)
    OUT["seed"] = SEED
    print(json.dumps(OUT, indent=1))


if __name__ == "__main__":
    main()
