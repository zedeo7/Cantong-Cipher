#!/usr/bin/env python3
"""G3.2 attack work, exercise 2: two-sided affine covariance and its defects.

Tests, from the independently written model:
 - g(x)=C20c: g(lambda x xor d) = lambda g(x) xor e with d=(I+lambda)RC0,
   e=(I+lambda)RC1  (re-derived here, not copied)
 - does the same (d,e) extend to P_T = g Lambda g ?  (it should not)
 - the defect P_T(lambda x xor d) xor lambda P_T(x): does it lie in a small
   affine subspace / low-weight set / constant-block subspace?
 - exhaustive-over-a-candidate-family search for two-sided affine covariants
   P_T(A x xor d) = B P_T(x) xor e with A,B in natural word/grid maps and d in
   a natural candidate list (binary covariance search, NOT a full classification)
 - conjugation route: lambda' = Lambda lambda Lambda^-1, and the derivative of
   g with respect to it, to see if the g covariance transports through Lambda
 - linear structures delta -> P_T(x xor delta) xor P_T(x) constant?
 - does P_T commute with the g-conjugates / Lambda-conjugates of lambda?

JSON to stdout.  Run from the argoseal root.
"""
from __future__ import annotations

import json
import random
import sys
import time

sys.path.insert(0, "review/g3/attack")
import attack_model as A  # noqa: E402

SEED = 0x47332D5354525543
OUT = {}


def xor_many(*xs):
    return A.bxor(xs[0], xs[1]) if len(xs) == 2 else xor_many(A.bxor(xs[0], xs[1]), *xs[2:])


def main():
    t0 = time.time()
    rnd = random.Random(SEED)

    lam = A.lam_word
    g = A.c20c
    ginv = A.c20c_inv
    P = A.p_t
    Pinv = A.p_t_inv
    zero = bytes(64)

    d = A.bxor(A.RC0, lam(A.RC0))
    e = A.bxor(A.RC1, lam(A.RC1))
    OUT["covariance_g"] = {"d_hex": d.hex(), "e_hex": e.hex(), "d_eq_e": d == e,
                           "d_nonzero": d != zero, "e_nonzero": e != zero}

    xs = [zero] + [rnd.randbytes(64) for _ in range(64)]
    ok_g = sum(1 for x in xs if g(xor_many(lam(x), d)) == xor_many(lam(g(x)), e))
    OUT["covariance_g"]["probes"] = len(xs)
    OUT["covariance_g"]["passes"] = ok_g
    # Note: the two-sided pair (d,e) always exists.  A SAME-map covariance
    # g(lambda x xor c)=lambda g(x) xor c (one c on both sides) needs c=d=e,
    # which would require d==e; here d!=e so no such single-c map exists.
    OUT["covariance_g"]["same_c_on_both_sides_exists"] = (d == e)
    # same d,e for P_T
    ok_p_same = sum(1 for x in xs if P(xor_many(lam(x), d)) == xor_many(lam(P(x)), e))
    OUT["same_d_e_on_P_T"] = {"probes": len(xs), "passes": ok_p_same,
                              "first_fail_x0": P(d).hex() != xor_many(lam(P(zero)), e).hex()}
    # reading d,e as (I+lambda)RCi in / not in Fix(Lambda)
    OUT["d_e_fixed_by_Lambda"] = {"d": A.lam(d) == d, "e": A.lam(e) == e}

    # ---- defect D(x) = P_T(lam x xor d) xor lam P_T(x)
    N = 600
    ds = [rnd.randbytes(64) if i else d for i in range(N)]
    defs = []
    for i in range(N):
        x = ds[i]
        defs.append(A.bxor(P(xor_many(lam(x), d)), lam(P(x))))
    weights = [A.bitwt(v) for v in defs]
    mean = sum(weights) / N
    var = sum((w - mean) ** 2 for w in weights) / N
    span = A.rank_of(A.bytes_to_int(v) for v in defs)  # includes D(x) itself
    # affine span dimension of the defects: rank of D(x) xor D(x0)
    span_aff = A.rank_of(A.bytes_to_int(A.bxor(v, defs[0])) for v in defs)
    const = sum(1 for v in defs if len(set(v)) == 1)
    OUT["defect_same_d_e_P_T"] = {
        "samples": N,
        "defect_bitweight_mean": mean,
        "random_reference_mean": 256.0,
        "defect_bitweight_std_pop": var ** 0.5,
        "random_reference_std": (512 * 0.25) ** 0.5,
        "defect_bitweight_min": min(weights),
        "defect_bitweight_max": max(weights),
        "z_of_mean": (mean - 256.0) / (11.313708498984761 / N ** 0.5),
        "rank_span_of_defects": span,
        "rank_affine_span_of_defects_Dx_xor_D0": span_aff,
        "defects_equal_to_D0": sum(1 for v in defs if v == defs[0]),
        "constant_block_defects": const,
    }

    # ---- candidate two-sided affine covariants P(A x xor dd) = B P(x) xor ee
    def permfn(perm):
        return lambda x, _p=perm: A.apply_byte_perm(x, _p)

    words = [permfn(A.word_translation(dr, dc)) for dr in range(4) for dc in range(4)
             if (dr, dc) != (0, 0)]
    lam_const = lambda x: lam(x)
    # linear conjugates
    def lin_conj(T, S, Sinv):
        return lambda x: S(T(Sinv(x)))

    sig_p = [(5 * n + 17) % 64 for n in range(64)]
    sig_perm = [0] * 64
    for n in range(64):
        sig_perm[n] = (5 * n + 17) % 64
    sig_inv_perm = [0] * 64
    for n in range(64):
        sig_inv_perm[sig_perm[n]] = n

    def conj_bytes(perm, Tfn):
        # S T S^-1 ; S(x) = apply perm, S^-1 = apply inverse perm
        return lambda x: A.apply_byte_perm(Tfn(A.apply_byte_perm(x, sig_inv_perm)), sig_perm)

    lamT = A.linear_map_matrix(A.lam)
    # Lambda^-1 as function already in A
    lam_conj = lambda Tfn: (lambda x: A.lam(Tfn(A.lam_inv(x))))

    base = [("T" + str(k), fn) for k, fn in enumerate(words)]
    base.append(("lam", lam))
    d_cands = [zero, A.RC0, A.RC1, d, e, A.bxor(A.RC0, A.RC1), A.bxor(d, e),
               A.bnot(zero), bytes([1]) * 64, bytes([0xA5]) * 64]
    rnd_small = [rnd.randbytes(64) for _ in range(3)]

    def find_cov(fnP, Aset, Bset, pairs_filter=None):
        hits = []
        for an, Af in Aset:
            for bn, Bf in Bset:
                if pairs_filter and not pairs_filter(an, bn):
                    continue
                for k, dd in enumerate(d_cands):
                    ee = A.bxor(fnP(dd), Bf(fnP(zero)))  # forced by x=0
                    ok = True
                    for x in rnd_small:
                        lhs = fnP(A.bxor(Af(x), dd))
                        rhs = A.bxor(Bf(fnP(x)), ee)
                        if lhs != rhs:
                            ok = False
                            break
                    if ok:
                        hits.append({"A": an, "B": bn, "d_index": k, "d_hex": dd.hex(),
                                     "e_hex": ee.hex()})
        return hits

    # sanity: the same search with C20c must recover the known (lam, lam, d-index)
    hits_g = find_cov(g, base, base)
    OUT["search_positive_control_C20c"] = {"hits": hits_g, "hit_count": len(hits_g)}
    hits_p = find_cov(P, base, base)
    OUT["search_P_T_base_translations"] = {"hits": hits_p, "hit_count": len(hits_p),
                                           "pairs": len(base) ** 2, "d_candidates": len(d_cands)}

    # extended set: sigma-, Lambda- and g-conjugates of word translations + lambda + I
    ident = lambda x: x
    ext = list(base)
    for k, fn in enumerate(words):
        ext.append((f"sigT{k}", conj_bytes(sig_perm, fn)))
        ext.append((f"LamT{k}", lam_conj(fn)))
        ext.append((f"gTg^-1_{k}", lambda x, Tfn=fn: ginv(Tfn(g(x)))))
    ext.append(("I", ident))

    def filt(an, bn):
        return an in ("lam", "I") or bn in ("lam", "I") or an.startswith("Lam") or bn.startswith("Lam")

    hits_p_ext = find_cov(P, ext, ext, filt)
    hits_p_ext_nontriv = [h for h in hits_p_ext
                          if not (h["A"] == "I" and h["B"] == "I" and h["d_index"] == 0)]
    OUT["search_P_T_extended_conjugates"] = {
        "hits": hits_p_ext, "hit_count": len(hits_p_ext),
        "nontrivial_hits_excluding_identity": hits_p_ext_nontriv,
        "nontrivial_hit_count": len(hits_p_ext_nontriv),
        "candidate_maps": len(ext),
        "pairs_tested": sum(1 for an, _ in ext for bn, _ in ext if filt(an, bn)),
        "d_candidates": len(d_cands),
        "note": "filter keeps pairs where either side is identity/lambda or a Lambda-conjugate",
    }
    hits_g_ext = find_cov(g, [("lam", lam), ("Lamlam", lam_conj(lam))], ext, None)
    OUT["search_C20c_with_Lambda_conjugated_linear_part"] = {
        "hits": hits_g_ext, "hit_count": len(hits_g_ext)}

    # ---- conjugation route through Lambda
    lam2 = lam_conj(lam)  # Lambda lambda Lambda^-1 (linear)
    rows_l2 = A.linear_map_matrix(lam2)
    rk_l2 = A.rank_of([rows_l2[i] ^ (1 << i) for i in range(512)])
    d2 = A.lam(e)
    probes = [zero] + [rnd.randbytes(64) for _ in range(32)]
    # is g covariant with linear part lam2 and this forced translation?
    e2_from_0 = A.bxor(g(d2), lam2(g(zero)))
    ok_g2 = sum(1 for x in probes if g(A.bxor(lam2(x), d2)) == A.bxor(lam2(g(x)), e2_from_0))
    e2p_from_0 = A.bxor(P(d2), lam2(P(zero)))
    ok_p2 = sum(1 for x in probes if P(A.bxor(lam2(x), d2)) == A.bxor(lam2(P(x)), e2p_from_0))
    OUT["lambda_prime_Lambda_lambda_Lambda_inv"] = {
        "rank_I_plus_lambda_prime": rk_l2,
        "d_prime_is_Lambda(e)_hex": d2.hex(),
        "g_covariant_probes": len(probes), "g_passes": ok_g2,
        "P_T_covariant_probes": len(probes), "P_T_passes": ok_p2,
    }
    # also the other order Lambda^-1 lambda Lambda
    lam3 = lambda x: A.lam_inv(lam(A.lam(x)))
    rows_l3 = A.linear_map_matrix(lam3)
    rk_l3 = A.rank_of([rows_l3[i] ^ (1 << i) for i in range(512)])
    d3 = A.lam_inv(e)
    e3_from_0 = A.bxor(g(d3), lam3(g(zero)))
    ok_g3 = sum(1 for x in probes if g(A.bxor(lam3(x), d3)) == A.bxor(lam3(g(x)), e3_from_0))
    e3p_from_0 = A.bxor(P(d3), lam3(P(zero)))
    ok_p3 = sum(1 for x in probes if P(A.bxor(lam3(x), d3)) == A.bxor(lam3(P(x)), e3p_from_0))
    OUT["lambda_prime_Lambda_inv_lambda_Lambda"] = {
        "rank_I_plus_lambda_prime": rk_l3,
        "d_prime_is_Lambda_inv(e)_hex": d3.hex(),
        "g_covariant_probes": len(probes), "g_passes": ok_g3,
        "P_T_covariant_probes": len(probes), "P_T_passes": ok_p3,
    }

    # ---- linear structures: P_T(x xor delta) xor P_T(x) constant ?
    # difference directions delta (all are 64-byte vectors)
    e0v = A.int_to_bytes(1)
    deltas = [(f"T{k}(e0)", f(e0v)) for k, f in enumerate(words)]
    deltas += [("e0", e0v), ("RC0", A.RC0), ("RC1", A.RC1), ("d", d), ("e", e),
               ("RC0^RC1", A.bxor(A.RC0, A.RC1)), ("FF", A.bnot(zero)),
               ("ones", bytes([1]) * 64), ("a5", bytes([0xA5]) * 64)]
    deltas += [(f"const{c}", bytes([c]) * 64) for c in (2, 3, 7, 0x13, 0x80, 0xFE)]
    # sigma-, Lambda- and g-conjugated translation directions using e0
    for k, fn in enumerate(words[:6]):
        deltas.append((f"sigT{k}(e0)", conj_bytes(sig_perm, fn)(e0v)))
        deltas.append((f"LamT{k}(e0)", lam_conj(fn)(e0v)))
        deltas.append((f"gTg^-1_{k}(e0)", ginv(fn(g(e0v)))))
    ls = {"P_T": [], "C20c": [], "tested": len(deltas)}
    for name, delta in deltas:
        val_p = A.bxor(P(A.bxor(zero, delta)), P(zero))
        val_g = A.bxor(g(A.bxor(zero, delta)), g(zero))
        if all(A.bxor(P(A.bxor(x, delta)), P(x)) == val_p for x in rnd_small):
            ls["P_T"].append(name)
        if all(A.bxor(g(A.bxor(x, delta)), g(x)) == val_g for x in rnd_small):
            ls["C20c"].append(name)
    OUT["linear_structures_delta"] = ls

    # ---- commutation with conjugates of lambda
    def commutes(fnP, L, Lname, n=8):
        xs = [rnd.randbytes(64) for _ in range(n)]
        return {"name": Lname, "passes": sum(1 for x in xs if fnP(L(x)) == L(fnP(x))), "tests": n}

    cons = [
        ("g lam g^-1", lambda x: g(lam(ginv(x)))),
        ("g^-1 lam g", lambda x: ginv(lam(g(x)))),
        ("Lambda lam Lambda^-1", lam2),
        ("Lambda^-1 lam Lambda", lam3),
        ("sigma lam sigma^-1", conj_bytes(sig_perm, lam)),
    ]
    OUT["commutation_P_T_with_lambda_conjugates"] = [commutes(P, L, n) for n, L in cons]
    OUT["commutation_C20c_with_lambda_conjugates"] = [commutes(g, L, n) for n, L in cons]
    OUT["commutation_Lambda_with_lambda_conjugates"] = [commutes(A.lam, L, n) for n, L in cons]

    OUT["elapsed_s"] = round(time.time() - t0, 3)
    OUT["seed"] = SEED
    print(json.dumps(OUT, indent=1))


if __name__ == "__main__":
    main()
