# -*- coding: utf-8 -*-
"""G3.9 P2 bounded affine-involution search around P_T.

Finite candidate linear parts (all F2-linear, all involutions):
    N = Lambda + I,   N^64 = 0      (G3.4 Jordan certificate)
    L_{k,c} = I + c N^k,  k=32..63, c in GF(2^8)^*
Since (c N^k)^2 = c^2 N^{2k} = 0 for k>=32, L_{k,c}^2=I and L_{k,c} is
invertible (inverse equals itself).  Also N is GF(2^8)-linear, so each
L_{k,c} is a structured GF(2)-linear involution in C_lin(Lambda).  There
are 32*255=8160 such L.

Two small translation classes:
 A. fixed natural translations a in B={RC0, RC1, C20c(0), P_T(0)}.
 B. affine involutions conjugate to L by a translation in B:
       A = tau_b o L o tau_b,  a=(L+I)b=c N^k b.
    These have A^2=I in addition to L^2=I.

For each pair (L,a), x=0 gives the exact necessary condition
  q=1 : L(P_T(0)) = P_T(a) + a,
  q=-1: L(P_T(0)) = P_T^{-1}(a) + a.
A failure is a rigorous finite-class refutation.  Survivors are additionally
checked against the first three G3.8 forward-orbit relations and, if any
remain, sampled randomized commutation tests.  Passing necessary tests is
never reported as a proof of a global affine symmetry.
"""
import json
import random
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
G38 = HERE.parent / "g38_affine"
sys.path.insert(0, str(G38))
import t64_affine_ref as ref

OUT = HERE / "g39_involution_results.json"
MUL = ref.MULTAB


def scale(c, x):
    """Multiply each byte of x by c in GF(2^8)."""
    row = MUL[c]
    return [row[b] for b in x]


def apply_N(x):
    return ref.xor(ref.Lam(x), x)


def N_powers(v):
    """Return N^k(v) for k=0..63."""
    out = [list(v)]
    for _ in range(63):
        out.append(apply_N(out[-1]))
    return out


def apply_L(x, k, c):
    """L_{k,c}(x) = x + c N^k x (iterate N directly for this check)."""
    z = list(x)
    for _ in range(k):
        z = apply_N(z)
    return ref.xor(x, scale(c, z))


def forward_relations(h, count=3, npoints=540):
    xs = []
    x = [0] * 64
    for _ in range(npoints):
        xs.append(ref.to_int(x))
        x = h(x)
    piv = {}
    rels = []
    for i in range(1, len(xs)):
        v = xs[i]
        coeff = 1 << (i - 1)
        while v:
            p = v.bit_length() - 1
            if p in piv:
                pv, pc = piv[p]
                v ^= pv
                coeff ^= pc
            else:
                piv[p] = (v, coeff)
                break
        if v == 0:
            rels.append(coeff)
            if len(rels) >= count:
                break
    return rels


def orbit_residual(a, g, rel):
    """XOR_{i in rel}(g^i(a)+a); g is P_T or P_T^{-1}."""
    y = ref.from_int(a)
    acc = 0
    for i in range(1, rel.bit_length() + 1):
        y = g(y)
        if (rel >> (i - 1)) & 1:
            acc ^= ref.to_int(y)
    if rel.bit_count() & 1:
        acc ^= a
    return acc


def main():
    t0 = time.time()
    run = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    p0 = ref.pt([0] * 64)
    g0 = ref.c20c([0] * 64)
    p0i = ref.to_int(p0)
    fixed_translations = [ref.RC0, ref.RC1, g0, p0]
    names = ["RC0", "RC1", "C20c(0)", "P_T(0)"]

    # Precompute N^k for P_T(0) and for the four translation seeds.
    p0_pows = N_powers(p0)
    b_pows = [N_powers(b) for b in fixed_translations]

    # Some small exact checks of the algebra used to claim L^2=I.
    rng0 = random.Random(3902)
    sanity = []
    for k in (32, 47, 63):
        for c in (1, 2, 85, 255):
            for t in range(3):
                x = [rng0.randrange(256) for _ in range(64)]
                ok = apply_L(apply_L(x, k, c), k, c) == x
                sanity.append(ok)
    sanity_ok = all(sanity)

    # Cache D+(a)=P_T(a)+a and D-(a)=P_T^{-1}(a)+a.
    cache = {}

    def get_D(a_int):
        d = cache.get(a_int)
        if d is None:
            v = ref.from_int(a_int)
            pa = ref.to_int(ref.pt(v))
            pia = ref.to_int(ref.ptinv(v))
            d = (pa ^ a_int, pia ^ a_int)
            cache[a_int] = d
        return d

    # fixed translations: D values do not depend on (k,c)
    fixed_plus = []
    fixed_minus = []
    for a in fixed_translations:
        ai = ref.to_int(a)
        dp, dm = get_D(ai)
        fixed_plus.append(dp)
        fixed_minus.append(dm)

    q1_fixed_surv = []
    qm1_fixed_surv = []
    q1_cob_surv = []
    qm1_cob_surv = []
    counts = {
        "L_candidates": 0,
        "fixed_tests_q1": 0, "fixed_tests_qm1": 0,
        "coboundary_generated": 0, "coboundary_zero_a_skipped": 0,
        "coboundary_tests_q1": 0, "coboundary_tests_qm1": 0,
        "unique_a_evaluated": 0,
    }
    K_VALUES = list(range(32, 64))
    C_VALUES = list(range(1, 256))

    for k in K_VALUES:
        nk_p0 = p0_pows[k]
        for c in C_VALUES:
            counts["L_candidates"] += 1
            lp0 = p0i ^ ref.to_int(scale(c, nk_p0))
            # A: fixed natural translations
            for bi, a in enumerate(fixed_translations):
                counts["fixed_tests_q1"] += 1
                counts["fixed_tests_qm1"] += 1
                if lp0 == fixed_plus[bi]:
                    q1_fixed_surv.append({"k": k, "c": c, "b_index": bi,
                                          "b_name": names[bi], "a_hex": ref.hexvec(a)})
                if lp0 == fixed_minus[bi]:
                    qm1_fixed_surv.append({"k": k, "c": c, "b_index": bi,
                                           "b_name": names[bi], "a_hex": ref.hexvec(a)})
            # B: A = tau_b L tau_b, so a = L(b)+b = c N^k b.
            for bi, b in enumerate(fixed_translations):
                counts["coboundary_generated"] += 1
                av = scale(c, b_pows[bi][k])
                ai = ref.to_int(av)
                if ai == 0:
                    counts["coboundary_zero_a_skipped"] += 1
                    continue
                dp, dm = get_D(ai)
                counts["coboundary_tests_q1"] += 1
                counts["coboundary_tests_qm1"] += 1
                rec = {"k": k, "c": c, "b_index": bi, "b_name": names[bi],
                       "a_hex": ref.hexvec(av)}
                if lp0 == dp:
                    q1_cob_surv.append(dict(rec))
                if lp0 == dm:
                    qm1_cob_surv.append(dict(rec))
    counts["unique_a_evaluated"] = len(cache)

    # For any x=0 survivor, apply the G3.8 forward-orbit necessary relations.
    # q=1: iterate P_T forward on a; q=-1: iterate P_T^{-1} on a.
    R = forward_relations(ref.pt, 3)

    def refine(survivors, q):
        out = []
        for rec in survivors:
            a = int(rec["a_hex"], 16)
            g = ref.pt if q == 1 else ref.ptinv
            if all(orbit_residual(a, g, r) == 0 for r in R):
                out.append(rec)
        return out

    q1_refined = refine(q1_fixed_surv + q1_cob_surv, 1)
    qm1_refined = refine(qm1_fixed_surv + qm1_cob_surv, -1)

    # If anything survives, test actual affine commutation on random points.
    # (This is only reached if the exact finite refutation tests above failed.)
    rng = random.Random(39039)
    random_tests = {}
    for label, q, survivors in [("q1", 1, q1_refined), ("qm1", -1, qm1_refined)]:
        rows = []
        for rec in survivors:
            k, c = rec["k"], rec["c"]
            a = ref.from_int(int(rec["a_hex"], 16))
            okc = 0
            bad = 0
            for _ in range(200):
                x = [rng.randrange(256) for _ in range(64)]
                A_x = ref.xor(apply_L(x, k, c), a)
                lhs = ref.xor(apply_L(ref.pt(x), k, c), a)  # A(P(x))
                rhs = (ref.pt(A_x) if q == 1 else ref.ptinv(A_x))
                if lhs == rhs:
                    okc += 1
                else:
                    bad += 1
            rows.append({"record": rec, "random_ok": okc, "random_bad": bad})
        random_tests[label] = rows

    out = {
        "meta": {
            "script": "review/g39_affine/g39_involution_search.py",
            "started_utc": run,
            "python": sys.version,
            "imported_reference": "review/g38_affine/t64_affine_ref.py",
            "source_sha256": {
                "review/g38_affine/t64_affine_ref.py": ref.file_sha256(G38 / "t64_affine_ref.py"),
                "t64_2.go": ref.file_sha256(ref.ROOT / "t64_2.go"),
            },
        },
        "candidate_class": {
            "N": "Lambda + I; N^64=0 (G3.4)",
            "L": "I + c N^k, k=32..63, c in GF(2^8)^*",
            "L_count": len(K_VALUES) * len(C_VALUES),
            "L_square_eq_I_reason": "(c N^k)^2=c^2 N^{2k}=0 for k>=32",
            "B_fixed_translations": names,
            "B_hex": [ref.hexvec(b) for b in fixed_translations],
            "class_A": "a in B, L in L-family (L^2=I; A need not be an involution)",
            "class_B": "A=tau_b o L o tau_b for b in B, so a=(L+I)b and A^2=I",
        },
        "selfcheck_L_squared_equals_I_on_samples": sanity_ok,
        "counts": counts,
        "q1_centralizer": {
            "fixed_x0_survivors": q1_fixed_surv,
            "coboundary_x0_survivors": q1_cob_surv,
            "after_first_3_forward_orbit_relations": q1_refined,
            "random_tests": random_tests["q1"],
        },
        "qm1_reverser": {
            "fixed_x0_survivors": qm1_fixed_surv,
            "coboundary_x0_survivors": qm1_cob_surv,
            "after_first_3_forward_orbit_relations": qm1_refined,
            "random_tests": random_tests["qm1"],
        },
        "elapsed_seconds": round(time.time() - t0, 3),
    }
    OUT.write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({k: out[k] for k in ("selfcheck_L_squared_equals_I_on_samples", "counts", "elapsed_seconds")},
                     ensure_ascii=False, indent=2))
    for key in ("q1_centralizer", "qm1_reverser"):
        print(key, "x0 fixed/cob",
              len(out[key]["fixed_x0_survivors"]), len(out[key]["coboundary_x0_survivors"]),
              "refined", len(out[key]["after_first_3_forward_orbit_relations"]),
              "random rows", len(out[key]["random_tests"]))
    print("wrote", OUT)


if __name__ == "__main__":
    main()
