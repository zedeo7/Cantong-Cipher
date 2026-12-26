# -*- coding: utf-8 -*-
"""Independent re-check of the G3.9 finite involution candidate search.

Does not import g39_involution_search.  It re-implements the N powers and
the two x=0 necessary conditions for every one of the 8160 linear parts and
the 32640+32640 translation pairs, using a different arrangement:
    q=1 : (L(P0)+a) == P(a)
    q=-1: (L(P0)+a) == P^{-1}(a).
It also checks saved counts and runs the 4-vector KAT in g38_affine.
"""
import json
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
G38 = HERE.parent / "g38_affine"
sys.path.insert(0, str(G38))
import t64_affine_ref as ref

MUL = ref.MULTAB


def scale(c, x):
    return [MUL[c][b] for b in x]


def N(x):
    return [u ^ v for u, v in zip(ref.Lam(x), x)]


def powers(v):
    out = [list(v)]
    for _ in range(63):
        out.append(N(out[-1]))
    return out


def main():
    t0 = time.time()
    sr = json.loads((HERE / "g39_involution_results.json").read_text(encoding="utf-8"))
    p0 = ref.pt([0] * 64)
    p0i = ref.to_int(p0)
    g0 = ref.c20c([0] * 64)
    B = [ref.RC0, ref.RC1, g0, p0]
    P0 = powers(p0)
    BP = [powers(b) for b in B]
    cache = {}

    def D(a_int):
        d = cache.get(a_int)
        if d is None:
            v = ref.from_int(a_int)
            d = (ref.to_int(ref.pt(v)), ref.to_int(ref.ptinv(v)))
            cache[a_int] = d
        return d

    cnt = {"fixed_q1": 0, "fixed_qm1": 0, "cob_q1": 0, "cob_qm1": 0,
           "cob_zero_a": 0, "L": 0}
    surv = {"fixed_q1": [], "fixed_qm1": [], "cob_q1": [], "cob_qm1": []}
    for k in range(32, 64):
        nk0 = P0[k]
        for c in range(1, 256):
            cnt["L"] += 1
            Lp0 = p0i ^ ref.to_int(scale(c, nk0))
            for bi, a in enumerate(B):
                ai = ref.to_int(a)
                pa, pia = D(ai)
                cnt["fixed_q1"] += 1
                cnt["fixed_qm1"] += 1
                if (Lp0 ^ ai) == pa:
                    surv["fixed_q1"].append((k, c, bi))
                if (Lp0 ^ ai) == pia:
                    surv["fixed_qm1"].append((k, c, bi))
                av = scale(c, BP[bi][k])
                ai2 = ref.to_int(av)
                if ai2 == 0:
                    cnt["cob_zero_a"] += 1
                    continue
                pa2, pia2 = D(ai2)
                cnt["cob_q1"] += 1
                cnt["cob_qm1"] += 1
                if (Lp0 ^ ai2) == pa2:
                    surv["cob_q1"].append((k, c, bi))
                if (Lp0 ^ ai2) == pia2:
                    surv["cob_qm1"].append((k, c, bi))

    stored = sr["counts"]
    checks = {
        "KAT_ok": bool(ref.selftest()["ok"]),
        "L_count_8160": cnt["L"] == 8160,
        "fixed_q1_32640": cnt["fixed_q1"] == 32640 == stored["fixed_tests_q1"],
        "fixed_qm1_32640": cnt["fixed_qm1"] == 32640 == stored["fixed_tests_qm1"],
        "cob_q1_32640": cnt["cob_q1"] == 32640 == stored["coboundary_tests_q1"],
        "cob_qm1_32640": cnt["cob_qm1"] == 32640 == stored["coboundary_tests_qm1"],
        "no_survivors": all(len(v) == 0 for v in surv.values())
        and not sr["q1_centralizer"]["fixed_x0_survivors"]
        and not sr["q1_centralizer"]["coboundary_x0_survivors"]
        and not sr["qm1_reverser"]["fixed_x0_survivors"]
        and not sr["qm1_reverser"]["coboundary_x0_survivors"],
        "unique_a_count_matches": len(cache) == stored["unique_a_evaluated"],
    }
    out = {
        "meta": {"script": "review/g39_affine/verify_g39.py",
                 "started_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())},
        "recomputed_counts": cnt,
        "stored_counts": stored,
        "recomputed_survivors": {k: [list(x) for x in v] for k, v in surv.items()},
        "checks": checks,
        "pass": all(checks.values()),
        "elapsed_seconds": round(time.time() - t0, 3),
    }
    (HERE / "verify_g39_results.json").write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({"checks": checks, "recomputed_counts": cnt,
                      "unique_a": len(cache), "elapsed": out["elapsed_seconds"]}, indent=2))
    print("VERDICT", "PASS" if out["pass"] else "FAIL")


if __name__ == "__main__":
    main()
