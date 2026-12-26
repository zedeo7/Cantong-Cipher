# -*- coding: utf-8 -*-
"""Re-check the G3.8 artifacts from their saved points / shard files.

This verifier re-applies h twice to every stored squared-orbit point, rebuilds
the GF(2) rank from scratch, checks the U-basis dimension and the exhaustive
union of shard index ranges, and re-runs a fixed sample of the affine
necessary-condition test.  It prints PASS/FAIL and exits nonzero on failure.
"""
import json
import sys
import time
from pathlib import Path

import t64_affine_ref as ref
import affine_search as asr
import linear_reverser_zero_check as lz

HERE = Path(__file__).resolve().parent


def rank(vs):
    piv = {}
    for v in vs:
        while v:
            b = v.bit_length() - 1
            if b in piv:
                v ^= piv[b]
            else:
                piv[b] = v
                break
    return len(piv)


def main():
    t0 = time.time()
    out = {"selftest": ref.selftest(), "checks": {}}
    ok = out["selftest"]["ok"]

    cert = json.loads((HERE / "orbit_hyperplane_results.json").read_text(encoding="utf-8"))
    funcs = {"C20c": ref.c20c, "P_T": ref.pt}
    for name, f in funcs.items():
        rec = cert["certificates"][name]
        pts = [int.from_bytes(bytes.fromhex(s), "little") for s in rec["orbit_hex"]]
        edges = pts[0] == 0
        for i in range(len(pts) - 1):
            got = ref.to_int(f(f(ref.from_int(pts[i]))))
            if got != pts[i + 1]:
                edges = False
                break
        r = rank(pts)
        check = {"points": len(pts), "edges_ok_h_squared": edges, "rank_fresh": r,
                 "pass": bool(edges and r == 512 and pts[0] == 0)}
        out["checks"][name + "_h2_orbit"] = check
        ok = ok and check["pass"]
        print(name, "h^2 orbit", check)

    sr = json.loads((HERE / "affine_search_results.json").read_text(encoding="utf-8"))
    ub = asr.build_u()
    ub_rank = rank([ref.to_int(v) for v in ub])
    vals = [x for x in asr.enumerate_span(ub) if x != 0]
    check_u = {"dimension": len(ub), "rank": ub_rank, "n_nonzero": len(vals),
               "pass": len(ub) == ub_rank == 12 and len(vals) == 4095}
    out["checks"]["U_basis"] = check_u
    ok = ok and check_u["pass"]
    print("U", check_u)

    # a=0 linear reverser certificate: forward-orbit basis images must be
    # independent if an invertible L intertwines h with h^{-1}; they are not.
    fw = lz.orbit(ref.pt, 530)
    iv = lz.orbit(ref.ptinv, 530)
    rf, depf, bf = lz.rank_and_first_dependence(fw)
    ri, depi, bi = lz.rank_and_first_dependence(iv)
    rimg = lz.rank_ints([iv[i] for i in bf])
    check_zero = {"forward_rank": rf, "forward_first_dependence": depf,
                  "inverse_rank": ri, "inverse_first_dependence": depi,
                  "images_of_forward_basis_rank": rimg,
                  "pass": bool(rf == ri == 512 and rimg < 512)}
    out["checks"]["zero_translation_linear_reverser"] = check_zero
    ok = ok and check_zero["pass"]
    print("a=0 linear reverser", check_zero)

    # Union of all worker index ranges must be exactly 0..4094 (each once).
    seen = {"q1": [], "qm1": []}
    for p in sorted((HERE / "_shards_full").glob("shard_*.json")):
        d = json.loads(p.read_text(encoding="utf-8"))
        for key in seen:
            seen[key] += d[key]["candidate_indices"]
    for key in seen:
        check = {"count": len(seen[key]), "exact_0_to_4094": sorted(seen[key]) == list(range(4095)),
                 "pass": sorted(seen[key]) == list(range(4095))}
        out["checks"][key + "_shard_union"] = check
        ok = ok and check["pass"]
        print(key, "shard union", check)

    # Re-run the actual nonlinear condition on a fixed sample (every 127th
    # candidate plus the last) for q=1 and q=-1.
    sample = list(range(0, len(vals), 127)) + [len(vals) - 1]
    sample_ok = True
    for q in (1, -1):
        asr.init_worker(q)
        bad = [i for i in sample if asr.pass_candidate(vals[i])]
        sample_ok = sample_ok and not bad
        print("recheck q", q, "sample", len(sample), "unexpected_survivors", bad)
    out["checks"]["recheck_condition_sample"] = {"sample_size": len(sample), "pass": sample_ok}
    ok = ok and sample_ok

    out["verdict"] = "PASS" if ok else "FAIL"
    out["elapsed_seconds"] = round(time.time() - t0, 3)
    (HERE / "verify_g38_results.json").write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")
    print("VERDICT:", out["verdict"], "elapsed", out["elapsed_seconds"])
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
