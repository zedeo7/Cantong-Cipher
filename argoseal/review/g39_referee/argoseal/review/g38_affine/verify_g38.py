# -*- coding: utf-8 -*-
"""Re-check the G3.8 artifacts from their saved points / shard files.

This verifier re-applies h twice to every stored squared-orbit point, rebuilds
the GF(2) rank from scratch, checks the U-basis dimension and the exhaustive
union of shard index ranges, and re-runs affine necessary-condition tests.

The q=-1 affine-reverser check deliberately does NOT import or call the search
predicate.  It uses the equivalent inverse-orbit-relations / forward-candidate
orientation with its own orbit-relation builder, linear residual and worker
loop; the corrected search uses forward relations / inverse candidate images.
It also launches 16 independent worker subprocesses over all 4095 U candidates
plus the 1024 fixed-seed random candidates, so the q=-1 PRP/verification is not
just a sample or a replay of the search function.
"""
import argparse
import json
import random
import subprocess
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


def orbit_relations_local(h, count=3, npoints=540):
    """Independent orbit-relation builder (does not use affine_search)."""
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
    for r in rels:
        z = 0
        for j in range(r.bit_length()):
            if (r >> j) & 1:
                z ^= xs[j + 1]
        assert z == 0
    return rels


def residual_local(a, g, rel):
    """XOR_{i in rel}(g^i(a) xor a) with i=1..bit_length(rel)."""
    y = ref.from_int(a)
    acc = 0
    for i in range(1, rel.bit_length() + 1):
        y = g(y)
        if (rel >> (i - 1)) & 1:
            acc ^= ref.to_int(y)
    if rel.bit_count() & 1:
        acc ^= a
    return acc


def enumerate_from_saved_basis(sr):
    basis = [int.from_bytes(bytes.fromhex(h), "little") for h in sr["meta"]["U_basis_hex"]]
    vals = [0]
    for b in basis:
        vals += [x ^ b for x in vals]
    return [x for x in vals if x != 0]


def make_random_local(n):
    rng = random.Random(38038038)
    return [ref.to_int([rng.randrange(256) for _ in range(64)]) for _ in range(n)]


def qm1_worker(shard, shards, outpath):
    """Full independent q=-1 check: inverse-orbit relations, forward images."""
    sr = json.loads((HERE / "affine_search_results.json").read_text(encoding="utf-8"))
    vals = enumerate_from_saved_basis(sr)
    rnd = make_random_local(int(sr["meta"].get("n_fixed_seed_random", 1024)))
    # Equivalence orientation: A P^{-i} = P^i A, so relations R among the
    # inverse orbit require XOR_{i in R}(P^{+i}(a) xor a)=0.
    rels = orbit_relations_local(ref.ptinv, 3)
    out = {"shard": shard, "shards": shards, "tested_U": 0, "tested_random": 0,
           "survivor_U_indices": [], "survivor_random_indices": []}
    for i, a in enumerate(vals):
        if i % shards != shard:
            continue
        out["tested_U"] += 1
        if all(residual_local(a, ref.pt, r) == 0 for r in rels):
            out["survivor_U_indices"].append(i)
    for i, a in enumerate(rnd):
        if i % shards != shard:
            continue
        out["tested_random"] += 1
        if all(residual_local(a, ref.pt, r) == 0 for r in rels):
            out["survivor_random_indices"].append(i)
    Path(outpath).write_text(json.dumps(out, ensure_ascii=False), encoding="utf-8")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--qm1-worker", type=int, default=-1)
    ap.add_argument("--qm1-shards", type=int, default=16)
    ap.add_argument("--qm1-out", default="")
    ap.add_argument("--skip-independent-qm1", action="store_true")
    args = ap.parse_args()
    if args.qm1_worker >= 0:
        qm1_worker(args.qm1_worker, args.qm1_shards, args.qm1_out)
        return 0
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

    # Full independent q=-1 verification: inverse-orbit relations with forward
    # candidate images, implemented locally and fanned out over 16 subprocesses.
    qm1_result = None
    if not args.skip_independent_qm1:
        qdir = HERE / "_verify_qm1_independent"
        qdir.mkdir(parents=True, exist_ok=True)
        procs = []
        logs = []
        for k in range(args.qm1_shards):
            so = (qdir / ("shard_%02d.json" % k)).resolve()
            lf = open(qdir / ("shard_%02d.log" % k), "w", encoding="utf-8")
            logs.append(lf)
            cmd = [sys.executable, "-u", str(Path(__file__).resolve()),
                   "--qm1-worker", str(k), "--qm1-shards", str(args.qm1_shards),
                   "--qm1-out", str(so)]
            procs.append(subprocess.Popen(cmd, stdout=lf, stderr=subprocess.STDOUT, cwd=str(HERE)))
        for k, p in enumerate(procs):
            rc = p.wait()
            if rc != 0:
                raise RuntimeError("independent qm1 worker %d exited %d" % (k, rc))
        for lf in logs:
            lf.close()
        su, srnd, tu, tr = [], [], 0, 0
        for k in range(args.qm1_shards):
            d = json.loads((qdir / ("shard_%02d.json" % k)).read_text(encoding="utf-8"))
            tu += d["tested_U"]
            tr += d["tested_random"]
            su += d["survivor_U_indices"]
            srnd += d["survivor_random_indices"]
        qm1_result = {"tested_U": tu, "tested_random": tr, "survivor_U_indices": sorted(su),
                      "survivor_random_indices": sorted(srnd),
                      "pass": bool(tu == 4095 and tr == 1024 and not su and not srnd),
                      "predicate": "inverse P_T orbit relations; iterate P_T forward on a; XOR(P_T^{+i}(a) xor a)=0"}
        out["checks"]["independent_qm1_all_candidates"] = qm1_result
        ok = ok and qm1_result["pass"]
        print("independent q=-1 all", {k: v for k, v in qm1_result.items() if k != "predicate"})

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
    # candidate plus the last).  q=1 uses the search predicate; q=-1 uses the
    # local verifier's independent two-orientation predicate, not pass_candidate.
    sample = list(range(0, len(vals), 127)) + [len(vals) - 1]
    asr.init_worker(1)
    bad_q1 = [i for i in sample if asr.pass_candidate(vals[i])]
    Rfw = orbit_relations_local(ref.pt, 3)
    Rinv = orbit_relations_local(ref.ptinv, 3)
    bad_qm1_fw = []
    bad_qm1_inv = []
    orient_agree = []
    for i in sample:
        a = vals[i]
        # Equivalent orientation A: forward relations, inverse candidate images.
        ok_fw = all(residual_local(a, ref.ptinv, r) == 0 for r in Rfw)
        # Equivalent orientation B: inverse relations, forward candidate images.
        ok_inv = all(residual_local(a, ref.pt, r) == 0 for r in Rinv)
        if ok_fw:
            bad_qm1_fw.append(i)
        if ok_inv:
            bad_qm1_inv.append(i)
        orient_agree.append(ok_fw == ok_inv)
    sample_ok = (not bad_q1 and not bad_qm1_fw and not bad_qm1_inv and all(orient_agree))
    out["checks"]["recheck_condition_sample"] = {
        "sample_size": len(sample), "q1_unexpected_survivors": bad_q1,
        "qm1_forward_rel_inverse_images_unexpected": bad_qm1_fw,
        "qm1_inverse_rel_forward_images_unexpected": bad_qm1_inv,
        "qm1_two_orientations_agree_on_sample": all(orient_agree), "pass": sample_ok}
    print("independent q=-1 sample", out["checks"]["recheck_condition_sample"])
    ok = ok and sample_ok

    out["verdict"] = "PASS" if ok else "FAIL"
    out["elapsed_seconds"] = round(time.time() - t0, 3)
    (HERE / "verify_g38_results.json").write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")
    print("VERDICT:", out["verdict"], "elapsed", out["elapsed_seconds"])
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
