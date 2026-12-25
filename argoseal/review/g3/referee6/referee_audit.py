#!/usr/bin/env python3
"""G3.6 referee's independent arithmetic audit.

Only reads other lines' artifacts.  Writes only under review/g3/referee6/.
No solver proof log is trusted here: this file independently rebuilds Lambda
from SPEC-A2 5.1, checks the even-code columns, recomputes all P3 support
rank/minimum-weight conditions, and replays the 304-variable Benders master.
"""
from __future__ import annotations

import hashlib
import json
import os
import random
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
G3 = HERE.parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(G3 / "_pydeps"))

M = ((2, 3, 1, 1), (1, 2, 3, 1), (1, 1, 2, 3), (3, 1, 1, 2))


def gmul(a, b):
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        a <<= 1
        if a & 0x100:
            a ^= 0x11B
        b >>= 1
    return p & 0xFF


GM = [[gmul(a, b) for b in range(256)] for a in range(256)]
BOX = [[(4 * r + c) for r in range(4)] for c in range(4)]


def bidx(mode, line, n):
    if mode == 0:
        return 16 * n + 4 * (line >> 2) + (line & 3)
    if mode == 1:
        return 16 * (line >> 2) + 4 * n + (line & 3)
    return 16 * (line >> 2) + 4 * (line & 3) + n


def lam_bytes(v):
    out = list(v)
    for mode in range(3):
        src_layer = out
        nxt = list(src_layer)
        for q in range(16):
            src = [src_layer[bidx(mode, q, n)] for n in range(4)]
            for r in range(4):
                acc = 0
                for c in range(4):
                    acc ^= GM[M[r][c]][src[c]]
                nxt[bidx(mode, q, r)] = acc
        out = nxt
    sig = [0] * 64
    for n, val in enumerate(out):
        sig[(5 * n + 17) & 63] = val
    return sig


def main():
    t0 = time.time()
    report = {}
    # ---------- independent Lambda ----------
    cols = []
    for byte in range(64):
        for bit in range(8):
            v = [0] * 64
            v[byte] = 1 << bit
            cols.append(int.from_bytes(bytes(lam_bytes(v)), "little"))
    saved = json.loads((G3 / "bit" / "bit_matrix_columns.json").read_text(encoding="utf-8"))
    saved_cols = [int(x, 16) for x in saved["cols"]]
    wts = [c.bit_count() for c in cols]
    cx = Counter(wts)
    # generator rows in F2^1024: (e_i, Lambda e_i)
    gen = [(1 << i) | (cols[i] << 512) for i in range(512)]
    gm = 0
    for i in range(512):
        for j in range(i + 1, 512):
            gm += (gen[i] & gen[j]).bit_count() & 1
    # rank of Lambda columns
    piv = {}
    for c in cols:
        r = c
        while r:
            p = r.bit_length() - 1
            if p in piv:
                r ^= piv[p]
            else:
                piv[p] = r
                break
    y_sparse = lam_bytes([1] * 64)
    y_allbits = lam_bytes([255] * 64)
    report["lambda"] = {
        "matches_saved_column_table": cols == saved_cols,
        "column_count": len(cols),
        "column_weight_histogram": dict(sorted(cx.items())),
        "all_columns_odd": all(w & 1 for w in wts),
        "rank_columns": len(piv),
        "all_generators_even": all(g.bit_count() % 2 == 0 for g in gen),
        "odd_inner_product_generator_pairs": gm,
        "fixes_constant_one_bytes": y_sparse == [1] * 64,
        "fixes_allbits_ones": y_allbits == [255] * 64,
        "all_ones_vector_in_code": y_allbits == [255] * 64,
    }
    # ---------- known 32 witness ----------
    wrep = json.loads((G3 / "g36_decomp" / "verify_final_report.json").read_text(encoding="utf-8"))
    xb = bytes.fromhex(wrep["witness32"]["x_hex"])
    yb = bytes(lam_bytes(list(xb)))
    xm = int.from_bytes(xb, "little")
    ym = int.from_bytes(yb, "little")
    report["witness32"] = {
        "wt_x": xm.bit_count(),
        "wt_Lambda_x": ym.bit_count(),
        "sum": xm.bit_count() + ym.bit_count(),
        "byte_x": sum(c != 0 for c in xb),
        "byte_y": sum(c != 0 for c in yb),
        "y_matches_published": yb.hex() == wrep["witness32"]["y_hex"],
        "S": [i for i, c in enumerate(xb) if c],
        "T": [i for i, c in enumerate(yb) if c],
    }

    # ---------- P1 result / coverage ----------
    satdir = G3 / "g36_sat"
    man = json.loads((satdir / "w2a_manifest.json").read_text(encoding="utf-8"))
    cubes = []
    bad = []
    rup_pass = []
    rup_fail = []
    rup_missing = []
    for job in man["jobs"]:
        j = job["json"]
        cube = j["cube"]
        cubes.append((cube["w0"], cube["s"]))
        tag = j["tag"]
        p = satdir / j["proof_file"]
        h = hashlib.sha256(p.read_bytes()).hexdigest() if p.exists() else None
        if not (j["result"] == "UNSAT" and j["K"] == 31 and j["backend"] == "cadical"
                and j["tseitin"] and j["line6"] and j["byte20"]
                and h == j["proof_sha256"] and h == job["proof_sha256"]):
            bad.append(tag)
        rp = satdir / (tag + ".rupcheck.json")
        if rp.exists():
            rd = json.loads(rp.read_text(encoding="utf-8"))
            (rup_pass if rd.get("pass") is True else rup_fail).append(tag)
        else:
            rup_missing.append(tag)
    expected = {(w0, s) for w0 in range(1, 9) for s in range(1, 4)}
    # same deterministic builder for two cubes: proof CNF is bound to formulas
    sys.path.insert(0, str(satdir))
    import g36_model
    bind = {}
    for tag in ("w2a_k31_w1_s1_cadical_proof", "w2a_k31_w8_s2_cadical_proof"):
        rec = next(j["json"] for j in man["jobs"] if j["tag"] == tag)
        b = g36_model.build(K=31, cube=rec["cube"], line6=rec["line6"], byte20=rec["byte20"],
                            card=rec["card"], tseitin=True)
        bind[tag] = {"nvars": b["nvars"], "nclauses": len(b["clauses"]),
                     "matches": b["nvars"] == rec["nvars"] and len(b["clauses"]) == rec["nclauses_total"]}
    w3 = json.loads((satdir / "w3_k30_s4_11_manifest.json").read_text(encoding="utf-8"))
    w4 = json.loads((satdir / "w4_k31_cms_confirm_manifest.json").read_text(encoding="utf-8"))
    report["P1"] = {
        "counts": man["counts"], "n_jobs": man["n_jobs"],
        "cubes_exactly_8x_three_s": set(cubes) == expected and len(cubes) == len(set(cubes)) == 24,
        "all_result_and_hash_bad": bad, "all_24_manifest_unsat": all(j["result"] == "UNSAT" for j in man["jobs"]),
        "s_values_in_w2a": sorted(set(s for _, s in cubes)), "w0_values_in_w2a": sorted(set(w for w, _ in cubes)),
        "rup_pass_n": len(rup_pass), "rup_fail": rup_fail,
        "rup_missing_n": len(rup_missing), "rup_missing": rup_missing,
        "rup_pass_tags": rup_pass,
        "s1_rup_pass": sum(t.endswith("_s1_cadical_proof") for t in rup_pass),
        "builder_binding": bind,
        "w3": {"counts": w3["counts"], "K": sorted(set(j["job"]["K"] for j in w3["jobs"])),
               "s_values": sorted(set(j["job"].get("s") for j in w3["jobs"])),
               "elapsed_s": w3["elapsed_s"]},
        "w4": {"counts": w4["counts"], "elapsed_s": w4["elapsed_s"],
               "s2_results": Counter(j["result"] for j in w4["jobs"] if j["job"].get("s") == 2),
               "s3_results": Counter(j["result"] for j in w4["jobs"] if j["job"].get("s") == 3)},
    }

    # ---------- P3 cuts: independent rank/kernel/minweight/orbits ----------
    cuts = json.loads((G3 / "g36_decomp" / "merged_cuts.json").read_text(encoding="utf-8"))
    fullmask = (1 << 512) - 1
    sigma = [(5 * n + 17) & 63 for n in range(64)]
    # tensor translation tables
    tr = []
    for d in range(64):
        da, db, dc = (d >> 4) & 3, (d >> 2) & 3, d & 3
        p = []
        for i in range(64):
            a, b, c = (i >> 4) & 3, (i >> 2) & 3, i & 3
            p.append(16 * ((a + da) & 3) + 4 * ((b + db) & 3) + ((c + dc) & 3))
        tr.append(p)

    def rank_masked(vs, mask):
        piv = {}
        for v in vs:
            r = v & mask
            while r:
                p = r.bit_length() - 1
                if p in piv:
                    r ^= piv[p]
                else:
                    piv[p] = r
                    break
        return len(piv)

    def null_basis(S, T):
        ids = [8 * i + b for i in S for b in range(8)]
        n = len(ids)
        piv = {}
        for j in range(512):
            if (j >> 3) in T:
                continue
            r = 0
            for p, idx in enumerate(ids):
                if (cols[idx] >> j) & 1:
                    r |= 1 << p
            while r:
                p = r.bit_length() - 1
                if p in piv:
                    r ^= piv[p]
                else:
                    piv[p] = r
                    break
        free = [p for p in range(n) if p not in piv]
        basis = []
        for f in free:
            v = 1 << f
            for p in sorted(piv):
                if (piv[p] & v).bit_count() & 1:
                    v |= 1 << p
            x = 0
            for p, idx in enumerate(ids):
                if (v >> p) & 1:
                    x |= 1 << idx
            basis.append(x)
        return n - len(piv), basis

    def apply_lambda(x):
        y = 0
        while x:
            l = x & -x
            y ^= cols[l.bit_length() - 1]
            x ^= l
        return y

    dim_hist = Counter()
    kind_hist = Counter()
    min_hist = Counter()
    st_hist = Counter()
    cut_bad = []
    minw_checks = []
    seen = set()
    canon_counts = Counter()
    for ix, (S0, U0, kind) in enumerate(cuts):
        S, U = tuple(S0), tuple(U0)
        pair = (S, U)
        if pair in seen:
            cut_bad.append([ix, "duplicate"])
        seen.add(pair)
        T = {sigma[u] for u in U}
        rowmask = fullmask
        for j in T:
            rowmask ^= 0xFF << (8 * j)
        vs = [cols[8 * i + b] for i in S for b in range(8)]
        dim = 8 * len(S) - rank_masked(vs, rowmask)
        dim_hist[dim] += 1
        kind_hist[kind] += 1
        st_hist[f"{len(S)}+{len(U)}"] += 1
        if len(S) + len(U) != 20:
            cut_bad.append([ix, "s+t!=20"])
        if kind in ("rank_zero", "rank_zero_sym"):
            if dim != 0:
                cut_bad.append([ix, "rank_zero but dim", dim])
        elif kind.startswith("minw_"):
            claimed = int(kind.split("_")[1])
            d2, basis = null_basis(S, T)
            if d2 != dim or d2 > 22:
                cut_bad.append([ix, "minw dim mismatch", dim, d2])
                continue
            best = 10 ** 9
            bx = 0
            by = 0
            for g in range(1, 1 << d2):
                b = (g & -g).bit_length() - 1
                bx ^= basis[b]
                by ^= apply_lambda(basis[b])
                w = bx.bit_count() + by.bit_count()
                if w < best:
                    best = w
            min_hist[best] += 1
            minw_checks.append({"idx": ix, "kind": kind, "dim": d2, "min_recomputed": best,
                                "S": list(S), "U": list(U)})
            if best != claimed or best <= 30:
                cut_bad.append([ix, "minw mismatch or witness", best, claimed])
        else:
            cut_bad.append([ix, "unknown kind", kind])
        # orbit canonical representative (simultaneous translation of S and U)
        orbit = []
        for p in tr:
            orbit.append((tuple(sorted(p[i] for i in S)), tuple(sorted(p[i] for i in U))))
        canon_counts[min(orbit)] += 1
    orbit_size_hist = Counter(canon_counts.values())
    report["P3"] = {
        "n_cuts": len(cuts), "n_distinct_pairs": len(seen), "kind_histogram": dict(kind_hist),
        "st_histogram": dict(st_hist), "dim_histogram_independent": dict(sorted(dim_hist.items())),
        "minw_histogram_independent": dict(sorted(min_hist.items())),
        "orbit_classes_independent": len(canon_counts), "orbit_included_size_hist": dict(sorted(orbit_size_hist.items())),
        "bad_count": len(cut_bad), "bad_first": cut_bad[:10],
        "n_minw_checks": len(minw_checks), "minw_under_or_equal_30": [c for c in minw_checks if c["min_recomputed"] <= 30],
        "minw_checks": minw_checks,
    }

    # P3 independent master replay
    import highspy
    h = highspy.Highs()
    h.setOptionValue("output_flag", False)
    h.setOptionValue("threads", 4)
    a = [[h.addVariable(lb=0, ub=1, obj=(1 if l in (0, 3) else 0),
                        type=highspy.HighsVarType.kInteger, name=f"a_{l}_{p}")
          for p in range(64)] for l in range(4)]
    z = [[h.addVariable(lb=0, ub=1, obj=0, type=highspy.HighsVarType.kInteger,
                        name=f"z_{l}_{q}") for q in range(16)] for l in range(3)]
    h.changeColBounds(a[0][0].index, 1, 1)
    for layer in range(3):
        for q in range(16):
            ins = [a[layer][bidx(layer, q, n)] for n in range(4)]
            outs = [a[layer + 1][bidx(layer, q, n)] for n in range(4)]
            for v in ins + outs:
                h.addConstr(v - z[layer][q] <= 0)
            h.addConstr(sum(ins) + sum(outs) - 5 * z[layer][q] >= 0)
    h.addConstr(sum(a[0]) + sum(a[3]) >= 20)
    h.addConstr(sum(a[0]) + sum(a[3]) <= 30)
    for S, U, _ in cuts:
        h.addConstr(sum(a[0][i] for i in S) + sum(a[3][j] for j in U) <= len(S) + len(U) - 1)
    h.setOptionValue("time_limit", 90.0)
    t1 = time.time()
    h.run()
    st = h.modelStatusToString(h.getModelStatus())
    master = {"status": st, "objective": h.getInfo().objective_function_value,
              "dual_bound": h.getInfo().mip_dual_bound, "nodes": h.getInfo().mip_node_count,
              "seconds": round(time.time() - t1, 2), "rows_added": len(cuts)}
    if st == "Optimal":
        sol = list(h.getSolution().col_value)
        master["next_S"] = [p for p in range(64) if sol[a[0][p].index] > 0.5]
        master["next_U"] = [p for p in range(64) if sol[a[3][p].index] > 0.5]
        master["next_s_plus_t"] = len(master["next_S"]) + len(master["next_U"])
    master["witness_pair_in_cuts"] = any(
        tuple(S) == tuple(report["witness32"]["S"]) and tuple(U) == tuple(wrep["witness_support_pair"]["U"])
        for S, U, _ in cuts)
    report["P3"]["master_replay_independent"] = master

    # ---------- P2 WCNF polarity/cost and statuses ----------
    maxdir = G3 / "g36_maxsat"
    ver = json.loads((maxdir / "verify_encoding.json").read_text(encoding="utf-8"))
    xbytes = list(xb)
    ybytes = list(yb)
    # layer3 = sigma^{-1}(y): layer3[n] = y[sigma(n)]
    l3 = [ybytes[sigma[n]] for n in range(64)]
    true_layer = set()
    true_flat = set()
    for i, b in enumerate(xbytes):
        for k in range(8):
            if (b >> k) & 1:
                true_layer.add(1 + 8 * i + k)
                true_flat.add(1 + 8 * i + k)
    for i, b in enumerate(l3):
        for k in range(8):
            if (b >> k) & 1:
                true_layer.add(1 + 1536 + 8 * i + k)
    for i, b in enumerate(ybytes):
        for k in range(8):
            if (b >> k) & 1:
                true_flat.add(513 + 8 * i + k)
    p2 = {}
    for variant in ("layered_H0", "layered_H1", "layered_H0E", "layered_H1E", "flat_D0", "flat_D0E"):
        nv = ver[variant]["nv"]
        top = ver[variant]["topw"]
        nh = ns = 0
        soft = []
        with open(maxdir / (variant + ".wcnf"), encoding="ascii") as f:
            for line in f:
                if not line or line[0] in "c%\n":
                    continue
                toks = line.split()
                if toks[0] == "p":
                    nv, top = int(toks[2]), int(toks[4])
                    continue
                if toks[0] == "h":
                    nh += 1
                    continue
                if toks[0] == "0":
                    continue
                vals = [int(t) for t in toks]
                if vals[-1] != 0:
                    raise ValueError(f"unterminated clause in {variant}")
                cl = vals[1:-1]
                if vals[0] >= top:
                    nh += 1
                else:
                    ns += 1
                    if len(cl) == 1:
                        soft.append(cl[0])
        trues = true_flat if variant.startswith("flat") else true_layer
        p2[variant] = {
            "nv": nv, "hard": nh, "soft": ns,
            "all_soft_unit_negative_weight1": ns == len(soft) == 1024 and all(l < 0 for l in soft) and len(set(soft)) == 1024,
            "hard_matches_verify_encoding": nh == ver[variant]["n_hard"],
            "witness32_soft_cost": sum(1 for l in soft if -l in trues),
        }
    summary = json.loads((maxdir / "runs_summary.json").read_text(encoding="utf-8"))
    term = [r for r in summary["rc2"] if r["status"] in ("OPTIMUM", "UNSAT", "SAT")]
    proof_files = [p.name for p in maxdir.iterdir() if p.is_file() and p.suffix.lower() in (".proof", ".drup", ".lrat")]
    report["P2"] = {
        "wcnf": p2,
        "rc2_status_counts": dict(Counter(r["status"] for r in summary["rc2"])),
        "rc2_terminal": [r["tag"] for r in term], "rc2_max_lb": max(r["lb"] for r in summary["rc2"]),
        "rc2_any_optimum": any(r.get("optimum") is not None for r in summary["rc2"]),
        "decision": [{k: r.get(k) for k in ("tag", "status", "wall_s", "proof_bytes", "optimum", "sum_bit")} for r in summary["decision"]],
        "proof_like_files": proof_files,
    }

    # ---------- P4 finite results ----------
    alg = G3 / "g36_algebra"
    prof = json.loads((alg / "profile_enum.json").read_text(encoding="utf-8"))
    ps = prof["profiles"]
    p4 = {"profile_count": len(ps),
          "profile_sum_le_31": sum(1 for q in ps if sum(q[0:1] + q[3:4]) <= 31),
          "profile_sum_20_31": sum(1 for q in ps if 20 <= q[0] + q[3] <= 31),
          "profile_sum_20_30": sum(1 for q in ps if 20 <= q[0] + q[3] <= 30),
          "profile_sum_eq_32": sum(1 for q in ps if q[0] + q[3] == 32)}
    act = json.loads((alg / "activity_enum_w20.json").read_text(encoding="utf-8"))
    fc = json.loads((alg / "p4_final_checks.json").read_text(encoding="utf-8"))
    exact = json.loads((alg / "mds_line_types_exact.json").read_text(encoding="utf-8"))
    p4.update({
        "activity_records": act["enumerated"], "activity_stop_reason": act["stop_reason"],
        "activity_time_s": act["time_seconds"], "activity_realizable": fc["realizable_patterns"],
        "activity_distinct": fc["distinct_support_tuples"], "witness32_enumerated": fc["witness32_profile_enumerated"],
        "activity_best_realizable_orbit": fc["best_realizable_pattern_orbit"],
        "activity_realizable_min_distribution": fc["realizable_orbits_min_bit_sum_distribution"],
        "exact_mds_min_table": exact["m"], "exact_mds_matches_P5": exact["matches_P5_min_table"],
        "old_mds_min_table": json.loads((alg / "mds_line_types.json").read_text(encoding="utf-8")).get("m"),
    })
    report["P4"] = p4

    # ---------- P6 negative search ----------
    agg = json.loads((G3 / "g36_search" / "aggregate_results.json").read_text(encoding="utf-8"))
    vc = json.loads((G3 / "g36_search" / "verification_candidates.json").read_text(encoding="utf-8"))
    hits = [p.name for p in (G3 / "g36_search").glob("*HIT*")]
    report["P6"] = {
        "runs": agg["totals"]["runs"], "sum_seconds": agg["totals"]["seconds_sum"],
        "single_core_hours": round(agg["totals"]["seconds_sum"] / 3600, 3),
        "all_hit_false": agg["totals"]["all_hit_false"], "best_f": agg["totals"]["best_f"],
        "n_candidates": vc["n_candidates"], "best_sum_bit_verified": vc["best_sum_bit"],
        "any_below_32": vc["any_below_32"], "all_top_recomputed_ok": vc["all_top_recomputed_ok"],
        "hit_files": hits,
    }

    report["seconds"] = round(time.time() - t0, 2)
    out = HERE / "referee_audit.json"
    out.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(report, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
