#!/usr/bin/env python3
"""G3.7 P1 model/encoding audit (read-only on SPEC and G3.6 tables).

Validates the copied G3.6 base builder, the new optional byte-UB and P5 line
cuts, the parity fact, WLOG translations, and later the saved result manifest.
No SAT solver is used here; the totalizer/trigger checks are exhaustive/direct
clause evaluations.
"""
import hashlib
import itertools
import json
import os
import random
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.abspath(os.path.join(HERE, "..", "bit_milp2")))
sys.path.insert(0, os.path.abspath(os.path.join(HERE, "..", "bit")))
sys.path.insert(0, os.path.abspath(os.path.join(HERE, "..", "_pydeps")))

import g36_model as GM36  # noqa: E402
import g37_model as GM  # noqa: E402
import spec_lambda as SPEC  # noqa: E402
import bit_model as BM  # noqa: E402
from pysat.solvers import Cadical195  # noqa: E402


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def clause_true(clause, val):
    for lit in clause:
        v = val.get(abs(lit), False)
        if (lit > 0 and v) or (lit < 0 and not v):
            return True
    return False


def totalizer_test(n, max_count, assignments):
    clauses = []
    nxt = [n + 1]

    def newvar():
        v = nxt[0]
        nxt[0] += 1
        return v

    out = GM.add_totalizer_outputs(clauses, newvar, list(range(1, n + 1)), max_count=max_count)
    L = len(out)
    assert L == min(n, max_count)
    bad = 0
    flip_bad = 0
    with Cadical195(bootstrap_with=clauses) as solver:
        for mask in assignments:
            cnt = mask.bit_count()
            ass = [i + 1 if (mask >> i) & 1 else -(i + 1) for i in range(n)]
            expect = [o if cnt >= i + 1 else -o for i, o in enumerate(out)]
            if not solver.solve(assumptions=ass + expect):
                bad += 1
                continue
            # Flipping any single output must make the CNF UNSAT under fixed
            # inputs: this checks that the CNF forces the right outputs.
            for i in range(len(out)):
                if abs(out[i]) <= n:
                    continue  # n=1 root output is the input literal itself
                flipped = [-lit for lit in expect]
                flipped[i] = -flipped[i]
                if solver.solve(assumptions=ass + flipped):
                    flip_bad += 1
    return {"n": n, "max_count": max_count, "clauses": len(clauses), "vars": nxt[0] - 1,
            "assignments": len(assignments), "bad_assignments": bad,
            "unforced_flipped_outputs": flip_bad,
            "pass": bad == 0 and flip_bad == 0}


def permute_bytes(x, p):
    return [x[i] for i in p]


def rotation_perm(axis, shift):
    # byte index = 16*r + 4*c + d
    p = [0] * 64
    for r in range(4):
        for c in range(4):
            for d in range(4):
                rr, cc, dd = r, c, d
                if axis == 0:
                    rr = (r + shift) % 4
                elif axis == 1:
                    cc = (c + shift) % 4
                else:
                    dd = (d + shift) % 4
                p[16 * r + 4 * c + d] = 16 * rr + 4 * cc + dd
    return p


def main():
    t0 = time.time()
    out = {}
    rng = random.Random(20261226)

    # 1. Exact backward compatibility of the copied builder for the base model.
    cube = {"w0": 1, "s": 4}
    m0 = GM36.build(K=30, cube=cube, card="cardnetwrk", tseitin=False)
    m1 = GM.build(K=30, cube=cube, card="cardnetwrk", tseitin=False)
    out["g37_default_equals_g36"] = {"pass": m0["clauses"] == m1["clauses"]
                                       and m0["xors"] == m1["xors"]
                                       and m0["nvars"] == m1["nvars"],
                                       "nvars": m1["nvars"], "nclauses": len(m1["clauses"])}

    # 2. XOR equations agree with two independent SPEC implementations.
    xs = [SPEC.witness32()] + [bytes(rng.randrange(256) for _ in range(64)) for _ in range(30)]
    ok = True
    checked = 0
    for x in xs:
        layers = SPEC.lam_layers(list(x))
        lit = {}
        for l in range(4):
            for i in range(64):
                for k in range(8):
                    lit[GM.var_b(l, i, k)] = bool((layers[l][i] >> k) & 1)
        for eq in m0["xors"]:
            lhs = False
            for v in eq[:-1]:
                lhs ^= lit[v]
            checked += 1
            ok = ok and (lhs == lit[eq[-1]])
    agree = sum(bytes(SPEC.lam(list(x))) == bytes(BM.lam(list(x))) for x in xs)
    out["xor_equations_vs_spec"] = {"pass": ok, "evaluated": checked, "inputs": len(xs)}
    out["two_SPEC_impls_agree"] = {"agree": agree, "n": len(xs), "pass": agree == len(xs)}

    # 3. XOR2 gate truth table and Tseitin counts.
    tt = []
    temp = []
    GM._xor2(temp, 1, 2, 3)
    tt_ok = True
    for a, b, c in itertools.product((False, True), repeat=3):
        sat = all(clause_true(cl, {1: a, 2: b, 3: c}) for cl in temp)
        tt_ok = tt_ok and (sat == (c == (a ^ b)))
    mt = GM.build(K=30, cube=cube, card="cardnetwrk", tseitin=True)
    out["xor2_gate"] = {"pass": tt_ok, "clauses": len(temp)}
    out["tseitin_base"] = {"pass": mt["meta"]["nxor_native"] == 0
                           and mt["meta"]["nxor_eqs"] == 1536
                           and mt["meta"]["nxor2_gates"] == 7296,
                           "nxor_native": mt["meta"]["nxor_native"],
                           "nxor_eqs": mt["meta"]["nxor_eqs"],
                           "gates": mt["meta"]["nxor2_gates"]}

    # 4. P5 even-code fact, recomputed from the independent matrix.
    A = SPEC.build_matrix()
    col_w = [sum(A[j][i] for j in range(512)) for i in range(512)]
    out["lambda_parity"] = {"histogram": {str(w): col_w.count(w) for w in sorted(set(col_w))},
                            "all_odd": all(w % 2 for w in col_w),
                            "pass": all(w % 2 for w in col_w)}

    # 5. WLOG axis translations: check Lambda(pi x) = rho(Lambda x) for all three
    # generators and all 512 input-bit basis vectors.  If it holds on a basis it
    # holds linearly on all x; rho is a byte permutation, so weights are preserved.
    # Also test random x directly.
    wlog = {"axes": [], "pass": True}
    for axis in range(3):
        p = rotation_perm(axis, 1)
        # Recover the induced output-byte permutation rho from the signatures
        # of all 64 output bytes on all 512 input-bit basis vectors.
        # sig0[t] is the tuple (Lambda(e_{j,k})[t]) over (j,k); sig1[i] is
        # the same tuple with e_{j,k} replaced by e_{p(j),k}.  Covariance says
        # sig1[i] == sig0[rho[i]], hence every sig0 entry must be distinct.
        sig0 = [[] for _ in range(64)]
        sig1 = [[] for _ in range(64)]
        for j in range(64):
            for bit in range(8):
                x = [0] * 64
                x[j] = 1 << bit
                y = SPEC.lam(x)
                xp = [0] * 64
                xp[p[j]] = 1 << bit
                yp = SPEC.lam(xp)
                for i in range(64):
                    sig0[i].append(y[i])
                    sig1[i].append(yp[i])
        sig0 = [bytes(v) for v in sig0]
        sig1 = [bytes(v) for v in sig1]
        distinct = len(set(sig0)) == 64 and len(set(sig1)) == 64
        sig_to_idx = {v: i for i, v in enumerate(sig0)}
        rho = [sig_to_idx.get(v, -1) for v in sig1] if distinct else []
        perm_ok = distinct and sorted(rho) == list(range(64))
        basis_ok = perm_ok
        if perm_ok:
            for byte in range(64):
                for bit in range(8):
                    x = [0] * 64
                    x[byte] = 1 << bit
                    xp = [0] * 64
                    xp[p[byte]] = 1 << bit
                    if SPEC.lam(xp) != permute_bytes(SPEC.lam(x), rho):
                        basis_ok = False
                        break
                if not basis_ok:
                    break
        def src_perm(vec):
            yv = [0] * 64
            for old, new in enumerate(p):
                yv[new] = vec[old]
            return yv
        rand_ok = bool(perm_ok) and all(
            SPEC.lam(src_perm(list(x))) == permute_bytes(SPEC.lam(list(x)), rho)
            for x in xs)
        axis_good = basis_ok and perm_ok and rand_ok
        wlog["axes"].append({"axis": axis, "basis_ok": basis_ok,
                             "rho_perm_ok": perm_ok, "random_x_ok": rand_ok,
                             "rho": rho})
        wlog["pass"] = wlog["pass"] and axis_good
    # The three axis rotation groups (= translations of Z4^3) are transitive on 64 bytes:
    orbit = set()
    for r in range(4):
        for c in range(4):
            for d in range(4):
                orbit.add(16 * r + 4 * c + d)
    wlog["transitive_on_64_bytes"] = len(orbit) == 64
    wlog["pass"] = wlog["pass"] and wlog["transitive_on_64_bytes"]
    out["wlog_translations"] = wlog

    # 6. Unary totalizer exhaustive/sampled equivalence + forcing.
    t_tests = []
    for n in range(1, 9):
        t_tests.append(totalizer_test(n, n, range(1 << n)))
    t_tests.append(totalizer_test(20, 12, [rng.getrandbits(20) for _ in range(100)]))
    t_tests.append(totalizer_test(64, 12, [rng.getrandbits(64) for _ in range(100)]))
    out["totalizer_tests"] = {"pass": all(t["pass"] for t in t_tests), "tests": t_tests}

    # 7. Enhanced line-cut build and P5 table comparison.
    mc = GM.build(K=30, cube=cube, card="cardnetwrk", tseitin=False,
                  byte_ub=True, line_cuts=True)
    p5 = json.load(open(os.path.abspath(os.path.join(HERE, "..", "g36_code",
                                                        "line_weight_table_results.json")),
                        encoding="utf-8"))
    expected = {tuple(map(int, k.split("_"))): v["value"] for k, v in p5["f"].items()}
    tight_gt6 = {k: v for k, v in expected.items() if sum(k) >= 5 and v > 6}
    out["p5_table_check"] = {"all_entries": {f"{k[0]}_{k[1]}": v for k, v in expected.items()},
                             "tight_gt6": {f"{k[0]}_{k[1]}": v for k, v in tight_gt6.items()},
                             "hardcoded_table_matches": tight_gt6 == GM.LINE_F,
                             "pass": tight_gt6 == GM.LINE_F}
    # Convert keys for JSON comparison above and verify counts/records.
    recs = mc.get("line_cut_records", [])
    rec_by_line = {}
    for r in recs:
        rec_by_line.setdefault((r["l"], r["q"]), []).append(r)
    pat_ok = True
    pats_expected_count = sum(1 for (u, v) in GM.LINE_F for _I in itertools.combinations(range(4), u)
                              for _O in itertools.combinations(range(4), v))
    clset = set(tuple(sorted(c)) for c in mc["clauses"])
    record_errors = 0
    for (l, q), rr in rec_by_line.items():
        ii = SPEC.ids(l, q)
        ain = [GM.va(l, i) for i in ii]
        aout = [GM.va(l + 1, i) for i in ii]
        seen = set()
        for r in rr:
            I, O = set(r["I"]), set(r["O"])
            key = (tuple(sorted(I)), tuple(sorted(O)))
            if key in seen:
                record_errors += 1
            seen.add(key)
            exp_f = GM.LINE_F.get((len(I), len(O)))
            if exp_f != r["f"]:
                record_errors += 1
            # Check pattern literals and the three clause families directly.
            for i in range(4):
                pat_lit = -ain[i] if i in I else ain[i]
                pos_lit = ain[i] if i in I else -ain[i]
                if tuple(sorted((-r["T"], pos_lit))) not in clset:
                    record_errors += 1
                if pat_lit not in r["pattern"]:
                    record_errors += 1
            for i in range(4):
                pat_lit = -aout[i] if i in O else aout[i]
                if pat_lit not in r["pattern"]:
                    record_errors += 1
            if tuple(sorted([r["T"]] + r["pattern"])) not in clset:
                record_errors += 1
            if tuple(sorted((-r["T"], r["ge"]))) not in clset:
                record_errors += 1
        exp_keys = {(tuple(I), tuple(O)) for (u, v) in GM.LINE_F
                    for I in itertools.combinations(range(4), u)
                    for O in itertools.combinations(range(4), v)}
        if seen != exp_keys:
            pat_ok = False
    if len(rec_by_line) != 48 or len(recs) != 48 * pats_expected_count:
        pat_ok = False
    out["line_cut_build"] = {
        "pass": pat_ok and record_errors == 0,
        "triggers": len(recs), "expected_triggers": 48 * pats_expected_count,
        "records_per_line": sorted(set(len(v) for v in rec_by_line.values())),
        "record_errors": record_errors,
        "meta": {k: v for k, v in mc["meta"].items() if k.startswith("line_cut_")},
        "nvars": mc["nvars"], "nclauses": len(mc["clauses"]),
        "byte_ub_clauses": mc["meta"].get("card_byte_ub_clauses"),
    }

    # 8. Manifest coverage summary when present.
    mp = os.path.join(HERE, "s4_k30_baseline_manifest.json")
    if os.path.exists(mp):
        man = json.load(open(mp, encoding="utf-8"))
        jobs = man["jobs"]
        cubes = sorted((j["json"]["cube"].get("w0", 0), j["json"]["cube"].get("s", 0))
                       for j in jobs if j.get("json"))
        exp = sorted((w, 4) for w in range(1, 9))
        proof_ok = True
        for j in jobs:
            rj = j.get("json") or {}
            pf = os.path.join(HERE, rj.get("proof_file", ""))
            if rj.get("proof_file") and (not os.path.exists(pf) or sha256(pf) != rj.get("proof_sha256")):
                proof_ok = False
        out["baseline_manifest_check"] = {
            "wave": man["wave"], "elapsed_s": man["elapsed_s"], "n_jobs": man["n_jobs"],
            "counts": man["counts"], "cube_set_w0_1to8_s4": sorted(set(cubes)) == exp,
            "all_proof_sha_match": proof_ok,
            "result_mix": {r: sum(1 for j in jobs if j["result"] == r) for r in
                           sorted(set(j["result"] for j in jobs))},
        }

    out["seconds"] = round(time.time() - t0, 2)
    keys = ("g37_default_equals_g36", "xor_equations_vs_spec", "two_SPEC_impls_agree",
            "xor2_gate", "tseitin_base", "lambda_parity", "wlog_translations",
            "totalizer_tests", "p5_table_check", "line_cut_build")
    out["all_core_pass"] = all(out[k].get("pass", True) for k in keys)
    with open(os.path.join(HERE, "g37_model_audit.json"), "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2)
    print(json.dumps({k: out[k] for k in keys if k not in ("totalizer_tests",)}, indent=2)[:12000])
    print("all_core_pass", out["all_core_pass"], "seconds", out["seconds"])


if __name__ == "__main__":
    main()
