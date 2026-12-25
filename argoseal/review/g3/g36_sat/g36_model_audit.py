#!/usr/bin/env python3
"""G3.6 P1 continuation: audit the SAT model and the w2a cube coverage.

Read-only on the existing model/proofs.  Writes g36_model_audit.json in this directory.
Checks (not a replacement for the independent referee):
  * 1536 native XOR equations agree with SPEC.lam_layers on random inputs + witness;
  * the 2-input XOR gate CNF used by CaDiCaL is exactly c = a XOR b (8-row truth table);
  * all 1536 local XORs are CNF-expanded for the Tseitin backend (nxor_native == 0);
  * the DRUP proof files on disk match the SHA-256 recorded by the solver;
  * the w2a manifest is exactly the 24 cubes (w0 in 1..8) x (s in 1..3);
  * no other cube wave has a completed result/manifest in this directory;
  * the P5 even-weight fact follows from the column weights (recomputed here);
  * optional K=30/CMS or other files are NOT silently counted as coverage.
"""
import hashlib
import itertools
import json
import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.abspath(os.path.join(HERE, "..", "bit_milp2")))
sys.path.insert(0, os.path.abspath(os.path.join(HERE, "..", "bit")))
sys.path.insert(0, os.path.abspath(os.path.join(HERE, "..", "_pydeps")))

import g36_model as GM  # noqa: E402
import spec_lambda as SPEC  # noqa: E402
import bit_model as BM  # noqa: E402


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def xor_gate_truth_table():
    clauses = []
    GM._xor2(clauses, 1, 2, 3)  # c=3, a=1, b=2
    ok = True
    for a, b, c in itertools.product((False, True), repeat=3):
        val = {1: a, 2: b, 3: c}
        sat = all(any((val[abs(l)] if l > 0 else not val[abs(l)]) for l in cl) for cl in clauses)
        if sat != (c == (a ^ b)):
            ok = False
    return ok, len(clauses)


def main():
    out = {}
    rng = random.Random(20261226)
    m = GM.build(K=31, cube=None, line6=True, byte20=True, card="cardnetwrk", tseitin=False)
    assert len(m["xors"]) == 1536
    xs = [SPEC.witness32()]
    for _ in range(30):
        xs.append(bytes(rng.randrange(256) for _ in range(64)))
    ok = True
    checked = 0
    for x in xs:
        layers = SPEC.lam_layers(list(x))
        lit = {}
        for l in range(4):
            for i in range(64):
                v = layers[l][i]
                for k in range(8):
                    lit[GM.var_b(l, i, k)] = bool((v >> k) & 1)
        for eq in m["xors"]:
            rhs = lit[eq[-1]]
            lhs = False
            for v in eq[:-1]:
                lhs ^= lit[v]
            checked += 1
            if lhs != rhs:
                ok = False
    out["xor_equations_vs_spec"] = {"pass": ok, "equations_per_input": 1536,
                                    "inputs": len(xs), "evaluated": checked}
    tt_ok, tt_n = xor_gate_truth_table()
    out["xor2_gate_truth_table"] = {"pass": tt_ok, "clauses": tt_n}
    mt = GM.build(K=31, cube=None, line6=True, byte20=True, card="cardnetwrk", tseitin=True)
    out["tseitin_backend"] = {"pass": mt["meta"]["nxor_native"] == 0 and mt["meta"]["nxor_eqs"] == 1536
                              and mt["meta"]["nxor2_gates"] == 1536 * 0 + 7296,
                              "nxor_native": mt["meta"]["nxor_native"],
                              "nxor_eqs": mt["meta"]["nxor_eqs"],
                              "nxor2_gates": mt["meta"]["nxor2_gates"],
                              "nvars": mt["meta"]["nvars"],
                              "nclauses": mt["meta"]["nclauses_total"]}

    # Column weights of the binary matrix of Lambda (also gives the P5 parity fact).
    A = SPEC.build_matrix()
    col_weights = [sum(A[j][i] for j in range(512)) for i in range(512)]
    out["lambda_columns"] = {"distinct_weights": sorted(set(col_weights)),
                             "all_odd": all(w % 2 == 1 for w in col_weights),
                             "consequence": "wt(Lambda x) == wt(x) mod 2; total endpoint weight is even"}
    # Cross-check SPEC.lam against the separately written bit/bit_model.lam on 30 inputs.
    agree = sum(1 for x in xs if bytes(SPEC.lam(list(x))) == bytes(BM.lam(list(x))))
    out["two_SPEC_impls_agree_random30_plus_witness"] = {"agree": agree, "n": len(xs),
                                                         "pass": agree == len(xs)}

    # Proof file integrity and w2a coverage.
    with open(os.path.join(HERE, "w2a_manifest.json"), "r", encoding="utf-8") as f:
        man = json.load(f)
    jobs = man["jobs"]
    cubes = sorted((j["json"]["cube"].get("w0", 0), j["json"]["cube"].get("s", 0)) for j in jobs)
    expected = sorted((w, s) for w in range(1, 9) for s in range(1, 4))
    hashes_ok = True
    missing = []
    for j in jobs:
        rj = j["json"]
        pf = os.path.join(HERE, rj.get("proof_file", ""))
        if not os.path.exists(pf) or sha256(pf) != rj.get("proof_sha256"):
            hashes_ok = False
            missing.append(j["tag"])
    out["w2a_manifest"] = {"n_jobs": len(jobs), "counts": man["counts"],
                           "cubes_exact_24_expected": cubes == expected,
                           "cubes": cubes, "all_results_UNSAT": all(j["result"] == "UNSAT" for j in jobs),
                           "proof_sha256_all_match": hashes_ok, "bad": missing}
    # Check no other result JSONs/waves exist beyond pilots and w2a.
    jsons = sorted(os.listdir(HERE))
    other_results = [p for p in jsons if p.endswith(".json") and
                     not p.startswith(("pilot", "w2a_", "w2b_", "check_", "fixed_", "parity_",
                                       "tiny_", "rupcheck_", "g36_model_audit"))]
    # Any CMS runs with result JSONs for s>=4?
    s_ge_4 = []
    for p in jsons:
        if not p.endswith(".json") or p.startswith(("pilot", "w2a_")):
            continue
        try:
            with open(os.path.join(HERE, p), "r", encoding="utf-8") as f:
                d = json.load(f)
            if isinstance(d, dict) and d.get("cube", {}).get("s", 0) >= 4 and "result" in d:
                s_ge_4.append((p, d.get("result"), d.get("cube")))
        except Exception:
            pass
    out["other_result_jsons"] = {"unexpected": other_results, "s_ge_4_results": s_ge_4}

    # Coverage arithmetic for the two encodings.
    cov = set(cubes)
    full31 = set((w, s) for w in range(1, 9) for s in range(1, 32))
    full30 = set((w, s) for w in range(1, 9) for s in range(1, 31))
    out["coverage"] = {
        "K31_w0_1to8_s_1to31_total": len(full31), "covered": len(cov & full31),
        "uncovered": len(full31 - cov), "percent_uncovered": round(100 * len(full31 - cov) / len(full31), 2),
        "K30_w0_1to8_s_1to30_total": len(full30), "covered_K30": len(cov & full30),
        "uncovered_K30": len(full30 - cov), "percent_uncovered_K30": round(100 * len(full30 - cov) / len(full30), 2),
        "note": "w2a covers only x byte-weight s=1..3 with w0=1..8; s>=4 (and, for K=31 without parity, s=31) is not run.",
    }
    # K=31 vs K=30 logical equivalence, but only as a semantic argument (not encoded in w2a CNFs).
    out["K31_vs_K30"] = {"equivalent_semantically_via_parity": True,
                         "explicit_parity_clause_in_w2a_cnf": False,
                         "atmost_bound_in_w2a_cnf": 31}
    out["files_used"] = ["g36_model.py", "w2a_manifest.json", "w2a_rupcheck_manifest.json (when present)"]
    out["all_pass"] = bool(out["xor_equations_vs_spec"]["pass"] and tt_ok and out["tseitin_backend"]["pass"]
                           and out["lambda_columns"]["all_odd"] and out["two_SPEC_impls_agree_random30_plus_witness"]["pass"]
                           and hashes_ok and cubes == expected)
    with open(os.path.join(HERE, "g36_model_audit.json"), "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2)
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
