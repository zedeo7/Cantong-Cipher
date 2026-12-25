"""G3.3 independent referee checks: B_byte MILP re-solve (HiGHS/CP-SAT/CBC),
MDS sanity, B_bit witness recomputation, and SAT-evidence audit.

Everything here is written from docs/SPEC-A2.md 5.1 and does not import any
branch author's module.
"""
from __future__ import annotations
import json, sys, time
from pathlib import Path

HERE = Path(__file__).resolve().parent
G3 = HERE.parent
ROOT = G3.parents[1]
sys.path.insert(0, str(G3 / "_pydeps"))

# ---------------------------------------------------------------- GF(256)
M = [[2, 3, 1, 1], [1, 2, 3, 1], [1, 1, 2, 3], [3, 1, 1, 2]]

def gmul(a, b):
    r = 0
    for _ in range(8):
        if b & 1:
            r ^= a
        a <<= 1
        if a & 0x100:
            a ^= 0x11B
        b >>= 1
    return r & 0xFF

def gpow(a, e):
    r = 1
    while e:
        if e & 1:
            r = gmul(r, a)
        a = gmul(a, a)
        e >>= 1
    return r

def ginv(a):
    assert a
    return gpow(a, 254)

def det_gf(mat):
    n = len(mat)
    a = [row[:] for row in mat]
    d = 1
    for c in range(n):
        p = next((r for r in range(c, n) if a[r][c]), None)
        if p is None:
            return 0
        if p != c:
            a[c], a[p] = a[p], a[c]
            d = d  # -1 == 1 in char 2
        d = gmul(d, a[c][c])
        iv = ginv(a[c][c])
        for r in range(c + 1, n):
            if a[r][c]:
                f = gmul(a[r][c], iv)
                for k in range(c, n):
                    a[r][k] ^= gmul(f, a[c][k])
    return d

# ---------------------------------------------------------------- Lambda
def ids(mode, line):
    if mode == 0:
        return [16 * r + 4 * (line >> 2) + (line & 3) for r in range(4)]
    if mode == 1:
        return [16 * (line >> 2) + 4 * r + (line & 3) for r in range(4)]
    return [16 * (line >> 2) + 4 * (line & 3) + r for r in range(4)]

def mode_apply(state, mode):
    out = [0] * 64
    for line in range(16):
        ii = ids(mode, line)
        v = [state[i] for i in ii]
        for r in range(4):
            acc = 0
            for c in range(4):
                acc ^= gmul(M[r][c], v[c])
            out[ii[r]] = acc
    return out

def pure_tensor(state):
    s = list(state)
    for mode in (0, 1, 2):
        s = mode_apply(s, mode)
    return s

def lam(state):
    s = pure_tensor(state)
    out = [0] * 64
    for n in range(64):
        out[(5 * n + 17) % 64] = s[n]
    return out

def bitwt(bs):
    return sum(b.bit_count() for b in bs)

def bytewt(bs):
    return sum(1 for b in bs if b)

# ---------------------------------------------------------------- MDS / lines
def mds_checks():
    bad = 0
    total = 0
    for size in range(1, 5):
        from itertools import combinations, product
        for rows in combinations(range(4), size):
            for cols in combinations(range(4), size):
                sub = [[M[r][c] for c in cols] for r in rows]
                total += 1
                if det_gf(sub) == 0:
                    bad += 1
    part = {}
    for mode in range(3):
        seen = []
        for line in range(16):
            cells = ids(mode, line)
            assert len(cells) == 4 and len(set(cells)) == 4
            # line's varying base-4 digit takes all 4 values
            # n = 16*i + 4*j + k: mode0 varies i (shift 4), mode1 j (shift 2), mode2 k (shift 0)
            assert sorted((cells[r] >> (2 * (2 - mode))) & 3 for r in range(4)) == [0, 1, 2, 3]
            seen += cells
        assert sorted(seen) == list(range(64))
        part[mode] = True
    # exhaustive per-line check: the constraints used are exactly the MDS
    # activity condition for all 256 (input,output) activity patterns.
    inconsistent = 0
    for sout in range(256):
        s = sum((sout >> k) & 1 for k in range(4))
        t = sum((sout >> (4 + k)) & 1 for k in range(4))
        # existential z in {0,1} satisfying the model's three constraint groups
        ok = False
        for z in (0, 1):
            c1 = all(((sout >> k) & 1) <= z for k in range(8))
            c2 = s + t >= 5 * z
            if c1 and c2:
                ok = True
        real = (s == 0 and t == 0) or (s > 0 and t > 0 and s + t >= 5)
        if ok != real:
            inconsistent += 1
    return {"square_submatrices_checked": total, "singular": bad,
            "all_square_submatrices_nonsingular": bad == 0,
            "mode_line_partitions_ok": True,
            "activity_patterns_checked": 256, "patterns_mismatching_mds": inconsistent,
            "line_constraint_exactly_matches_mds": inconsistent == 0}

# ---------------------------------------------------------------- B_byte MILP builders
def build_highs(fix0=False, in_nonzero=False, out_nonzero=False, cap=None,
                z_le_sum=False, time_limit=120.0, seed=1, presolve=None):
    import highspy
    h = highspy.Highs()
    h.setOptionValue("output_flag", False)
    h.setOptionValue("time_limit", float(time_limit))
    h.setOptionValue("threads", 4)
    h.setOptionValue("random_seed", int(seed))
    if presolve is not None:
        h.setOptionValue("presolve", presolve)
    h.setOptionValue("mip_rel_gap", 0.0)
    h.setOptionValue("mip_abs_gap", 0.0)
    a = [[h.addVariable(lb=0, ub=1, obj=(1.0 if l in (0, 3) else 0.0),
                        type=highspy.HighsVarType.kInteger, name=f"a{l}_{p:02d}")
          for p in range(64)] for l in range(4)]
    z = [[h.addVariable(lb=0, ub=1, obj=0.0,
                        type=highspy.HighsVarType.kInteger, name=f"z{l}_{q:02d}")
          for q in range(16)] for l in range(3)]
    for l in range(3):
        for q in range(16):
            cells = ids(l, q)
            ins = [a[l][p] for p in cells]
            outs = [a[l + 1][p] for p in cells]
            zz = z[l][q]
            for v in ins + outs:
                h.addConstr(v - zz <= 0)
            h.addConstr(sum(ins) + sum(outs) - 5 * zz >= 0)
            if z_le_sum:
                h.addConstr(zz - sum(ins) <= 0)
    if fix0:
        h.changeColBounds(a[0][0].index, 1, 1)
    if in_nonzero:
        h.addConstr(sum(a[0]) >= 1)
    if out_nonzero:
        h.addConstr(sum(a[3]) >= 1)
    if cap is not None:
        h.addConstr(sum(a[0]) + sum(a[3]) <= cap)
    return h, a, z

def solve_highs(tag, **kw):
    t0 = time.time()
    h, a, z = build_highs(**kw)
    nv, nr, nnz = h.getNumCol(), h.getNumRow(), h.getNumNz()
    h.run()
    dt = time.time() - t0
    info = h.getInfo()
    sol = h.getSolution()
    status = h.modelStatusToString(h.getModelStatus())
    res = {"tag": tag, "solver": "HiGHS " + h.version(), "status": status,
           "objective": info.objective_function_value,
           "dual_bound": info.mip_dual_bound, "gap": info.mip_gap,
           "nodes": info.mip_node_count, "seconds": round(dt, 3),
           "nvars": nv, "rows": nr, "nz": nnz, **kw}
    if status == "Optimal" and len(sol.col_value) == nv:
        av = [[int(round(sol.col_value[a[l][p].index])) for p in range(64)] for l in range(4)]
        zv = [[int(round(sol.col_value[z[l][q].index])) for q in range(16)] for l in range(3)]
        res["layer_weights"] = [sum(x) for x in av]
        res["endpoint_sum"] = sum(av[0]) + sum(av[3])
        # independently re-check the returned pattern against the line rules
        ok = True
        for l in range(3):
            for q in range(16):
                c = ids(l, q)
                s = sum(av[l][p] for p in c)
                t = sum(av[l + 1][p] for p in c)
                if any(av[l][p] > zv[l][q] for p in c) or any(av[l + 1][p] > zv[l][q] for p in c):
                    ok = False
                if zv[l][q] == 0 and (s or t):
                    ok = False
                if zv[l][q] == 1 and (s == 0 or t == 0 or s + t < 5):
                    ok = False
        res["returned_pattern_satisfies_48_line_rules"] = ok
    return res

def build_cpsat(fix0=False, in_nonzero=False, out_nonzero=False, cap=None,
                z_le_sum=False, time_limit=120.0, workers=8):
    from ortools.sat.python import cp_model
    m = cp_model.CpModel()
    a = [[m.NewBoolVar(f"a{l}_{p}") for p in range(64)] for l in range(4)]
    z = [[m.NewBoolVar(f"z{l}_{q}") for q in range(16)] for l in range(3)]
    for l in range(3):
        for q in range(16):
            c = ids(l, q)
            ins = [a[l][p] for p in c]
            outs = [a[l + 1][p] for p in c]
            zz = z[l][q]
            for v in ins + outs:
                m.Add(v <= zz)
            m.Add(sum(ins) + sum(outs) >= 5 * zz)
            if z_le_sum:
                m.Add(zz <= sum(ins))
    if fix0:
        m.Add(a[0][0] == 1)
    if in_nonzero:
        m.Add(sum(a[0]) >= 1)
    if out_nonzero:
        m.Add(sum(a[3]) >= 1)
    if cap is not None:
        m.Add(sum(a[0]) + sum(a[3]) <= cap)
    m.Minimize(sum(a[0]) + sum(a[3]))
    return m, a, z

def solve_cpsat(tag, time_limit=120.0, workers=8, **kw):
    from ortools.sat.python import cp_model
    t0 = time.time()
    m, a, z = build_cpsat(time_limit=time_limit, workers=workers, **kw)
    solver = cp_model.CpSolver()
    solver.parameters.max_time_in_seconds = float(time_limit)
    solver.parameters.num_search_workers = workers
    solver.parameters.random_seed = 1
    solver.parameters.log_search_progress = False
    st = solver.Solve(m)
    dt = time.time() - t0
    res = {"tag": tag, "solver": "OR-Tools CP-SAT " + __import__("ortools").__version__,
           "status": solver.StatusName(st), "seconds": round(dt, 3), **kw}
    if st in (cp_model.OPTIMAL, cp_model.FEASIBLE):
        res["objective"] = solver.ObjectiveValue()
        res["best_bound"] = solver.BestObjectiveBound()
        av = [[solver.Value(a[l][p]) for p in range(64)] for l in range(4)]
        res["layer_weights"] = [sum(x) for x in av]
        res["endpoint_sum"] = sum(av[0]) + sum(av[3])
    if st == cp_model.INFEASIBLE:
        res["proof"] = "CP-SAT concluded INFEASIBLE after complete search (its own explanation/proof not exported)"
    return res

# ---------------------------------------------------------------- bit model
def gf2_matrix():
    cols = []
    for j in range(64):
        for b in range(8):
            e = [0] * 64
            e[j] = 1 << b
            y = lam(e)
            m = 0
            for i, v in enumerate(y):
                m |= v << (8 * i)
            cols.append(m)
    return cols

def apply_cols(cols, xmask):
    y = 0
    k = 0
    while xmask:
        if xmask & 1:
            y ^= cols[k]
        xmask >>= 1
        k += 1
    return y

def gf2_rank(cols):
    # rank of map with these columns: row-reduce list of column vectors
    basis = {}
    rank = 0
    for v in cols:
        while v:
            p = v.bit_length() - 1
            if p in basis:
                v ^= basis[p]
            else:
                basis[p] = v
                rank += 1
                break
    return rank

def bytes_to_mask(bs):
    return sum(v << (8 * i) for i, v in enumerate(bs))

def mask_to_bytes(m):
    return [(m >> (8 * i)) & 0xFF for i in range(64)]

def check_bit_witness(name, xhex, yhex):
    xb = list(bytes.fromhex(xhex)); yb = list(bytes.fromhex(yhex))
    y = lam(xb)
    return {"name": name, "x_hex": xb and bytes(xb).hex(), "y_hex": bytes(yb).hex(),
            "y_recomputed_equals_claimed": y == yb,
            "wt_byte_x": bytewt(xb), "wt_byte_y": bytewt(yb),
            "wt_byte_sum": bytewt(xb) + bytewt(yb), "wt_bit_x": bitwt(xb),
            "wt_bit_y": bitwt(yb), "wt_bit_sum": bitwt(xb) + bitwt(yb)}

def check_shift_symmetry():
    # A = pure tensor layer. Check A(T x) = T(A x) for the unit shift on each axis
    # for all 64 byte-basis inputs (GF(256) linearity extends it to all x).
    def shift(state, axis):
        out = [0] * 64
        for i in range(4):
            for j in range(4):
                for k in range(4):
                    digits = [i, j, k]
                    src = digits[:]
                    src[axis] = (src[axis] + 1) % 4
                    dst = 16 * i + 4 * j + k
                    s = 16 * src[0] + 4 * src[1] + src[2]
                    out[dst] = state[s]
        return out
    ok = True
    for axis in range(3):
        for p in range(64):
            e = [0] * 64; e[p] = 1
            if pure_tensor(shift(e, axis)) != shift(pure_tensor(e), axis):
                ok = False
    return {"pure_tensor_commutes_with_unit_axis_shifts_on_all_64_basis_inputs": ok}

# ---------------------------------------------------------------- run
def main():
    out = {"started_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    out["mds"] = mds_checks()
    out["shift_symmetry"] = check_shift_symmetry()

    cols = gf2_matrix()
    out["bit_matrix"] = {"rank_over_GF2": gf2_rank(cols), "is_512": len(cols) == 512}
    # Compare with the branch's exported columns.
    branch_cols_path = G3 / "bit" / "bit_matrix_columns.json"
    branch_cols = [int(v, 16) for v in json.loads(branch_cols_path.read_text())["cols"]]
    out["bit_matrix"]["branch_bit_matrix_columns_identical"] = (branch_cols == cols)

    # old byte witness and new bit-32 witnesses
    out["witness_old_34"] = check_bit_witness(
        "G3.2 witness 0e090d0b||0^60",
        "0e090d0b" + "00" * 60,
        "00060000000100000001000000060000000400000003000000010000000300000002000000020000000300000003000000020000000100000002000000050000")
    w32 = json.loads((G3 / "bit" / "cms_bit_k34_totalizer_t8.json").read_text())
    out["witness_bit32"] = check_bit_witness("CMS K=34 SAT witness", w32["x_hex"], w32["y_hex"])
    out["witness_bit32"]["x_byte0_nonzero"] = any(w32["x_hex"][:2 * 8][2 * b:2 * b + 2] != "00" for b in range(8))
    w33 = json.loads((G3 / "bit" / "cms_bit_k33_totalizer_t8.json").read_text())
    out["witness_bit33_run"] = check_bit_witness("CMS K=33 SAT witness", w33["x_hex"], w33["y_hex"])
    # replay the bit-matrix check on the witness
    xm = bytes_to_mask(bytes.fromhex(w32["x_hex"]))
    ym = apply_cols(cols, xm)
    out["witness_bit32"]["matrix_apply_equals_claimed"] = (ym == bytes_to_mask(bytes.fromhex(w32["y_hex"])))

    # Independent HiGHS re-solves (fresh model, no branch code imported)
    out["highs"] = []
    out["highs"].append(solve_highs("highs_free_wlog", fix0=True))
    out["highs"].append(solve_highs("highs_free_wlog_outnonzero", fix0=True, out_nonzero=True))
    out["highs"].append(solve_highs("highs_free_nowlog_outnonzero", out_nonzero=True))
    out["highs"].append(solve_highs("highs_free_nowlog_innonzero", in_nonzero=True))
    out["highs"].append(solve_highs("highs_K19_wlog", fix0=True, cap=19))
    out["highs"].append(solve_highs("highs_K19_wlog_outnonzero", fix0=True, out_nonzero=True, cap=19))
    out["highs"].append(solve_highs("highs_K19_wlog_zlsum", fix0=True, cap=19, z_le_sum=True))
    out["highs"].append(solve_highs("highs_K19_nowlog_innonzero", in_nonzero=True, cap=19))
    out["highs"].append(solve_highs("highs_K20_wlog", fix0=True, cap=20))
    out["highs"].append(solve_highs("highs_K19_wlog_presolveoff_seed7", fix0=True, out_nonzero=True,
                                    cap=19, seed=7, presolve="off"))

    # Second solver: CP-SAT (completely different modelling/engine)
    out["cpsat"] = []
    out["cpsat"].append(solve_cpsat("cpsat_free_wlog", fix0=True))
    out["cpsat"].append(solve_cpsat("cpsat_free_wlog_outnonzero", fix0=True, out_nonzero=True))
    out["cpsat"].append(solve_cpsat("cpsat_free_nowlog_innonzero", in_nonzero=True))
    out["cpsat"].append(solve_cpsat("cpsat_K19_wlog", fix0=True, cap=19))
    out["cpsat"].append(solve_cpsat("cpsat_K19_wlog_outnonzero", fix0=True, out_nonzero=True, cap=19))
    out["cpsat"].append(solve_cpsat("cpsat_K19_wlog_zlsum", fix0=True, cap=19, z_le_sum=True))
    out["cpsat"].append(solve_cpsat("cpsat_K19_nowlog_innonzero", in_nonzero=True, cap=19))
    out["cpsat"].append(solve_cpsat("cpsat_K19_nowlog_outnonzero", out_nonzero=True, cap=19))

    # Third solver: PuLP in this environment is the 4.4 Rust rewrite; it exposes
    # only CPSAT/GLOP/HiGHS (no CBC), and its LpVariable API differs, so no
    # independent third solver was available.  Record that fact.
    try:
        import pulp
        out["pulp_available_solvers"] = pulp.listSolvers(onlyAvailable=True)
    except Exception as e:
        out["pulp_available_solvers"] = {"error": repr(e)}
    out["cbc"] = [{"note": "CBC not available: PuLP 4.4.0 Rust build lists only its own backends; "
                            "two independent solvers (HiGHS and CP-SAT) were used instead."}]

    # ---- audit of the branch evidence files (read-only)
    audit = {}
    bc = G3 / "branch_code"
    audit["branch_code"] = {}
    for n in ["activity_ilp_result.json", "activity_ilp_nowlog_result.json",
              "activity_ilp_K19_result.json", "activity_ilp_K20_result.json"]:
        j = json.loads((bc / n).read_text())
        audit["branch_code"][n] = {k: j.get(k) for k in
                                   ["status", "objective", "mip_dual_bound", "mip_gap", "nodes", "rows", "cols", "cap", "wlog_a0_0_eq_1"]}
    bm = G3 / "branch_milp"
    audit["branch_milp"] = {}
    for n in ["b_byte_K19_test.json", "b_byte_K19_nonzero_nofix.json", "b_byte_K20.json",
              "b_byte_freeopt.json", "b_bit_ub34_lb20.json", "b_bit_cell_relaxation.json"]:
        j = json.loads((bm / n).read_text())
        audit["branch_milp"][n] = {k: j.get(k) for k in
                                   ["status", "objective", "mip_dual_bound", "mip_gap", "mip_node_count", "solve_time_s", "num_vars", "num_rows", "num_nz"]}
    # SAT batch summaries
    for rnd in [1, 2]:
        s = json.loads((G3 / "branch_fixed" / f"round{rnd}_summary.json").read_text())
        from collections import Counter
        cnt = Counter(j["observed"] for j in s["jobs"])
        audit[f"sat_round{rnd}"] = {"n_jobs": len(s["jobs"]), "observed_counts": dict(cnt)}

    bf = G3 / "branch_fixed"
    audit["sat_result_json_outside_INVALID"] = sorted(p.name for p in bf.glob("*.result.json"))
    audit["sat_proof_files_outside_INVALID"] = sorted(p.name for p in bf.glob("*.drup"))
    inv = bf / "INVALID_unconditional_zline"
    audit["INVALID_dir_files"] = sorted(p.name for p in inv.glob("*"))
    audit["INVALID_dir_result_json_count"] = len(list(inv.glob("*.result.json")))

    # Are the invalid artifacts cited affirmatively in the reports?  Scan text.
    reports = [G3.parent / "G3.3_CODE.md", G3.parent / "G3.3_MILP.md",
               G3.parent / "G3.3_SAT.md", G3.parent / "G3.3_BIT.md"]
    hits = {}
    for rp in reports:
        txt = rp.read_text(encoding="utf-8")
        hits[rp.name] = {"mentions_INVALID_unconditional_zline": "INVALID_unconditional_zline" in txt,
                         "mentions_INVALID_overconstrained": "INVALID_overconstrained" in txt}
    audit["invalid_mentions_in_reports"] = hits
    audit["referee2_corrected_K19_result"] = json.loads((G3 / "referee2" / "corrected_activity_K19_UNKNOWN.json").read_text())
    out["evidence_audit"] = audit
    out["finished_utc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    (HERE / "referee3_verify_result.json").write_text(json.dumps(out, indent=2, default=str), encoding="utf-8")
    print(json.dumps(out, indent=2, default=str))

if __name__ == "__main__":
    main()
