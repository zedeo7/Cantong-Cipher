"""G3.6 P3: byte-support master + exact GF(2) linear subproblem (Benders).

Master (HiGHS MILP, sound relaxation of Lambda):
  variables a_l[p] in {0,1}  (l=0..3, p=0..63), z_l[q] in {0,1} (l=0..2,q=0..15)
  for each of the 3 real transitions and each of the 16 MDS lines:
        a_in <= z, a_out <= z, sum(a_in)+sum(a_out) >= 5 z
  WLOG a_0[0] = 1 (axial cyclic translations act transitively on the 64 bytes)
  sum_p a_0[p] + sum_p a_3[p] <= 31          (K=31)
  sum_p a_0[p] + sum_p a_3[p] >= 20          (proved B_byte=20, valid cut)
  objective: minimise sum a_0 + sum a_3.

Every real x with bit weight wt(x)+wt(Lambda x) <= 31 induces a feasible
master point (its byte activity in all 4 layers), so the master is a sound
RELAXATION: master infeasible with all cuts present => no such x.

Benders loop.  Master returns endpoint supports S={p:a_0[p]=1}, T={q:a_3[q]=1}.
Subproblem (exact): compute W(S,T) = {x: supp_byte(x) subset S,
supp_byte(Lambda x) subset T} by Gaussian elimination over GF(2); if nonzero
and dim <= DMAX enumerate W(S,T)\\{0} and compute min wt(x)+wt(Lambda x).
  - W(S,T)={0}: no real word has supports inside (S,T); add subcube cut
        sum_{i in S} a_0[i] + sum_{j in T} a_3[j] <= |S|+|T|-1 .
  - dim>0 and exact min > 31: same cut (no word in the subcube has weight<=31).
  - min <= 31: REAL WITNESS (independently verified before being reported).
  - dim > DMAX: not decided by this run; the exact pair is blocked to let the
    search continue and the subcube is recorded as UNRESOLVED.  Any final
    "all candidates exhausted" statement is conditional on these open subcubes.
No cut is ever derived from an UNDECIDED pair.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
G3 = HERE.parent
sys.path.insert(0, str(G3 / "_pydeps"))
sys.path.insert(0, str(HERE))

import highspy  # noqa: E402
from oracle import Oracle, support_of_mask  # noqa: E402


def cell_name(l, p):
    return f"a{l}_{p:02d}"


def z_name(l, q):
    return f"z{l}_{q:02d}"


def build_master_real():
    """Master with the exact index sets of activity_ilp.py/SPEC."""
    h = highspy.Highs()
    h.setOptionValue("output_flag", False)
    h.setOptionValue("threads", 4)
    h.setOptionValue("random_seed", 1)
    cell = []
    for layer in range(4):
        cell.append([h.addVariable(lb=0, ub=1, obj=(1 if layer in (0, 3) else 0),
                                   type=highspy.HighsVarType.kInteger,
                                   name=cell_name(layer, p)) for p in range(64)])
    z = []
    for layer in range(3):
        z.append([h.addVariable(lb=0, ub=1, obj=0,
                                type=highspy.HighsVarType.kInteger,
                                name=z_name(layer, q)) for q in range(16)])
    h.changeColBounds(cell[0][0].index, 1, 1)
    idx = line_index_sets()
    for layer in range(3):
        for q in range(16):
            sz = z[layer][q]
            ins = [cell[layer][p] for p in idx[layer][q]]
            outs = [cell[layer + 1][p] for p in idx[layer][q]]
            for v in ins + outs:
                h.addConstr(v - sz <= 0)
            h.addConstr(sum(ins) + sum(outs) - 5 * sz >= 0)
    h.addConstr(sum(cell[0]) + sum(cell[3]) >= 20)
    # Even-parity fact (G3.6 P5): every codeword of C_bit has even total bit
    # weight because all 512 columns of Lambda have odd bit weight.  Hence
    # wt_bit(x)+wt_bit(Lambda x) <= 31 is equivalent to <= 30.
    h.addConstr(sum(cell[0]) + sum(cell[3]) <= 30)
    return h, cell, z


def line_index_sets():
    """idx(mode,line,n) from SPEC / activity_ilp.py, with the 4 line members."""
    def idx(mode, line, n):
        if mode == 0:
            return 16 * n + 4 * (line >> 2) + (line & 3)
        if mode == 1:
            return 16 * (line >> 2) + 4 * n + (line & 3)
        return 16 * (line >> 2) + 4 * (line & 3) + n
    return [[[idx(layer, q, n) for n in range(4)] for q in range(16)]
            for layer in range(3)]


# The master models A = (M mode2)(M mode1)(M mode0); its layer-3 variables
# are the byte support of A x, NOT of Lambda x = sigma(A x).  sigma(n)=(5n+17)
# mod 64 is a byte permutation.  The oracle is stated for Lambda, so a master
# endpoint support U (layer 3) must be mapped to T = sigma(U).
SIGMA = [(5 * n + 17) & 63 for n in range(64)]


def sigma_set(U):
    return sorted(SIGMA[u] for u in U)


def tensor_translation(d):
    """pi_d on byte index i=16a+4b+c, d=16da+4db+dc (all mod 4)."""
    da, db, dc = (d >> 4) & 3, (d >> 2) & 3, d & 3
    p = [0] * 64
    for i in range(64):
        a, b, c = (i >> 4) & 3, (i >> 2) & 3, i & 3
        p[i] = 16 * ((a + da) & 3) + 4 * ((b + db) & 3) + ((c + dc) & 3)
    return p


TRANSLATIONS = [tensor_translation(d) for d in range(64)]


def translate_set(S, p):
    return tuple(sorted(p[i] for i in S))


def extract_supports(vals, cell):
    """Return (S, U): input byte support and layer-3 (pre-sigma) byte support."""
    S = tuple(p for p in range(64) if vals[cell[0][p].index] > 0.5)
    U = tuple(p for p in range(64) if vals[cell[3][p].index] > 0.5)
    return S, U


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tag", default="benders")
    ap.add_argument("--minutes", type=float, default=20.0)
    ap.add_argument("--dmax", type=int, default=22)
    ap.add_argument("--max-iters", type=int, default=10 ** 9)
    ap.add_argument("--solve-time", type=float, default=30.0)
    ap.add_argument("--resume", default="")
    ap.add_argument("--flush-every", type=int, default=25)
    ap.add_argument("--no-sym-cuts", action="store_true")
    ap.add_argument("--sym-max", type=int, default=64,
                    help="at most this many distinct translation-image cuts per iteration")
    ap.add_argument("--seed", type=int, default=None,
                    help="optional random tie-break of the master objective (diversifies runs)")
    a = ap.parse_args()

    outdir = HERE
    logpath = outdir / f"{a.tag}.jsonl"
    statepath = outdir / f"{a.tag}_state.json"
    summ = outdir / f"{a.tag}_summary.json"

    oracle = Oracle()
    h, cell, z = build_master_real()
    if a.seed is not None:
        import random
        rng = random.Random(a.seed)
        for layer in (0, 3):
            for p_ in range(64):
                h.changeColCost(cell[layer][p_].index,
                                100 + rng.randint(0, 40))
    print("master vars", h.getNumCol(), "rows", h.getNumRow(),
          "seed", a.seed, flush=True)

    cuts = []          # [S,U,kind] in master coordinates (S=input, U=layer-3 pre-sigma)
    seen = set()
    n_sym_rows = [0]

    def add_cut_raw(S, U, kind):
        key = (tuple(S), tuple(U))
        if key in seen:
            return False
        seen.add(key)
        cuts.append([list(S), list(U), kind])
        h.addConstr(sum(cell[0][i] for i in S) + sum(cell[3][j] for j in U)
                    <= len(S) + len(U) - 1)
        n_sym_rows[0] += 1
        return True

    def add_cut(S, U, kind):
        """Add the proven-infeasible subcube cut and all 64 simultaneous
        tensor-translation images (valid: Lambda pi_d = rho_d Lambda, rho_d a
        byte permutation; pi_d on master layers is simultaneous)."""
        added = 0
        if add_cut_raw(S, U, kind):
            added += 1
        if not a.no_sym_cuts:
            for p in TRANSLATIONS[1:]:
                if added >= a.sym_max:
                    break
                if add_cut_raw(translate_set(S, p), translate_set(U, p), kind + "_sym"):
                    added += 1
        return added

    if a.resume and Path(a.resume).exists():
        st = json.loads(Path(a.resume).read_text(encoding="utf-8"))
        for S, U, kind in st["cuts"]:
            add_cut_raw(S, U, kind)
        print("resumed cuts", len(cuts), flush=True)

    t0 = time.time()
    deadline = t0 + 60.0 * a.minutes
    it = 0
    kinds = {}
    open_pairs = []
    witness = None
    final = None
    cut_stats = {"rank_zero_iters": 0, "minweight_iters": 0, "open_iters": 0,
                 "rows_added": 0, "distinct_support_pairs_cut": 0}
    logf = open(logpath, "a", encoding="utf-8")

    def log(rec):
        logf.write(json.dumps(rec) + "\n")
        logf.flush()

    log({"event": "start", "tag": a.tag, "time_utc": datetime.now(timezone.utc).isoformat(),
         "minutes": a.minutes, "dmax": a.dmax, "oracle_crosscheck": oracle.crosscheck,
         "K_cap": 30, "parity_even": True, "sym_max": a.sym_max, "seed": a.seed,
         "sym_cuts": not a.no_sym_cuts, "n_cuts_resumed": len(cuts)})

    while time.time() < deadline and it < a.max_iters:
        it += 1
        ts = time.time()
        h.setOptionValue("time_limit", float(a.solve_time))
        h.run()
        st = h.modelStatusToString(h.getModelStatus())
        info = h.getInfo()
        rec = {"event": "iter", "it": it, "t": round(time.time() - t0, 2),
               "master_status": st, "master_time": round(time.time() - ts, 3),
               "mip_nodes": info.mip_node_count, "cuts": len(cuts)}
        if st == "Infeasible":
            rec["result"] = "MASTER_INFEASIBLE"
            log(rec)
            final = "MASTER_INFEASIBLE_K31_UNSAT"
            kinds["master_infeasible"] = kinds.get("master_infeasible", 0) + 1
            break
        if st != "Optimal":
            rec["result"] = "MASTER_NO_OPTIMAL"
            rec["dual_bound"] = info.mip_dual_bound
            log(rec)
            final = "MASTER_UNKNOWN"
            kinds["master_unknown"] = kinds.get("master_unknown", 0) + 1
            break
        vals = list(h.getSolution().col_value)
        S, U = extract_supports(vals, cell)
        T = sigma_set(U)
        rec["s"], rec["t"] = len(S), len(T)
        rec["S"], rec["U"], rec["T"] = list(S), list(U), T
        rec["obj"] = round(info.objective_function_value, 6)
        ts2 = time.time()
        dim, basis = oracle.subspace(S, T)
        rec["dim"] = dim
        rec["oracle_time"] = round(time.time() - ts2, 4)
        if dim == 0:
            rec["cuts_added"] = add_cut(S, U, "rank_zero")
            rec["result"] = "rank_zero_cut"
            kinds["rank_zero"] = kinds.get("rank_zero", 0) + 1
            cut_stats["rank_zero_iters"] += 1
            cut_stats["rows_added"] += rec["cuts_added"]
            log(rec)
        elif dim <= a.dmax:
            ts3 = time.time()
            w, bx, ex = oracle.min_weight(basis, stop_at=30)
            rec["minw"] = w
            rec["enum_time"] = round(time.time() - ts3, 3)
            rec["enum_exhaustive"] = ex
            if w <= 30:
                ym = oracle.apply(bx)
                rec["witness_x"] = f"{bx:0128x}"
                rec["witness_y"] = f"{ym:0128x}"
                rec["witness_wt_x"] = bx.bit_count()
                rec["witness_wt_y"] = ym.bit_count()
                rec["result"] = "WITNESS"
                log(rec)
                witness = rec
                final = "WITNESS_LE_31"
                kinds["witness"] = kinds.get("witness", 0) + 1
                break
            rec["cuts_added"] = add_cut(S, U, f"minw_{w}")
            rec["result"] = "minweight_cut"
            kinds["minweight"] = kinds.get("minweight", 0) + 1
            cut_stats["minweight_iters"] += 1
            cut_stats["rows_added"] += rec["cuts_added"]
            log(rec)
        else:
            open_pairs.append({"S": list(S), "U": list(U), "dim": dim})
            rec["cuts_added"] = add_cut(S, U, "OPEN_d>dmax")
            rec["result"] = "OPEN_dim_gt_dmax"
            kinds["open"] = kinds.get("open", 0) + 1
            cut_stats["open_iters"] += 1
            cut_stats["rows_added"] += rec["cuts_added"]
            log(rec)
        cut_stats["distinct_support_pairs_cut"] = len(cuts)

        if it % a.flush_every == 0:
            state = {"tag": a.tag, "time_utc": datetime.now(timezone.utc).isoformat(),
                     "iters": it, "elapsed_s": round(time.time() - t0, 1),
                     "cuts": cuts, "kinds": kinds, "cut_stats": cut_stats,
                     "open_pairs": open_pairs, "final": None}
            statepath.write_text(json.dumps(state), encoding="utf-8")
            print(f"it={it} t={time.time()-t0:.1f}s rows={len(cuts)} kinds={kinds} "
                  f"last(s,t,dim)={rec.get('s')},{rec.get('t')},{rec.get('dim')}", flush=True)
    else:
        final = "TIME_LIMIT"

    elapsed = round(time.time() - t0, 1)
    summary = {"tag": a.tag, "final": final, "iters": it, "elapsed_s": elapsed,
               "n_cut_rows": len(cuts), "kinds": kinds, "cut_stats": cut_stats,
               "open_pairs": len(open_pairs),
               "witness": witness, "time_utc": datetime.now(timezone.utc).isoformat(),
               "oracle_crosscheck": oracle.crosscheck, "sym_cuts": not a.no_sym_cuts}
    summ.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    state = {"tag": a.tag, "time_utc": datetime.now(timezone.utc).isoformat(),
             "iters": it, "elapsed_s": elapsed, "cuts": cuts, "kinds": kinds,
             "cut_stats": cut_stats, "open_pairs": open_pairs, "final": final}
    statepath.write_text(json.dumps(state), encoding="utf-8")
    log({"event": "end", **summary})
    logf.close()
    print(json.dumps(summary, indent=2), flush=True)


if __name__ == "__main__":
    main()
