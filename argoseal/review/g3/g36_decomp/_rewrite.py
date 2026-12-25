import io
p='master_benders.py'
src=open(p,encoding='utf-8').read()
head=src[:src.index('def main():')]
new_main=r'''def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tag", default="benders")
    ap.add_argument("--minutes", type=float, default=20.0)
    ap.add_argument("--dmax", type=int, default=22)
    ap.add_argument("--max-iters", type=int, default=10 ** 9)
    ap.add_argument("--solve-time", type=float, default=30.0)
    ap.add_argument("--resume", default="")
    ap.add_argument("--flush-every", type=int, default=25)
    ap.add_argument("--no-sym-cuts", action="store_true")
    a = ap.parse_args()

    outdir = HERE
    logpath = outdir / f"{a.tag}.jsonl"
    statepath = outdir / f"{a.tag}_state.json"
    summ = outdir / f"{a.tag}_summary.json"

    oracle = Oracle()
    h, cell, z = build_master_real()
    print("master vars", h.getNumCol(), "rows", h.getNumRow(), flush=True)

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
            w, bx, ex = oracle.min_weight(basis, stop_at=31)
            rec["minw"] = w
            rec["enum_time"] = round(time.time() - ts3, 3)
            rec["enum_exhaustive"] = ex
            if w <= 31:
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
'''
open(p,'w',encoding='utf-8',newline='\n').write(head+new_main)
print('rewritten')
