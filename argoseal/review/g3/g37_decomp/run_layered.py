"""G3.7 P3: layer-projection rank-aware Benders master.

The G3.6 master is seeded with all 13,067 previously audited endpoint cuts.
Each iteration inspects *all* 11 non-singleton subsets of the four activity
layers.  If a subset's compatible GF(2) space is {0}, a no-good cut on those
layers is sound and is added (with optional tensor-translation images).
Inclusion-minimal zero subsets are emitted, since a cut on a subset dominates
cuts on its supersets.  For subsets containing layers 0 and 3, a nonzero
space with dim <= dmax is fully enumerated by Gray code; an exact minimum
wt(layer0)+wt(layer3)>30 also gives a sound cut.  Unresolved spaces (dim>dmax)
are logged and NEVER cut.

This remains a relaxation: master INFEASIBLE would prove K<=30 UNSAT.
"""
from __future__ import annotations

import argparse
import itertools
import json
import time
from datetime import datetime, timezone
from pathlib import Path

from strong_lib import (
    HERE, G36, Master, LayeredOracle, TRANSLATIONS, translate_support,
    all_layer_subsets,
)
from cpsat_master import CPSATMaster


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tag", required=True)
    ap.add_argument("--minutes", type=float, default=18.0)
    ap.add_argument("--threads", type=int, default=4)
    ap.add_argument("--solver", choices=["highs", "cpsat"], default="highs")
    ap.add_argument("--sym-max", type=int, default=8,
                    help="translation images per base cut, including original")
    ap.add_argument("--dmax", type=int, default=22)
    ap.add_argument("--solve-time", type=float, default=120.0)
    ap.add_argument("--seed-closure", action="store_true",
                    help="also seed all 64 translation images of G3.6 cuts")
    ap.add_argument("--max-iters", type=int, default=10 ** 9)
    ap.add_argument("--state-every", type=int, default=25)
    a = ap.parse_args()

    logpath = HERE / f"{a.tag}.jsonl"
    statepath = HERE / f"{a.tag}_state.json"
    summarypath = HERE / f"{a.tag}_summary.json"
    for p in (logpath, statepath, summarypath):
        if p.exists():
            p.unlink()

    oracle = LayeredOracle()
    highsmaster = Master(threads=a.threads, seed=1) if a.solver == "highs" else None
    master = highsmaster if a.solver == "highs" else CPSATMaster(workers=a.threads, seed=1)
    seen = {}  # (layers tuple, supports tuple) -> kind
    ordered = []

    def add_one(layers, supports, kind, allow_sym):
        layers = tuple(layers)
        supports = tuple(tuple(sorted(x)) for x in supports)
        key = (layers, supports)
        if key in seen:
            return None
        seen[key] = kind
        ordered.append([list(layers), [list(x) for x in supports], kind])
        master.add_support_cut({l: p for l, p in zip(layers, supports)})
        if allow_sym and a.sym_max > 1:
            got = 1
            for perm in TRANSLATIONS[1:]:
                if got >= a.sym_max:
                    break
                ss = tuple(translate_support(x, perm) for x in supports)
                k2 = (layers, ss)
                if k2 in seen:
                    continue
                seen[k2] = kind + "_sym"
                ordered.append([list(layers), [list(x) for x in ss], kind + "_sym"])
                # Symmetry images are real cuts too: they must be inserted in
                # the master, not merely recorded in the cut list.
                master.add_support_cut({l: p for l, p in zip(layers, ss)})
                got += 1
        return key

    seed = json.loads((G36 / "merged_cuts.json").read_text(encoding="utf-8"))
    for S, U, kind in seed:
        add_one((0, 3), (S, U), "seed_" + kind, a.seed_closure)
    print("seed", len(seed), "rows", len(seen), "closure", a.seed_closure,
          flush=True)

    logf = open(logpath, "w", encoding="utf-8")

    def log(rec):
        logf.write(json.dumps(rec) + "\n")
        logf.flush()

    t0 = time.time()
    deadline = t0 + 60.0 * a.minutes
    log({"event": "start", "tag": a.tag, "time_utc": datetime.now(timezone.utc).isoformat(),
         "minutes": a.minutes, "sym_max": a.sym_max, "dmax": a.dmax,
         "seed_rows": len(seen), "seed_closure": a.seed_closure,
         "n_seed_source": len(seed), "K_cap": 30})

    it = 0
    final = "TIME_LIMIT"
    witness = None
    new_cut_rows = 0
    n_base_new = 0
    kinds = {}
    open_records = []
    decided_subsets = 0

    def save(final_name):
        summary = {
            "tag": a.tag, "final": final_name, "iters": it,
            "elapsed_s": round(time.time() - t0, 2), "seed_rows": len(seed),
            "rows_total": len(seen), "new_rows": new_cut_rows,
            "new_base_cuts": n_base_new, "kinds": kinds,
            "open_records": len(open_records),
            "witness": witness, "time_utc": datetime.now(timezone.utc).isoformat(),
            "sym_max": a.sym_max, "dmax": a.dmax,
            "seed_closure": a.seed_closure,
        }
        summarypath.write_text(json.dumps(summary, indent=2), encoding="utf-8")
        statepath.write_text(json.dumps({
            "tag": a.tag, "iters": it, "cuts": ordered, "kinds": kinds,
            "final": final_name, "elapsed_s": summary["elapsed_s"],
        }), encoding="utf-8")

    while time.time() < deadline and it < a.max_iters:
        it += 1
        ts = time.time()
        if a.solver == "highs":
            st, info, sup = master.solve(a.solve_time)
            nodes = info.mip_node_count
            objv = info.objective_function_value
            dualv = info.mip_dual_bound
        else:
            st, objv, dualv, sup = master.solve(a.solve_time)
            nodes = None
        rec = {
            "event": "iter", "it": it, "t": round(time.time() - t0, 2),
            "master_status": st, "master_time": round(time.time() - ts, 3),
            "mip_nodes": nodes, "rows": len(seen),
        }
        if st == "Infeasible":
            rec["result"] = "MASTER_INFEASIBLE"
            log(rec)
            final = "MASTER_INFEASIBLE_K30_UNSAT"
            break
        if st != "Optimal" or sup is None:
            rec["result"] = "MASTER_NO_OPTIMAL"
            rec["dual_bound"] = dualv
            log(rec)
            final = "MASTER_UNKNOWN"
            break
        rec["sizes"] = [len(x) for x in sup]
        rec["objective"] = round(objv, 6) if objv is not None else None
        rec["dual_bound"] = dualv
        rec["supports"] = [list(x) for x in sup]

        subsets = all_layer_subsets()
        dims = {}
        bases = {}
        for T in subsets:
            d, b = oracle.subspace(T, sup)
            dims[T] = d
            bases[T] = b

        zero_cuts = []
        zero_union = set()
        for T in sorted(subsets, key=lambda x: (len(x), x)):
            if dims[T] != 0:
                continue
            # A no-good on a subset dominates no-goods on its supersets.
            if any(set(Z).issubset(set(T)) for Z in zero_union):
                continue
            zero_union.add(T)
            zero_cuts.append(T)

        minw_cuts = []
        witness_here = None
        open_here = []
        for T in subsets:
            if not (0 in T and 3 in T):
                continue
            # If a zero subset is contained in T, its no-good already covers
            # all assignments in W_T; W_T is mathematically {0} and no extra
            # weight cut is needed.
            if any(set(Z).issubset(set(T)) for Z in zero_union):
                continue
            if dims[T] == 0:
                continue  # would have been in zero_cuts
            if dims[T] > a.dmax:
                open_here.append({"layers": list(T), "dim": dims[T]})
                continue
            best, bx, ex = oracle.min_weight(0, 3, bases[T],
                                               stop_at=30, cap_enum=a.dmax)
            if best is not None and best <= 30:
                y = oracle.apply_map(0, 3, bx)
                xe = tuple(p for p in range(64) if (bx >> (8 * p)) & 255)
                ye = tuple(p for p in range(64) if (y >> (8 * p)) & 255)
                witness_here = {
                    "layers": list(T), "dim": dims[T], "minw": best,
                    "exhaustive": ex, "x": f"{bx:0128x}", "y": f"{y:0128x}",
                    "wt_x": bx.bit_count(), "wt_y": y.bit_count(),
                    "supp0": list(xe), "supp3": list(ye),
                }
                break
            if ex and best is not None and best > 30:
                minw_cuts.append((T, best))

        rec["dims"] = {"".join(map(str, T)): dims[T] for T in subsets}
        rec["zero_subsets"] = ["".join(map(str, T)) for T in zero_cuts]
        rec["minw_subsets"] = [("".join(map(str, T)), w) for T, w in minw_cuts]
        rec["open_subsets"] = open_here
        if open_here:
            open_records.append({"it": it, "sizes": rec["sizes"], "open": open_here})

        if witness_here is not None:
            rec["result"] = "WITNESS_LE_30"
            rec["witness"] = witness_here
            log(rec)
            witness = witness_here
            final = "WITNESS_LE_30"
            break

        added_this = 0
        added_base = 0
        for T in zero_cuts:
            before = len(seen)
            k = add_one(T, tuple(sup[l] for l in T), "rank_zero", True)
            if k is not None:
                added_base += 1
                added_this += len(seen) - before
                kind = "rank_zero_" + "".join(map(str, T))
                kinds[kind] = kinds.get(kind, 0) + 1
            decided_subsets += 1
        for T, w in minw_cuts:
            before = len(seen)
            k = add_one(T, tuple(sup[l] for l in T), f"minw_{w}", True)
            if k is not None:
                added_base += 1
                added_this += len(seen) - before
                kind = "minw_" + "".join(map(str, T))
                kinds[kind] = kinds.get(kind, 0) + 1
        rec["cuts_added"] = added_this
        rec["base_cuts_added"] = added_base
        rec["result"] = "layered_cuts" if added_this else "NO_NEW_CUT"
        new_cut_rows += added_this
        n_base_new += added_base
        log(rec)

        if added_this == 0:
            # Endpoint/subset cuts already known means the master optimum is
            # unchanged; stop rather than loop forever on a stale candidate.
            final = "NO_NEW_CUT_STALL"
            break

        if it % a.state_every == 0:
            save(None)
            print(f"it={it} t={time.time()-t0:.1f}s rows={len(seen)} "
                  f"new_base={n_base_new} sizes={rec['sizes']} "
                  f"zeros={rec['zero_subsets']} minw={rec['minw_subsets']}",
                  flush=True)

    elapsed = round(time.time() - t0, 2)
    log({"event": "end", "final": final, "iters": it, "elapsed_s": elapsed,
         "rows_total": len(seen), "new_rows": new_cut_rows,
         "new_base_cuts": n_base_new, "kinds": kinds,
         "witness": witness})
    save(final)
    logf.close()
    print(json.dumps({"tag": a.tag, "final": final, "iters": it,
                      "elapsed_s": elapsed, "rows_total": len(seen),
                      "new_rows": new_cut_rows, "new_base_cuts": n_base_new,
                      "kinds": kinds}, indent=2), flush=True)


if __name__ == "__main__":
    main()
