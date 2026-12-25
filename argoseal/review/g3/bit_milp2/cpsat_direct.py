#!/usr/bin/env python3
"""CP-SAT direct 1024-bit model for the comparison requested in G3.4.

Variables x[0..511] (input bits) and y[0..511] (output bits = Lambda x).
For every output bit j: y_j = XOR of {x_i : A[j,i]=1}, encoded by
  sum_{i in supp(j)} x_i - y_j - 2*k_j = 0,  k_j integer.
WLOG: at least one bit of input byte 0 is set (byte-level cyclic-shift symmetry).
Constraints: sum x + sum y <= K (decision) and >= 20 (known bound), sum x>=1.
This is the exact bit model without intermediate layers (the "1024-bit direct").
"""
import argparse
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from spec_lambda import bit_weight, byte_weight, lam, witness32  # noqa: E402


def run(tag, outdir, K=None, minimize=False, workers=8, time_limit=600.0,
        seed=0, log=True, xor="linear", fix_byte0=True, export=False):
    from ortools.sat.python import cp_model
    sys.path.insert(0, HERE)
    from spec_lambda import build_matrix

    t0 = time.time()
    A = build_matrix()
    m = cp_model.CpModel()
    x = [m.NewBoolVar(f"x_{i}") for i in range(512)]
    y = [m.NewBoolVar(f"y_{j}") for j in range(512)]
    for j in range(512):
        terms = [x[i] for i in range(512) if A[j][i]]
        if xor == "linear":
            kk = m.NewIntVar(0, (len(terms) - 1) // 2, f"k_{j}")
            m.Add(sum(terms) - y[j] == 2 * kk)
        else:
            m.AddBoolXOr(terms + [y[j].Not()])
    m.Add(sum(x) >= 1)
    if fix_byte0:
        m.AddBoolOr(x[0:8])
    total = sum(x) + sum(y)
    m.Add(total >= 20)
    if K is not None:
        m.Add(total <= K)
    if minimize:
        m.Minimize(total)
    solver = cp_model.CpSolver()
    solver.parameters.max_time_in_seconds = float(time_limit)
    solver.parameters.num_search_workers = int(workers)
    solver.parameters.random_seed = int(seed)
    solver.parameters.log_search_progress = bool(log)
    solver.parameters.cp_model_presolve = True
    build_s = time.time() - t0
    if export:
        try:
            m.ExportToFile(os.path.join(outdir, tag + ".model.txt"))
        except Exception as e:  # pragma: no cover
            print("export failed", e)
    status = solver.Solve(m)
    wall = time.time() - t0
    proto = m.Proto()
    res = {
        "tag": tag, "solver": "OR-Tools CP-SAT 9.15.6755", "model": "direct 1024-bit x,y + parity linearisation",
        "K": K, "minimize": minimize, "xor_encoding": xor, "fix_byte0_active": fix_byte0,
        "workers": workers, "seed": seed, "time_limit_s": time_limit,
        "status": solver.StatusName(status), "wall_s": wall, "build_s": build_s,
        "nvars_proto": len(proto.variables), "nconstraints_proto": len(proto.constraints),
        "num_booleans": solver.NumBooleans(), "num_conflicts": solver.NumConflicts(),
        "num_branches": solver.NumBranches(), "wall_time_solver": solver.WallTime(),
        "solver_best_objective_bound": solver.BestObjectiveBound(),
        "solver_objective": None, "response_stats": solver.ResponseStats(),
    }
    if status in (cp_model.OPTIMAL, cp_model.FEASIBLE):
        xb = [solver.Value(v) for v in x]
        yb = [solver.Value(v) for v in y]
        xs = [sum(xb[8 * i + b] << b for b in range(8)) for i in range(64)]
        ys = [sum(yb[8 * i + b] << b for b in range(8)) for i in range(64)]
        res.update({"solver_objective": int(round(solver.ObjectiveValue())),
                    "x_hex": bytes(xs).hex(), "y_hex": bytes(ys).hex(),
                    "wt_bit_x": bit_weight(xs), "wt_bit_y": bit_weight(ys),
                    "wt_byte_x": byte_weight(xs), "wt_byte_y": byte_weight(ys),
                    "sum_bit_recomputed": bit_weight(xs) + bit_weight(ys),
                    "y_matches_SPEC_lambda": lam(xs) == ys})
    with open(os.path.join(outdir, tag + ".json"), "w", encoding="utf-8") as f:
        json.dump(res, f, indent=2)
    print(json.dumps({k: v for k, v in res.items() if k != "response_stats"}, indent=2))
    sys.stdout.flush()
    return res


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--tag", required=True)
    ap.add_argument("--outdir", default=HERE)
    ap.add_argument("--K", type=int, default=None)
    ap.add_argument("--minimize", action="store_true")
    ap.add_argument("--xor", choices=["xor", "linear"], default="linear")
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--time", type=float, default=600.0)
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--no-fix0", action="store_true")
    ap.add_argument("--no-log", action="store_true")
    ap.add_argument("--export", action="store_true")
    args = ap.parse_args()
    run(args.tag, args.outdir, K=args.K, minimize=args.minimize, workers=args.workers,
        time_limit=args.time, seed=args.seed, log=not args.no_log, xor=args.xor,
        fix_byte0=not args.no_fix0, export=args.export)
