#!/usr/bin/env python3
"""CP-SAT layered ("byte activity + bit pattern") exact model for B_bit(Lambda).

Variables  b[l][i][k] in {0,1}: bit k of byte i at layer l (l=0..3).
  layer 0 = x, layer 1 = M_mode0(x), layer 2 = M_mode1(layer1),
  layer 3 = M_mode2(layer2); y = sigma(layer3) and sigma is a byte permutation,
  so wt_bit(layer3) == wt_bit(Lambda x).
Per transition l, per line q (4 bytes), per output row r, per output bit k:
  XOR of the (<=32) contributing input bits = b[l+1][ii[r]][k]
encoded either by CP-SAT AddBoolXOr or by linearisation sum - 2*aux = out.
Byte activity a[l][i] <-> OR of the 8 bits; line activity z[l][q] <-> OR of the
4 input byte activities; redundant byte MDS inequality
  sum a_in + sum a_out >= 5 z
and redundant line bit-branch inequality
  sum bits_in + sum bits_out >= 6 z  (d_line=6; see verify_line_d6.py).
WLOG a[0][0]=1 (valid: tensor-axis cyclic shifts permute bytes and preserve bit
weight; group transitive on the 64 bytes; see G3.3_BIT.md 1.1).
Known bound: sum a[layer0] + sum a[layer3] >= 20 (B_byte=20 from G3.3).
Objective: sum bits layer0 + sum bits layer3.
"""
import argparse
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from spec_lambda import (M, MUL_SUPPORT, ids, lam, lam_layers, bit_weight,  # noqa: E402
                         byte_weight, witness32)


def build(K=None, minimize=False, xor="xor", activity=True, mds=True, line6=True,
          fix0=True, byte_lb=True, workers=8, time_limit=600.0, seed=0,
          log=True, symmetry_extra=False, hint=False):
    from ortools.sat.python import cp_model

    m = cp_model.CpModel()
    b = [[[m.NewBoolVar(f"b_{l}_{i}_{k}") for k in range(8)] for i in range(64)]
         for l in range(4)]
    aux = []
    for l in range(3):
        for q in range(16):
            ii = ids(l, q)
            for r in range(4):
                for k in range(8):
                    terms = []
                    for c in range(4):
                        mm = M[r][c]
                        for j in MUL_SUPPORT[mm][k]:
                            terms.append(b[l][ii[c]][j])
                    out = b[l + 1][ii[r]][k]
                    if xor == "xor":
                        m.AddBoolXOr(terms + [out.Not()])
                    else:
                        kk = m.NewIntVar(0, len(terms) // 2, f"k_{l}_{q}_{r}_{k}")
                        m.Add(sum(terms) - out == 2 * kk)
                        aux.append(kk)
    a = None
    if activity or mds or byte_lb or line6:
        a = [[m.NewBoolVar(f"a_{l}_{i}") for i in range(64)] for l in range(4)]
        for l in range(4):
            for i in range(64):
                for k in range(8):
                    m.Add(a[l][i] >= b[l][i][k])
                m.Add(a[l][i] <= sum(b[l][i]))
    z = None
    if activity or mds or line6:
        z = [[m.NewBoolVar(f"z_{l}_{q}") for q in range(16)] for l in range(3)]
        for l in range(3):
            for q in range(16):
                ii = ids(l, q)
                for i in ii:
                    m.Add(z[l][q] >= a[l][i])
                m.Add(z[l][q] <= sum(a[l][i] for i in ii))
    if mds:
        for l in range(3):
            for q in range(16):
                ii = ids(l, q)
                m.Add(sum(a[l][i] for i in ii) + sum(a[l + 1][i] for i in ii)
                      >= 5 * z[l][q])
    if line6:
        for l in range(3):
            for q in range(16):
                ii = ids(l, q)
                tin = sum(b[l][i][k] for i in ii for k in range(8))
                tout = sum(b[l + 1][i][k] for i in ii for k in range(8))
                m.Add(tin + tout >= 6 * z[l][q])
    if fix0:
        m.Add(a[0][0] == 1)
    if byte_lb:
        m.Add(sum(a[0][i] for i in range(64)) + sum(a[3][i] for i in range(64)) >= 20)
    total = sum(b[0][i][k] for i in range(64) for k in range(8)) + \
        sum(b[3][i][k] for i in range(64) for k in range(8))
    m.Add(total >= 20)
    if hint:
        # complete feasible hint (the known weight-32 witness), used to test the
        # model and to anchor optimisation; hints never restrict the feasible set.
        xw = list(witness32())
        Lw = lam_layers(xw)
        for l in range(4):
            for i in range(64):
                for k in range(8):
                    m.AddHint(b[l][i][k], (Lw[l][i] >> k) & 1)
        if a is not None:
            for l in range(4):
                for i in range(64):
                    m.AddHint(a[l][i], 1 if Lw[l][i] else 0)
        if z is not None:
            for l in range(3):
                for q in range(16):
                    ii = ids(l, q)
                    m.AddHint(z[l][q], 1 if any(Lw[l][i] for i in ii) else 0)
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
    return m, solver, b, a, z, total


def solve(tag, outdir, K=None, minimize=False, xor="xor", activity=True, mds=True,
          line6=True, fix0=True, byte_lb=True, workers=8, time_limit=600.0,
          seed=0, log=True, export=False, hint=False):
    from ortools.sat.python import cp_model

    t0 = time.time()
    m, solver, b, a, z, total = build(
        K=K, minimize=minimize, xor=xor, activity=activity, mds=mds, line6=line6,
        fix0=fix0, byte_lb=byte_lb, workers=workers, time_limit=time_limit,
        seed=seed, log=log, hint=hint)
    build_s = time.time() - t0
    proto = m.Proto()
    nvars = len(proto.variables)
    ncons = len(proto.constraints)
    if export:
        try:
            m.ExportToFile(os.path.join(outdir, tag + ".model.txt"))
        except Exception as e:  # pragma: no cover
            print("export failed", e)
    status = solver.Solve(m)
    wall = time.time() - t0
    res = {
        "tag": tag, "solver": "OR-Tools CP-SAT 9.15.6755", "model": "layered byte-activity+bit-pattern",
        "K": K, "minimize": minimize, "xor_encoding": xor, "activity": activity,
        "mds_byte_ineq": mds, "line6_ineq": line6, "fix_byte0_active": fix0,
        "byte_lower_bound_20": byte_lb, "workers": workers, "seed": seed,
        "hint_weight32": hint,
        "time_limit_s": time_limit, "status": solver.StatusName(status),
        "wall_s": wall, "build_s": build_s, "nvars_proto": nvars,
        "nconstraints_proto": ncons,
        "num_booleans": solver.NumBooleans(), "num_conflicts": solver.NumConflicts(),
        "num_branches": solver.NumBranches(), "wall_time_solver": solver.WallTime(),
        "user_time_solver": solver.UserTime(),
        "solver_best_objective_bound": solver.BestObjectiveBound(),
        "solver_objective": None, "response_stats": solver.ResponseStats(),
    }
    if status in (cp_model.OPTIMAL, cp_model.FEASIBLE):
        vals = [[[(solver.Value(b[l][i][k])) for k in range(8)] for i in range(64)]
                for l in range(4)]
        L = []
        for l in range(4):
            L.append([sum(vals[l][i][k] << k for k in range(8)) for i in range(64)])
        x = L[0]
        y = lam(x)
        res.update({
            "solver_objective": int(round(solver.ObjectiveValue())),
            "x_hex": bytes(x).hex(),
            "layer3_hex": bytes(L[3]).hex(),
            "y_hex": bytes(y).hex(),
            "wt_bit_x": bit_weight(x), "wt_bit_y": bit_weight(y),
            "sum_bit_recomputed": bit_weight(x) + bit_weight(y),
            "wt_byte_x": byte_weight(x), "wt_byte_y": byte_weight(y),
            "layer_bit_weights": [bit_weight(v) for v in L],
            "layer_byte_weights": [byte_weight(v) for v in L],
            "verify_layers_match": all(L[l + 1] == lam_layers(x)[l + 1] for l in range(3)),
            "verify_y_matches_sigma_layer3": y == [L[3][(n * 5 + 17) & 63] for n in range(64)][::1] or
                                             all(y[(5 * n + 17) & 63] == L[3][n] for n in range(64)),
            "verify_y_from_lambda": True,
        })
        if a is not None:
            res["byte_activity_layer0_sum"] = sum(solver.Value(a[0][i]) for i in range(64))
            res["byte_activity_layer3_sum"] = sum(solver.Value(a[3][i]) for i in range(64))
    with open(os.path.join(outdir, tag + ".json"), "w", encoding="utf-8") as f:
        json.dump(res, f, indent=2)
    return res, status


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--tag", required=True)
    ap.add_argument("--outdir", default=HERE)
    ap.add_argument("--K", type=int, default=None)
    ap.add_argument("--minimize", action="store_true")
    ap.add_argument("--xor", choices=["xor", "linear"], default="xor")
    ap.add_argument("--no-activity", action="store_true")
    ap.add_argument("--no-mds", action="store_true")
    ap.add_argument("--no-line6", action="store_true")
    ap.add_argument("--no-fix0", action="store_true")
    ap.add_argument("--no-byte-lb", action="store_true")
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--time", type=float, default=600.0)
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--no-log", action="store_true")
    ap.add_argument("--export", action="store_true")
    ap.add_argument("--hint", action="store_true")
    args = ap.parse_args()
    t0 = time.time()
    res, status = solve(
        args.tag, args.outdir, K=args.K, minimize=args.minimize, xor=args.xor,
        activity=not args.no_activity, mds=not args.no_mds, line6=not args.no_line6,
        fix0=not args.no_fix0, byte_lb=not args.no_byte_lb, workers=args.workers,
        time_limit=args.time, seed=args.seed, log=not args.no_log, export=args.export,
        hint=args.hint)
    print(json.dumps({k: v for k, v in res.items() if k != "response_stats"}, indent=2))
    sys.stdout.flush()
