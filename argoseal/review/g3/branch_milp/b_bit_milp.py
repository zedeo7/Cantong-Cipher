#!/usr/bin/env python3
"""B_bit(Lambda): exact MILP over the 512 input bits and 512 output bits.

Lambda is a GF(2)-linear map on 512 bits.  We build its 512x512 binary matrix
from an independent GF(256) implementation of SPEC section 5 (AES MDS matrix and
sigma(n)=(5n+17) mod 64).  For every output bit j:
        y_j = XOR_{i in support_j} x_i
is encoded exactly in integers as
        y_j - sum_i A[j,i] x_i + 2 k_j = 0,   k_j in Z.
x, y binary; objective sum(x)+sum(y); sum(x) >= 1.

This is an exact model of the real bit-level branch number: no relaxation.
Any optimal solution gives a real 512-bit input and is verified by applying
Lambda directly.  If the solver stops at a time limit, the reported dual bound
is a lower bound on B_bit and the incumbent (if any) an upper bound.
"""
import argparse, json, os, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "review", "g3", "_pydeps"))
import numpy as np
import highspy

try:
    from b_byte_milp import gf_mul, M, ids, mode_apply, sigma_apply, lambda_apply
except Exception:  # pragma: no cover - when imported differently
    sys.path.insert(0, HERE)
    from b_byte_milp import gf_mul, M, ids, mode_apply, sigma_apply, lambda_apply


def build_lambda_matrix():
    A = np.zeros((512, 512), dtype=np.int8)
    for i in range(512):
        x = [0] * 64
        x[i // 8] = 1 << (i % 8)
        y = lambda_apply(x)
        for j in range(512):
            if (y[j // 8] >> (j % 8)) & 1:
                A[j, i] = 1
    return A


def apply_matrix(A, bits):
    """y = A x mod 2 with x,y list of 0/1 (independent of GF(256) path)."""
    return [int(sum(int(A[j, i]) * bits[i] for i in range(512)) % 2) for j in range(512)]


def bits_from_bytes(x):
    return [(x[i // 8] >> (i % 8)) & 1 for i in range(512)]


def bytes_from_bits(bits):
    return [sum(bits[8 * i + b] << b for b in range(8)) for i in range(64)]


def build_bit_model(A, ub=None, lb=None, time_limit=600.0, threads=None, presolve=None,
                    log=True, out_cut=False):
    # vars: x 0..511, y 512..1023, k 1024..1535 (integer)
    NV = 1536
    h = highspy.Highs()
    h.setOptionValue("output_flag", bool(log))
    if threads is not None:
        h.setOptionValue("threads", int(threads))
    h.setOptionValue("time_limit", float(time_limit))
    h.setOptionValue("mip_rel_gap", 0.0)
    h.setOptionValue("mip_abs_gap", 0.0)
    h.setOptionValue("random_seed", 0)
    if presolve is not None:
        h.setOptionValue("presolve", presolve)
    lbv = np.zeros(NV)
    ubv = np.ones(NV)
    ubv[1024:1536] = 256.0
    h.addVars(NV, lbv, ubv)
    for j in range(1024):
        h.changeColIntegrality(j, highspy.HighsVarType.kInteger)
    for j in range(1024, 1536):
        h.changeColIntegrality(j, highspy.HighsVarType.kInteger)
    for i in range(512):
        h.changeColCost(i, 1.0)
        h.changeColCost(512 + i, 1.0)
    rows = []
    # parity equations
    for j in range(512):
        supp = np.nonzero(A[j])[0].tolist()
        idx = [512 + j] + supp + [1024 + j]
        val = [1.0] + [-1.0] * len(supp) + [2.0]
        rows.append((idx, val, 0.0, 0.0))
    # x != 0
    rows.append((list(range(512)), [1.0] * 512, 1.0, highspy.kHighsInf))
    if ub is not None:
        rows.append((list(range(1024)), [1.0] * 1024, -highspy.kHighsInf, float(ub)))
    if lb is not None:
        rows.append((list(range(1024)), [1.0] * 1024, float(lb), highspy.kHighsInf))
    starts = np.zeros(len(rows) + 1, dtype=np.int32)
    index = []; value = []; lo = []; hi = []
    for r, (idx, val, a, b) in enumerate(rows):
        starts[r] = len(index)
        index.extend(idx); value.extend(val); lo.append(a); hi.append(b)
    starts[len(rows)] = len(index)
    h.addRows(len(rows), np.array(lo), np.array(hi), len(index), starts,
              np.array(index, dtype=np.int32), np.array(value, dtype=np.float64))
    return h


def solve(A, tag, ub=None, lb=None, time_limit=600.0, threads=None, presolve=None,
          model_path=None, log=True):
    t0 = time.time()
    h = build_bit_model(A, ub=ub, lb=lb, time_limit=time_limit, threads=threads,
                        presolve=presolve, log=log)
    if model_path:
        h.writeModel(model_path)
    tb = time.time() - t0
    h.run()
    dt = time.time() - t0
    status = h.modelStatusToString(h.getModelStatus())
    info = h.getInfo()
    out = {"tag": tag, "solver": "HiGHS " + h.version(), "status": status,
           "objective": info.objective_function_value, "mip_dual_bound": info.mip_dual_bound,
           "mip_gap": info.mip_gap, "mip_node_count": info.mip_node_count,
           "solve_time_s": dt, "build_time_s": tb, "time_limit_s": time_limit,
           "upper_bound_arg": ub, "lower_bound_arg": lb,
           "num_vars": h.getNumCol(), "num_rows": h.getNumRow(), "num_nz": h.getNumNz(),
           "model_path": model_path}
    if status == "Optimal":
        vals = list(h.getSolution().col_value)
        xb = [1 if vals[i] > 0.5 else 0 for i in range(512)]
        yb = [1 if vals[512 + i] > 0.5 else 0 for i in range(512)]
        xs = bytes_from_bits(xb); ys = bytes_from_bits(yb)
        # recompute Lambda from SPEC-level GF(256) code
        ycheck = lambda_apply(xs)
        ymat = apply_matrix(A, xb)
        out.update({"x_hex": bytes(xs).hex(), "y_hex": bytes(ys).hex(),
                    "wt_bit_x": sum(xb), "wt_bit_y": sum(yb), "sum_bit": sum(xb) + sum(yb),
                    "independent_gf256_check": ycheck == ys,
                    "independent_matrix_check": ymat == yb,
                    "x_bytes": xs, "y_bytes": ys})
    return out


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--tag", default="b_bit")
    ap.add_argument("--time", type=float, default=600.0)
    ap.add_argument("--ub", type=int, default=None)
    ap.add_argument("--lb", type=int, default=None)
    ap.add_argument("--threads", type=int, default=None)
    ap.add_argument("--presolve", default=None)
    ap.add_argument("--matrix-out", default=None)
    args = ap.parse_args()
    A = build_lambda_matrix()
    if args.matrix_out:
        npsave = args.matrix_out
        np.savez_compressed(npsave, A=A)
    res = solve(A, args.tag, ub=args.ub, lb=args.lb, time_limit=args.time, threads=args.threads,
                presolve=args.presolve,
                model_path=os.path.join(HERE, args.tag + ".lp"))
    with open(os.path.join(HERE, args.tag + ".json"), "w", encoding="utf-8") as f:
        json.dump(res, f, indent=2)
    print(json.dumps(res, indent=2)[:6000])
