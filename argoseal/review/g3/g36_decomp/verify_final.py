"""Final independent re-check of the merged P3 cut list (fast path).

dim W(S,T) is recomputed with the COLUMN-rank implementation (restricted
columns of Lambda, independent of oracle.py's row-compressed elimination).
For 'minw_W' cuts the exact minimum is recomputed with oracle.min_weight.
A random sample is also rechecked with oracle.subspace for cross-agreement.
Then the master is replayed with the full union of cuts.

Writes verify_final_report.json.
"""
from __future__ import annotations

import json
import random
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
G3 = HERE.parent
sys.path.insert(0, str(G3 / "_pydeps"))
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(G3 / "bit_milp2"))

from oracle import Oracle  # noqa: E402
import master_benders as MB  # noqa: E402


def rank_columns(cols, rowmask):
    basis = {}
    for v in cols:
        r = v & rowmask
        while r:
            p = r.bit_length() - 1
            q = basis.get(p)
            if q is None:
                basis[p] = r
                break
            r ^= q
    return len(basis)


def main():
    o = Oracle()
    cuts = json.loads((HERE / "merged_cuts.json").read_text(encoding="utf-8"))
    t0 = time.time()
    bad = []
    counters = {"rank_zero": 0, "minweight": 0, "open": 0}
    minw_hist = {}
    dim_hist = {}
    rng = random.Random(20261226)
    sample_idx = set(rng.sample(range(len(cuts)), min(400, len(cuts))))
    sample_checked = 0
    for idx, (S, U, kind) in enumerate(cuts):
        T = set(MB.sigma_set(U))
        rowmask = 0
        for j in range(512):
            if (j >> 3) not in T:
                rowmask |= 1 << j
        cols = [o.cols[8 * i + b] for i in S for b in range(8)]
        dim = 8 * len(S) - rank_columns(cols, rowmask)
        dim_hist[dim] = dim_hist.get(dim, 0) + 1
        if idx in sample_idx:
            d1, _ = o.subspace(S, T)
            sample_checked += 1
            if d1 != dim:
                bad.append({"idx": idx, "reason": "two dim implementations disagree",
                            "d_col": dim, "d_row": d1})
        if kind.startswith("rank_zero"):
            counters["rank_zero"] += 1
            if dim != 0:
                bad.append({"idx": idx, "reason": "rank_zero claimed but dim!=0",
                            "dim": dim, "S": S, "U": U, "kind": kind})
        elif kind.startswith("minw_"):
            counters["minweight"] += 1
            W = int(kind.split("_")[1])
            minw_hist[W] = minw_hist.get(W, 0) + 1
            if dim <= 0 or dim > 22:
                bad.append({"idx": idx, "reason": "minw cut with dim out of range",
                            "dim": dim, "kind": kind})
                continue
            d1, basis = o.subspace(S, T)
            w, bx, _ = o.min_weight(basis, stop_at=30)
            if d1 != dim or w != W or w <= 30:
                bad.append({"idx": idx, "reason": "minweight mismatch",
                            "w": w, "claimed": W, "d1": d1, "dim": dim,
                            "S": S, "U": U})
        elif kind.startswith("OPEN"):
            counters["open"] += 1
            if dim <= 22:
                bad.append({"idx": idx, "reason": "OPEN with dim<=22", "dim": dim})
        else:
            bad.append({"idx": idx, "reason": "unknown kind", "kind": kind})
    dt = time.time() - t0
    rep = {"n_cuts_checked": len(cuts), "counts": counters, "n_bad": len(bad),
           "bad_first": bad[:20], "check_seconds": round(dt, 1),
           "dim_histogram_by_column_rank": {str(k): v for k, v in sorted(dim_hist.items())},
           "minweight_histogram": {str(k): v for k, v in sorted(minw_hist.items())},
           "sample_rechecked_with_row_oracle": sample_checked,
           "sample_disagreements": sum(1 for b in bad if "disagree" in b["reason"])}
    rep["parity_all_columns_odd"] = all(c.bit_count() % 2 == 1 for c in o.cols)

    import spec_lambda as SL
    x = list(SL.witness32())
    y = SL.lam(x)
    xm = int.from_bytes(bytes(x), "little")
    ym = int.from_bytes(bytes(y), "little")
    rep["witness32"] = {"wt_x": SL.bit_weight(x), "wt_y": SL.bit_weight(y),
                        "sum": SL.bit_weight(x) + SL.bit_weight(y),
                        "byte_x": SL.byte_weight(x), "byte_y": SL.byte_weight(y),
                        "x_hex": bytes(x).hex(), "y_hex": bytes(y).hex()}
    rep["witness32_oracle_apply_equal"] = (o.apply(xm) == ym)
    S = [i for i in range(64) if x[i]]
    T = [i for i in range(64) if y[i]]
    U = sorted(MB.SIGMA.index(j) for j in T)
    dim, basis = o.subspace(S, T)
    w, _, _ = o.min_weight(basis, stop_at=30) if dim <= 22 else (None, None, None)
    rep["witness_support_pair"] = {"S": S, "U": U, "T": T, "dim": dim, "minw": w}
    rep["witness_support_cut_in_merged"] = any(
        list(S) == list(s) and list(U) == list(u) for s, u, _ in cuts)

    # replay the master with all union cuts
    h, cell, z = MB.build_master_real()
    for S_, U_, kind in cuts:
        h.addConstr(sum(cell[0][i] for i in S_) + sum(cell[3][j] for j in U_)
                    <= len(S_) + len(U_) - 1)
    h.setOptionValue("time_limit", 90.0)
    t1 = time.time()
    h.run()
    rep["master_replay"] = {"status": h.modelStatusToString(h.getModelStatus()),
                            "objective": h.getInfo().objective_function_value,
                            "dual_bound": h.getInfo().mip_dual_bound,
                            "nodes": h.getInfo().mip_node_count,
                            "seconds": round(time.time() - t1, 1),
                            "n_rows_added": len(cuts)}
    if rep["master_replay"]["status"] == "Optimal":
        vals = list(h.getSolution().col_value)
        S_, U_ = MB.extract_supports(vals, cell)
        rep["master_replay"]["next_S"] = list(S_)
        rep["master_replay"]["next_U"] = list(U_)
        rep["master_replay"]["next_s_plus_t"] = len(S_) + len(U_)

    (HERE / "verify_final_report.json").write_text(json.dumps(rep, indent=2),
                                                   encoding="utf-8")
    print(json.dumps(rep, indent=2))


if __name__ == "__main__":
    main()
