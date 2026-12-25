"""Independent re-check of the merged G3.6 P3 Benders cut list.

For every distinct cut (S,U) in merged_cuts.json:
  * map U -> T = sigma(U);
  * recompute dim W(S,T) by a SECOND implementation that works with the
    restricted COLUMNS of Lambda (mask out rows in T, rank of the 8|S|
    restricted column vectors), not with the row-compressed elimination of
    oracle.py;
  * for kind 'rank_zero*' require dim == 0;
  * for kind 'minw_W*' require dim>0, dim<=22 and the exact Gray-code minimum
    over W(S,T) equals W>30 (so the cut is a valid weight proof for the
    subcube);
  * for kind 'OPEN*' require dim>22 (these are the recorded open subcubes).

Also: verify the parity fact (all 512 columns odd), the 32-witness, the
witness support pair (dim 8, exact minimum 32), and replay the master with
the entire merged cut list to see whether it has become infeasible.

Output: verify_merged_report.json (and printed summary).
"""
from __future__ import annotations

import json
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
    """GF(2) rank of the restricted 512-bit column vectors (independent path)."""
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
    cnt = {"rank_zero": 0, "minweight": 0, "open": 0}
    minw_examples = []
    for idx, (S, U, kind) in enumerate(cuts):
        T = set(MB.sigma_set(U))
        rowmask = 0
        for j in range(512):
            if (j >> 3) not in T:
                rowmask |= 1 << j
        cols = [o.cols[8 * i + b] for i in S for b in range(8)]
        rank = rank_columns(cols, rowmask)
        dim2 = 8 * len(S) - rank
        dim1, basis = o.subspace(S, T)
        if dim1 != dim2:
            bad.append({"idx": idx, "reason": "dim mismatch", "dim1": dim1, "dim2": dim2,
                        "S": S, "U": U, "kind": kind})
            continue
        if kind.startswith("rank_zero"):
            cnt["rank_zero"] += 1
            if dim1 != 0:
                bad.append({"idx": idx, "reason": "rank_zero claimed but dim!=0",
                            "dim": dim1, "S": S, "U": U, "kind": kind})
        elif kind.startswith("minw_"):
            cnt["minweight"] += 1
            W = int(kind.split("_")[1])
            if dim1 == 0 or dim1 > 22:
                bad.append({"idx": idx, "reason": "minw cut with dim 0 or >22",
                            "dim": dim1, "S": S, "U": U, "kind": kind})
                continue
            w, bx, _ = o.min_weight(basis, stop_at=30)
            if w != W or w <= 30:
                bad.append({"idx": idx, "reason": "minweight mismatch",
                            "w": w, "claimed": W, "S": S, "U": U, "kind": kind})
            if len(minw_examples) < 10:
                minw_examples.append({"S": S, "U": U, "dim": dim1, "minw": w})
        elif kind.startswith("OPEN"):
            cnt["open"] += 1
            if dim1 <= 22:
                bad.append({"idx": idx, "reason": "OPEN with dim<=22", "dim": dim1,
                            "S": S, "U": U, "kind": kind})
        else:
            bad.append({"idx": idx, "reason": "unknown kind", "kind": kind})
    dt = time.time() - t0

    rep = {"n_cuts_checked": len(cuts), "counts": cnt, "n_bad": len(bad),
           "bad_first": bad[:20], "check_seconds": round(dt, 1),
           "minweight_examples": minw_examples}

    # parity
    odd = all(c.bit_count() % 2 == 1 for c in o.cols)
    rep["parity_all_columns_odd"] = odd

    # witness32 via the independent SPEC implementation
    import spec_lambda as SL
    x = list(SL.witness32())
    y = SL.lam(x)
    rep["witness32"] = {"wt_x": SL.bit_weight(x), "wt_y": SL.bit_weight(y),
                        "sum": SL.bit_weight(x) + SL.bit_weight(y),
                        "byte_x": SL.byte_weight(x), "byte_y": SL.byte_weight(y),
                        "x_hex": bytes(x).hex(), "y_hex": bytes(y).hex()}
    xm = int.from_bytes(bytes(x), "little")
    ym = int.from_bytes(bytes(y), "little")
    rep["witness32_oracle_apply_equal"] = (o.apply(xm) == ym)
    S = [i for i in range(64) if x[i]]
    T = [i for i in range(64) if y[i]]
    U = sorted(set(MB.SIGMA.index(j) for j in T))
    d, basis = o.subspace(S, T)
    w, _, _ = o.min_weight(basis, stop_at=30) if d <= 22 else (None, None, None)
    rep["witness_support_pair"] = {"S": S, "U": U, "T": T, "dim": d, "minw": w}
    rep["witness_support_cut_in_merged"] = any(
        list(S) == s and list(U) == u for s, u, _ in cuts)

    # replay the master with all cuts
    h, cell, z = MB.build_master_real()
    for S_, U_, kind in cuts:
        h.addConstr(sum(cell[0][i] for i in S_) + sum(cell[3][j] for j in U_)
                    <= len(S_) + len(U_) - 1)
    h.setOptionValue("time_limit", 120.0)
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

    (HERE / "verify_merged_report.json").write_text(json.dumps(rep, indent=2),
                                                     encoding="utf-8")
    print(json.dumps(rep, indent=2))


if __name__ == "__main__":
    main()
