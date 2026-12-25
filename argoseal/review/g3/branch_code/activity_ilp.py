"""Sound MDS-line activity relaxation for B_byte(Lambda), solved as an ILP.

Lambda = sigma o A, A=M (mode0) then M (mode1) then M (mode2).  sigma is an
output-coordinate permutation, so wt(sigma(z))=wt(z) for every z.  Therefore
B_byte(Lambda)=min_{x!=0} wt(x)+wt(Ax).  This script proves a lower bound using
only the necessary MDS line inequalities at the three real transitions.

For a 4-byte MDS line with s,t nonzero-byte counts,
    (s,t)=(0,0)  or  s,t>=1 and s+t>=5.
Binary cell-activity variables and binary line-activity variables encode this.
The ILP is a RELAXATION: every actual field-valued input gives a feasible
activity vector.  Its minimum is therefore a valid lower bound.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from datetime import datetime, timezone

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "_pydeps"))
import highspy

HERE = Path(__file__).resolve().parent


def idx(mode, line, row):
    if mode == 0:   # vary first tensor index i
        return 16 * row + 4 * (line >> 2) + (line & 3)
    if mode == 1:   # vary second tensor index j
        return 16 * (line >> 2) + 4 * row + (line & 3)
    # mode 2: vary third tensor index k
    return 16 * (line >> 2) + 4 * (line & 3) + row


def main():
    numeric_args = [a for a in sys.argv[1:] if not a.startswith("--")]
    cap = int(numeric_args[0]) if numeric_args else None
    enforce_wlog = "--no-wlog" not in sys.argv
    h = highspy.Highs()
    h.setOptionValue("output_flag", True)
    h.setOptionValue("time_limit", 120.0)
    h.setOptionValue("threads", 4)
    h.setOptionValue("random_seed", 1)

    cell = []  # cell[layer][position]
    for layer in range(4):
        cell.append([h.addVariable(lb=0, ub=1, obj=(1 if layer in (0, 3) else 0),
                                   type=highspy.HighsVarType.kInteger,
                                   name=f"a{layer}_{p:02d}")
                     for p in range(64)])
    z = []
    for layer in range(3):
        z.append([h.addVariable(lb=0, ub=1, obj=0,
                                type=highspy.HighsVarType.kInteger,
                                name=f"z{layer}_{line:02d}")
                  for line in range(16)])

    # WLOG: a0[0]=1. Axial cyclic translations preserve byte weight of both
    # input and output and act transitively on the 64 cells.
    if enforce_wlog:
        h.changeColBounds(cell[0][0].index, 1, 1)

    for layer in range(3):
        for line in range(16):
            sz = z[layer][line]
            ins = [cell[layer][idx(layer, line, row)] for row in range(4)]
            outs = [cell[layer + 1][idx(layer, line, row)] for row in range(4)]
            for v in ins + outs:
                h.addConstr(v - sz <= 0)
            h.addConstr(sum(ins) + sum(outs) - 5 * sz >= 0)

    # nonzero output is implied by a0[0]=1 and invertibility, hence by MDS
    # constraints; state it explicitly as well.
    h.addConstr(sum(cell[3]) >= 1)
    if cap is not None:
        h.addConstr(sum(cell[0]) + sum(cell[3]) <= cap)

    print("built vars", h.getNumCol(), "rows", h.getNumRow(), flush=True)
    h.run()
    st = h.getModelStatus()
    status = h.modelStatusToString(st)
    info = h.getInfo()
    sol = h.getSolution()
    result = {
        "time_utc": datetime.now(timezone.utc).isoformat(),
        "status": status,
        "objective": info.objective_function_value,
        "mip_gap": info.mip_gap,
        "mip_dual_bound": info.mip_dual_bound,
        "nodes": info.mip_node_count,
        "rows": h.getNumRow(),
        "cols": h.getNumCol(),
        "cap": cap,
        "wlog_a0_0_eq_1": enforce_wlog,
        "input_wt": None,
        "output_wt": None,
        "a0": None,
        "a3": None,
    }
    if status in ("Optimal", "Time limit reached") and len(sol.col_value) == h.getNumCol():
        x0 = [round(sol.col_value[cell[0][p].index]) for p in range(64)]
        x3 = [round(sol.col_value[cell[3][p].index]) for p in range(64)]
        result["input_wt"] = sum(x0)
        result["output_wt"] = sum(x3)
        result["a0"] = "".join(map(str, x0))
        result["a3"] = "".join(map(str, x3))
        result["a1_wt"] = sum(round(sol.col_value[cell[1][p].index]) for p in range(64))
        result["a2_wt"] = sum(round(sol.col_value[cell[2][p].index]) for p in range(64))
    if enforce_wlog:
        outname = "activity_ilp_result.json" if cap is None else f"activity_ilp_K{cap}_result.json"
    else:
        outname = "activity_ilp_nowlog_result.json" if cap is None else f"activity_ilp_K{cap}_nowlog_result.json"
    (HERE / outname).write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps(result, indent=2), flush=True)


if __name__ == "__main__":
    main()
