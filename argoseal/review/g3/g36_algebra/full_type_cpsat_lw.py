"""CP-SAT aggregate relaxation with full line types + Loomis-Whitney projection inequality.

For a state S_l (subset of [4]^3) with n_{l-1} lines in direction l-1 meeting it and n_l lines
in direction l meeting it:  |S_l|^2 <= n_{l-1} n_l  (Loomis-Whitney), and |S_l| <= 4 n.
Combined with the exact per-line type table this is still sound and stronger than the pure
line-type aggregate.  Records the optimum (a lower bound candidate).
"""
import json, sys, time
from pathlib import Path
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "_pydeps"))
from ortools.sat.python import cp_model
from full_type_relaxation import load_types


def main(tlim=150.0):
    types, src = load_types()
    T = len(types)
    model = cp_model.CpModel()
    cnt = [[model.NewIntVar(0, 16, f"c{l}_{i}") for i in range(T)] for l in range(3)]
    for l in range(3):
        model.Add(sum(cnt[l]) == 16)
    n = [model.NewIntVar(0, 16, f"n{l}") for l in range(3)]
    for l in range(3):
        model.Add(n[l] == sum(cnt[l][i] for i in range(T) if types[i] != (0, 0, 0, 0)))
    # state weights from each side, require equality
    sB = []
    bB = []
    for l in range(4):
        sB.append(model.NewIntVar(0, 64, f"S{l}"))
        bB.append(model.NewIntVar(0, 512, f"B{l}"))
    for l in range(3):
        model.Add(sB[l] == sum(types[i][0] * cnt[l][i] for i in range(T)))
        model.Add(sB[l + 1] == sum(types[i][1] * cnt[l][i] for i in range(T)))
        model.Add(bB[l] == sum(types[i][2] * cnt[l][i] for i in range(T)))
        model.Add(bB[l + 1] == sum(types[i][3] * cnt[l][i] for i in range(T)))
    model.Add(sB[0] >= 1)
    model.Add(sB[3] >= 1)
    # state l is met by transition l (right lines) and transition l-1 (left lines)
    for l in range(4):
        ns = []
        if l >= 1:
            ns.append(n[l - 1])
        if l <= 2:
            ns.append(n[l])
        for nn in ns:
            model.Add(sB[l] <= 4 * nn)
        if l in (1, 2):
            prod = model.NewIntVar(0, 256, f"prod{l}")
            model.AddMultiplicationEquality(prod, [n[l - 1], n[l]])
            model.Add(sB[l] * sB[l] <= prod)
    model.Minimize(bB[0] + bB[3])
    solver = cp_model.CpSolver()
    solver.parameters.max_time_in_seconds = tlim
    solver.parameters.num_search_workers = 4
    st = solver.Solve(model)
    out = {"status": solver.StatusName(st), "objective": solver.ObjectiveValue() if st in (cp_model.OPTIMAL, cp_model.FEASIBLE) else None,
           "bound": solver.BestObjectiveBound(), "wall": solver.WallTime(), "n_types": T, "type44_source": src,
           "time_limit": tlim}
    if st in (cp_model.OPTIMAL, cp_model.FEASIBLE):
        out["S"] = [solver.Value(x) for x in sB]
        out["B"] = [solver.Value(x) for x in bB]
        out["n"] = [solver.Value(x) for x in n]
        out["counts"] = {str(l): {str(types[i]): solver.Value(cnt[l][i]) for i in range(T) if solver.Value(cnt[l][i]) and types[i] != (0, 0, 0, 0)} for l in range(3)}
    print(json.dumps(out, indent=1))
    (HERE / "full_type_cpsat_lw.json").write_text(json.dumps(out, indent=1))


if __name__ == "__main__":
    main(float(sys.argv[1]) if len(sys.argv) > 1 else 150.0)
