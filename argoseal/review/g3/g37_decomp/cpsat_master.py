"""Fresh-model CP-SAT implementation of the byte-activity master.

Each solve builds a NEW CpModel/CpSolver from all accumulated cuts.
Repeated Solve() on a mutated OR-Tools CpModel was found in a smoke run to
return candidates that violated newly added rows; that unsafe incremental
behaviour is deliberately not used.
"""
from __future__ import annotations
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
G3 = HERE.parents[1] / "g3"
if str(G3 / "_pydeps") not in sys.path:
    sys.path.insert(0, str(G3 / "_pydeps"))

from ortools.sat.python import cp_model
from strong_lib import LINE_INDEX


class CPSATMaster:
    def __init__(self, workers=4, seed=1):
        self.workers = workers
        self.seed = seed
        self.cut_list = []

    def add_support_cut(self, layer_supports):
        S = tuple((layer, tuple(sorted(ps))) for layer, ps in sorted(layer_supports.items()))
        self.cut_list.append(S)

    def _build(self):
        m = cp_model.CpModel()
        cell = [[m.NewBoolVar(f"a{l}_{p:02d}") for p in range(64)]
                for l in range(4)]
        z = [[m.NewBoolVar(f"z{l}_{q:02d}") for q in range(16)]
             for l in range(3)]
        m.Add(cell[0][0] == 1)
        for l in range(3):
            for q in range(16):
                sz = z[l][q]
                ins = [cell[l][p] for p in LINE_INDEX[l][q]]
                outs = [cell[l + 1][p] for p in LINE_INDEX[l][q]]
                for v in ins + outs:
                    m.Add(v <= sz)
                m.Add(sum(ins) + sum(outs) >= 5 * sz)
        m.Add(sum(cell[0]) + sum(cell[3]) >= 20)
        m.Add(sum(cell[0]) + sum(cell[3]) <= 30)
        m.Minimize(sum(cell[0]) + sum(cell[3]))
        for S in self.cut_list:
            m.Add(sum(cell[l][p] for l, ps in S for p in ps)
                  <= sum(len(ps) for _, ps in S) - 1)
        return m, cell

    def solve(self, time_limit=60.0):
        model, cell = self._build()
        solver = cp_model.CpSolver()
        solver.parameters.num_search_workers = self.workers
        solver.parameters.random_seed = self.seed
        solver.parameters.max_time_in_seconds = float(time_limit)
        status = solver.Solve(model)
        name = solver.StatusName(status)
        if name == "OPTIMAL":
            supports = tuple(tuple(p for p in range(64) if solver.Value(cell[l][p]))
                             for l in range(4))
            return "Optimal", solver.ObjectiveValue(), solver.BestObjectiveBound(), supports
        if name == "INFEASIBLE":
            return "Infeasible", None, None, None
        return name, None, None, None
