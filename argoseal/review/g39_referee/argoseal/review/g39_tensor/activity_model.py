#!/usr/bin/env python3
"""G3.9 P1-B: byte-activity relaxation of Lambda_tensor, 3 sequential MDS transitions.

Model (same as the corrected G3.3 48-line model; restated here as the reference
model for this report):
  layers S0..S3 pre-sigma; a[l,i] in {0,1} (byte i of S_l nonzero);
  z[l,q] in {0,1} for the 16 lines of mode l; for line q with ii=ids(l,q):
      a[l,i] <= z[l,q]; z[l,q] <= sum_{i in ii} a[l,i]; a[l+1,i] <= z[l,q];
      sum_in a + sum_out a - 5 z[l,q] >= 0        (MDS branch number 5)
  objective min sum_i a[0,i] + sum_i a[3,i]; optional a[0,0]=1 (WLOG).
Every real byte vector x induces a feasible pattern with objective
wt_byte(x)+wt_byte(Lambda x), hence the MILP optimum is a lower bound for
B_byte(Lambda).  G3.3/G3.4 solved this model with HiGHS/CP-SAT: optimum 20 and
K=19 infeasible (solver-certified, not re-run here: highspy/ortools were not
installed in this G3.9 environment).

This script only needs highspy if actually solved.  It also exposes
verify_pattern() used to check witnesses against the 48 line conditions.
"""
import json, os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, HERE)
import tensor_core as T


def verify_pattern(a, z=None):
    """Pure-python check of the 48 line conditions for a 4x64 activity pattern."""
    if z is None:
        z = [[1 if any(a[l][i] for i in T.ids(l, q)) else 0 for q in range(16)] for l in range(3)]
    bad = []
    for l in range(3):
        for q in range(16):
            ii = T.ids(l, q)
            s = sum(a[l][i] for i in ii)
            t = sum(a[l + 1][i] for i in ii)
            if z[l][q] != (1 if s else 0):
                bad.append([l, q, "z!=OR"])
            if z[l][q] == 0 and t:
                bad.append([l, q, "out nonzero under z=0"])
            if z[l][q] == 1 and s + t < 5:
                bad.append([l, q, "s+t<5"])
    return {"ok": not bad, "bad": bad}


def build_highs(K=None, fix0=True, layer_bounds=None):
    """Build the MILP with highspy (only if installed). layer_bounds: list of (l, lo, hi)."""
    import highspy
    import numpy as np
    NV = 256 + 48
    h = highspy.Highs()
    h.setOptionValue("output_flag", False)
    h.addVars(NV, np.zeros(NV), np.ones(NV))
    for j in range(NV):
        h.changeColIntegrality(j, highspy.HighsVarType.kInteger)
    for i in range(64):
        h.changeColCost(i, 1.0); h.changeColCost(192 + i, 1.0)
    rows = []
    def add(idx, val, lo, hi):
        rows.append((idx, val, lo, hi))
    if fix0:
        add([0], [1.0], 1.0, 1.0)
    if K is not None:
        add(list(range(64)) + list(range(192, 256)), [1.0] * 128, -highspy.kHighsInf, float(K))
    for l, lo, hi in (layer_bounds or []):
        add(list(range(l * 64, l * 64 + 64)), [1.0] * 64, float(lo), float(hi))
    for l in range(3):
        for q in range(16):
            ii = T.ids(l, q)
            ain = [l * 64 + i for i in ii]; aout = [(l + 1) * 64 + i for i in ii]
            z = 256 + l * 16 + q
            for v in ain:
                add([v, z], [1.0, -1.0], -highspy.kHighsInf, 0.0)
            add([z] + ain, [-1.0] + [1.0] * 4, 0.0, highspy.kHighsInf)
            for v in aout:
                add([v, z], [1.0, -1.0], -highspy.kHighsInf, 0.0)
            add(ain + aout + [z], [1.0] * 8 + [-5.0], 0.0, highspy.kHighsInf)
    starts = np.zeros(len(rows) + 1, dtype=np.int32)
    idx = []; val = []; lo = []; hi = []
    for r, (ii, vv, a, b) in enumerate(rows):
        starts[r] = len(idx); idx.extend(ii); val.extend(vv); lo.append(a); hi.append(b)
    starts[len(rows)] = len(idx)
    h.addRows(len(rows), np.array(lo), np.array(hi), len(idx), starts,
              np.array(idx, dtype=np.int32), np.array(val, dtype=np.float64))
    return h


if __name__ == "__main__":
    # verify the report witnesses against the 48 line conditions
    import paths_and_bounds as P  # noqa
    d = json.load(open(os.path.join(HERE, "paths_and_bounds.json"), encoding="utf-8"))
    for name, v in d["witness_profiles"].items():
        a = [[int(c) for c in row] for row in v["activity_patterns"]]
        r = verify_pattern(a)
        assert r["ok"], (name, r)
    print("all witness patterns satisfy the 48 line conditions")
    try:
        import highspy
        print("highspy available:", highspy.Highs().version())
    except Exception as e:
        print("highspy NOT available in this environment:", repr(e))
