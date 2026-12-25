"""Enumerate optimal activity patterns of the MDS relaxation and test GF(256) realizability.

Activity vector = support tuple (S0,S1,S2,S3) where Sl=supp(A_l x), A_l = M_0...M_{l-1}
(so A_3=A and byte weight is |S0|+|S3|).  The activity MILP (G3.3) is a sound relaxation.
We enumerate its optimal (weight-20) activity patterns by no-good cuts and for each ask
whether a real GF(256) x with exactly those supports exists (linear algebra).

WLOG a0[0]=1 (C4^3 translations preserve A and weight and act transitively on cells).
"""
import json, sys, time
from pathlib import Path
from datetime import datetime, timezone

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "_pydeps"))
import highspy
# reuse index formula from core
from g36_algebra_core import idx, MULT, gf_inv, wt


def build_matrices():
    """Return T[l] (l=1..3): 64x64 matrices over GF256, y=T x, for state l after modes 0..l-1."""
    T = {}
    for l in (1, 2, 3):
        mat = [[0] * 64 for _ in range(64)]
        for j in range(64):
            e = [0] * 64
            e[j] = 1
            # apply modes 0..l-1
            v = e
            from g36_algebra_core import mode_apply
            for m in range(l):
                v = mode_apply(v, m)
            for i in range(64):
                mat[i][j] = v[i]
        T[l] = mat
    return T


TMAT = None


def rank_nullspace(rows, ncols):
    """rows: m x ncols GF256. Returns (rank, basis vectors)."""
    rows = [r[:] for r in rows]
    piv = []
    r = 0
    for c in range(ncols):
        p = None
        for i in range(r, len(rows)):
            if rows[i][c]:
                p = i
                break
        if p is None:
            continue
        rows[r], rows[p] = rows[p], rows[r]
        inv = gf_inv(rows[r][c])
        rows[r] = [MULT[inv][v] for v in rows[r]]
        for i in range(len(rows)):
            if i != r and rows[i][c]:
                f = rows[i][c]
                rows[i] = [rows[i][j] ^ MULT[f][rows[r][j]] for j in range(ncols)]
        piv.append(c)
        r += 1
        if r == len(rows):
            break
    free = [c for c in range(ncols) if c not in piv]
    basis = []
    for fc in free:
        v = [0] * ncols
        v[fc] = 1
        for i, pc in enumerate(piv):
            v[pc] = rows[i][fc]
        basis.append(v)
    return r, basis


def realizable(S):
    """S = list of 4 support bitmasks (as lists of positions). Return (bool, dim, info)."""
    S0 = S[0]
    cols = list(S0)
    rows = []
    for l in (1, 2, 3):
        for i in range(64):
            if i not in S[l]:
                rows.append([TMAT[l][i][j] for j in cols])
    rk, basis = rank_nullspace(rows, len(cols))
    dim = len(cols) - rk
    if dim == 0:
        return False, dim, {}
    # full support in S0: for each coordinate c there exists basis vector with nonzero at c?
    # A generic linear combination has full support iff each coordinate is nonzero on some basis vector
    # (the zero set of a nonzero linear functional is a proper subspace; union of <=len(cols) hyperplanes
    #  cannot cover GF(256)^dim when dim>=1 IF field size > number of hyperplanes).
    full = all(any(b[k] for b in basis) for k in range(len(cols)))
    if not full:
        return False, dim, {"reason": "some S0 coordinate identically zero on solution space"}
    # construct one full-support witness: random linear combos until all coords nonzero (deterministic tries)
    import random
    rng = random.Random(12345)
    for _ in range(200):
        x = [0] * 64
        for b in basis:
            c = rng.randrange(256)
            if c:
                for k, j in enumerate(cols):
                    x[j] ^= MULT[c][b[k]]
        if all(x[j] for j in cols):
            # verify
            v = x
            from g36_algebra_core import mode_apply
            for l in (1, 2, 3):
                v = mode_apply(v, l - 1)
                assert sorted(z for z in range(64) if v[z]) == S[l], (l, "support mismatch")
            return True, dim, {"x_hex": bytes(x).hex(), "wt_byte_layers": [len(s) for s in S]}
    return False, dim, {"reason": "no full-support witness found by deterministic random trials"}


def main():
    global TMAT
    import g36_algebra_core as core
    TMAT = build_matrices()
    maxn = int(sys.argv[1]) if len(sys.argv) > 1 else 300
    tlim = float(sys.argv[2]) if len(sys.argv) > 2 else 120.0
    tag = sys.argv[3] if len(sys.argv) > 3 else "w20"
    cap = int(sys.argv[4]) if len(sys.argv) > 4 else 20

    h = highspy.Highs()
    h.setOptionValue("output_flag", False)
    h.setOptionValue("threads", 1)
    h.setOptionValue("random_seed", 1)
    cell = []
    for layer in range(4):
        cell.append([h.addVariable(lb=0, ub=1, obj=(1 if layer in (0, 3) else 0),
                                   type=highspy.HighsVarType.kInteger, name=f"a{layer}_{p:02d}")
                     for p in range(64)])
    z = []
    for layer in range(3):
        z.append([h.addVariable(lb=0, ub=1, obj=0, type=highspy.HighsVarType.kInteger,
                                name=f"z{layer}_{l:02d}") for l in range(16)])
    h.changeColBounds(cell[0][0].index, 1, 1)
    for layer in range(3):
        for line in range(16):
            sz = z[layer][line]
            ins = [cell[layer][idx(layer, line, row)] for row in range(4)]
            outs = [cell[layer + 1][idx(layer, line, row)] for row in range(4)]
            for v in ins + outs:
                h.addConstr(v - sz <= 0)
            h.addConstr(sum(ins) + sum(outs) - 5 * sz >= 0)
    h.addConstr(sum(cell[0]) + sum(cell[3]) <= cap)
    h.addConstr(sum(cell[3]) >= 1)

    allvars = [c for layer in cell for c in layer] + [c for layer in z for c in layer]
    patterns = []
    t0 = time.time()
    stop = False
    while len(patterns) < maxn and time.time() - t0 < tlim:
        h.setOptionValue("time_limit", max(5.0, tlim - (time.time() - t0)))
        h.run()
        st = h.getModelStatus()
        if h.modelStatusToString(st) != "Optimal":
            break
        sol = h.getSolution()
        vals = [round(sol.col_value[v.index]) for v in allvars]
        S = [sorted(p for p in range(64) if vals[layer * 64 + p]) for layer in range(4)]
        zz = vals[256:304]
        # no-good on full (cell,z) pattern
        pat = vals
        h.addConstr(sum((v if pv == 0 else 1 - v) for v, pv in zip(allvars, pat)) >= 1)
        ok, dim, info = realizable(S)
        patterns.append({"supports": S, "realizable": ok, "dim": dim, "info": info})
        print(len(patterns), "obj", sum(S[0]) + sum(S[3]), "realizable", ok, "dim", dim,
              "s", [len(s) for s in S], flush=True)
    dt = time.time() - t0
    out = {"time": datetime.now(timezone.utc).isoformat(), "cap": cap, "wlog_a0_0_eq_1": True,
           "enumerated": len(patterns), "time_seconds": dt, "stop_reason": "count" if len(patterns) >= maxn else ("time" if dt >= tlim else "milp status not optimal"),
           "patterns": patterns}
    (HERE / f"activity_enum_{tag}.json").write_text(json.dumps(out, indent=1), encoding="utf-8")
    print("done", len(patterns), dt, out["stop_reason"])


if __name__ == "__main__":
    main()
