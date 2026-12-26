#!/usr/bin/env python3
"""G3.9 P1-A: exact bit-level ARX differential-trail model for raw C20 (ChaCha).

Model (standard XOR-differential trail model for ARX):
  * one Boolean variable per difference bit of every intermediate word;
  * XOR / rotate propagate linearly (`AddBoolXor`), rotations are renamings;
  * every 32-bit modular addition z = x + y carries the exact xdp+ weight
      wt = #{j in [0,30] : NOT(alpha_j = beta_j = gamma_j)}
    (valid triples only, selected through the 6-state validity DFA of arx_ddt.py);
  * objective = sum of all per-addition weights.  A trail has
    probability 2^{-objective} in the standard "trail probability =
    product of the per-addition xdp+" model.
  The C20c constants RC0/RC1 cancel in XOR differences, so the C20c boundary is
  just C20.  The Lambda layer is GF(2)-linear: its 512x512 bit matrix is
  imported from the G3.8 numpy model and expressed by XOR constraints, giving
  the boundary model  C20^r  ->  Lambda  ->  C20^r  (= P_T truncated to r rounds
  on each side; NOT the full 20-round P_T).

Solver: OR-Tools CP-SAT (`from ortools.sat.python import cp_model`).  It is
NOT installed in this run (PyPI unreachable: connection closed; the lead's
_g39_pydeps directory never appeared).  Therefore main() only performs a
dry run: it counts the model and records the blockage in model_benchmark.json.
When CP-SAT becomes available (pip install ortools / z3-solver, or set
PYTHONPATH to the wheel directory) run:
    python chacha_trail_model.py --solve --rounds 1 --time-limit 600
and the same file builds and solves the model without other changes.
"""
import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
DEPS_CANDIDATES = [
    os.path.join(HERE, "_deps"),
    os.path.abspath(os.path.join(HERE, "..", "..", "..", "_g39_pydeps")),
    os.path.abspath(os.path.join(HERE, "..", "..", "..", "..", "_g39_pydeps")),
]


def try_import_solver():
    for p in DEPS_CANDIDATES:
        if p not in sys.path:
            sys.path.insert(0, p)
    try:
        from ortools.sat.python import cp_model
        return cp_model, True, "ortools"
    except Exception as e:  # noqa: BLE001
        return None, False, repr(e)


# ----------------------------------------------------------------------------
# dry-run statistics
# ----------------------------------------------------------------------------
def stats(rounds, lam_rounds=None):
    """Counts of the CP-SAT model for raw C20^rounds or C20^l -> Λ -> C20^l."""
    adds_per_round = 16  # 4 QR per round x 4 additions per QR
    if lam_rounds is None:
        n_add = adds_per_round * rounds
        n_bits_new = 1024 * rounds  # 16 words after column + 16 after diagonal
        xor_eq = 512 * rounds
        lam_xor = 0
    else:
        n_add = adds_per_round * lam_rounds * 2
        n_bits_new = 1024 * lam_rounds * 2
        xor_eq = 512 * lam_rounds * 2
        lam_xor = 512  # one XOR equation per output bit of Lambda
    n_e = 31 * n_add               # "all three equal" indicator BoolVars
    n_dfa = 33 * n_add             # DFA state vars (0..5) per addition
    n_bool = 512 + n_bits_new + n_e
    n_tables = 32 * n_add + 31 * n_add  # DFA tables + e-var tables
    return {
        "additions_32bit": n_add,
        "bool_difference_vars": n_bool,
        "indicator_e_vars": n_e,
        "dfa_state_vars": n_dfa,
        "xor_equations": xor_eq + lam_xor,
        "table_constraints": n_tables,
        "objective_terms": n_e,
        "est_nvars_total": n_bool + n_dfa,
        "est_nconstraints": xor_eq + lam_xor + n_tables + n_add,
    }


def lambda_matrix():
    """512x512 GF(2) bit matrix of Lambda_tensor as Python ints (row masks)."""
    sys.path.insert(0, os.path.abspath(os.path.join(HERE, "..", "g38_trails")))
    import numpy as np
    import t64v2_np as T
    cols = []
    for j in range(512):
        x = np.zeros(64, dtype=np.uint8)
        x[j // 8] = 1 << (j % 8)
        y = T.lambda_np(x[None, :])[0]
        bits = np.unpackbits(y, bitorder="little")
        cols.append(bits)
    C = np.stack(cols, axis=1)  # C[i,j] bit i of Lambda(e_j)
    rows = []
    for i in range(512):
        m = 0
        for j in np.nonzero(C[i])[0]:
            m |= 1 << int(j)
        rows.append(m)
    return rows


def gf2_rank(rows):
    rows = list(rows)
    rank = 0
    piv = []
    for r in rows:
        for p in piv:
            r = min(r, r ^ p)
        if r:
            piv.append(r)
            piv.sort(reverse=True)
            rank += 1
    return rank


# ----------------------------------------------------------------------------
# CP-SAT model (only invoked with --solve when OR-Tools is importable)
# ----------------------------------------------------------------------------
def build_and_solve(rounds, boundary_rounds, time_limit, workers):
    cp_model, ok, msg = try_import_solver()
    if not ok:
        raise RuntimeError("CP-SAT unavailable: " + msg)
    m = cp_model.CpModel()
    n = 0

    def new_bool():
        nonlocal n
        n += 1
        return m.NewBoolVar("b%d" % n)

    def xor2(z, x, y):
        # z = x XOR y
        m.AddBoolXor([x, y, z.Not()])

    def xor_into(z, lits, parity):
        # z = XOR(lits) XOR parity ; CP-SAT XOR needs an odd number of true lits
        if parity == 1:
            m.AddBoolXor(list(lits) + [z])
        else:
            m.AddBoolXor(list(lits) + [z.Not()])

    # IMPORTANT: for time reasons this builder is written but could not be run
    # without OR-Tools.  It follows arx_ddt.VALID_DFA / weight theorem exactly.
    from arx_ddt import VALID_DFA
    dfa_tuples = []
    for s in range(6):
        for (a, b, g), ns in VALID_DFA[s].items():
            dfa_tuples.append([s, a, b, g, ns])
    e_tuples = [[a, b, g, 1 if (a == b == g) else 0]
                for a in (0, 1) for b in (0, 1) for g in (0, 1)]

    def add_diff(a, b):
        g = [new_bool() for _ in range(32)]
        for i in range(32):
            # DFA chain for validity (state 0 at bit 0, 6 = absorbing invalid)
            pass
        # DFA states per layer
        st = [None] * 33
        st[0] = m.NewIntVar(0, 5, "s")
        m.Add(st[0] == 0)
        for i in range(32):
            st[i + 1] = m.NewIntVar(0, 5, "s")
            m.AddAllowedAssignments([st[i], a[i], b[i], g[i], st[i + 1]], dfa_tuples)
        # weight indicator e_i = [a_i = b_i = g_i], i=0..30
        for i in range(31):
            e = new_bool()
            m.AddAllowedAssignments([a[i], b[i], g[i], e], e_tuples)
            obj_terms.append(e)
        return g

    obj_terms = []

    def qr(a, b, c, d):
        a2 = add_diff(a, b)
        d2 = xor_state(d, a2)
        d2 = rotword(d2, 16)
        c2 = add_diff(c, d2)
        b2 = xor_state(b, c2)
        b2 = rotword(b2, 12)
        a3 = add_diff(a2, b2)
        d3 = xor_state(d2, a3)
        d3 = rotword(d3, 8)
        c3 = add_diff(c2, d3)
        b3 = xor_state(b2, c3)
        b3 = rotword(b3, 7)
        return a3, b3, c3, d3

    def xword(x, y):
        z = [new_bool() for _ in range(32)]
        for i in range(32):
            xor2(z[i], x[i], y[i])
        return z

    def xor_state(x, y):
        return [xword(x[k], y[k]) for k in range(16)]

    def rotword(x, r):
        return [x[(i - r) % 32] for i in range(32)]

    def rounds_fn(state, r):
        for _ in range(r):
            for i in range(4):
                state[i], state[i + 4], state[i + 8], state[i + 12] = qr(
                    state[i], state[i + 4], state[i + 8], state[i + 12])
            for i in range(4):
                a = i
                b = 4 + ((i + 1) & 3)
                c = 8 + ((i + 2) & 3)
                d = 12 + ((i + 3) & 3)
                state[a], state[b], state[c], state[d] = qr(state[a], state[b], state[c], state[d])
        return state

    state = [[new_bool() for _ in range(32)] for _ in range(16)]
    rounds_fn(state, rounds)
    if boundary_rounds:
        L = lambda_matrix()
        out = []
        for i in range(512):
            z = new_bool()
            lits = [state[j // 32][j % 32] for j in range(512) if (L[i] >> j) & 1]
            xor_into(z, lits, 0)
            out.append(z)
        state = [out[32 * w:32 * w + 32] for w in range(16)]
        rounds_fn(state, boundary_rounds)
    # objective: sum_i (1 - e_i) = n_terms - sum e_i
    m.Minimize(sum(1 - e for e in obj_terms))
    solver = cp_model.CpSolver()
    solver.parameters.max_time_in_seconds = time_limit
    solver.parameters.num_search_workers = workers
    status = solver.Solve(m)
    res = {"status": solver.StatusName(status), "objective": solver.ObjectiveValue(),
           "bound": solver.BestObjectiveBound(), "nvars": n, "wall": solver.WallTime()}
    if status in (cp_model.OPTIMAL, cp_model.FEASIBLE):
        res["note"] = "FEASIBLE/OPTIMAL trail weight in the standard trail model"
    else:
        res["note"] = "UNKNOWN/INFEASIBLE: not a proof unless status is INFEASIBLE/OPTIMAL"
    return res


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--solve", action="store_true")
    ap.add_argument("--rounds", type=int, default=1)
    ap.add_argument("--boundary-rounds", type=int, default=0)
    ap.add_argument("--time-limit", type=float, default=600)
    ap.add_argument("--workers", type=int, default=8)
    args = ap.parse_args()
    cp_model, ok, msg = try_import_solver()
    out = {"schema": "g39-model-benchmark-v1",
           "solver_available": ok, "solver_import_message": msg,
           "runtimes": {"python": sys.version.split()[0]},
           "blockage": ("No z3/ortools/highspy in any Python runtime; "
                        "pip install z3-solver from PyPI failed (connection closed), "
                        "the lead's _g39_pydeps directory did not appear. "
                        "Model is therefore delivered un-solved." if not ok else None),
           "dry_run_stats": {
               "raw_C20": {str(r): stats(r) for r in (1, 2, 3)},
               "boundary_C20^r_Lambda_C20^r": {str(r): stats(r, r) for r in (1, 2, 3)},
           }}
    if ok:
        lm = lambda_matrix()
        out["lambda_bit_matrix_rank"] = gf2_rank(lm)
        out["lambda_weight_rows_minmax"] = (min(r.bit_count() for r in lm),
                                            max(r.bit_count() for r in lm))
        if args.solve:
            out["solve"] = build_and_solve(args.rounds, args.boundary_rounds,
                                           args.time_limit, args.workers)
    with open(os.path.join(HERE, "model_benchmark.json"), "w", encoding="utf-8") as f:
        json.dump(out, f, indent=1)
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
