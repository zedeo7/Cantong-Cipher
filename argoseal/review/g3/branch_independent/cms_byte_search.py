"""Independent byte-weight bound search for Lambda with CryptoMiniSat.

The model uses native GF(2) XOR clauses for the entire 512-bit linear map
(so there is no 8-bit Tseitin blow-up), byte-nonzero indicator variables,
and a PySAT sequential-counter cardinality encoding for total byte weight.

Usage: cms_byte_search.py K [timeout_s] [threads] [encoding]
"""
from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PYDEPS = HERE.parent / "_pydeps"
DEPS = HERE / "_deps"
os.add_dll_directory(str(DEPS))
os.add_dll_directory(str(PYDEPS))
sys.path.insert(0, str(PYDEPS))
sys.path.insert(0, str(DEPS))
sys.path.insert(0, str(HERE))

import pycryptosat
from pysat.card import CardEnc, EncType
import lambda_independent as L


def var_x(j, b):
    return 1 + j * 8 + b


def var_y(i, b):
    return 1 + 512 + i * 8 + b


def var_nx(j):
    return 1 + 1024 + j


def var_ny(i):
    return 1 + 1024 + 64 + i


BASE_VARS = 1 + 1024 + 128 - 1  # highest variable number = 1152


def build(k, encoding_name="seqcounter", fix_first=1, threads=1):
    A = L.byte_matrix()
    solver = pycryptosat.Solver(threads=threads, verbose=1)
    # 512 native XOR clauses: one per output bit.
    for i in range(64):
        for b in range(8):
            xs = []
            for j in range(64):
                c = A[i][j]
                if c == 0:
                    continue
                for ib in range(8):
                    if (L.gf_mul(c, 1 << ib) >> b) & 1:
                        xs.append(var_x(j, ib))
            # y_{i,b} = XOR(xs), i.e. XOR(xs, y_{i,b}) = 0
            solver.add_xor_clause(xs + [var_y(i, b)], False)
    # nonzero indicator definitions, both directions
    for j in range(64):
        bits = [var_x(j, b) for b in range(8)]
        for v in bits:
            solver.add_clause([-v, var_nx(j)])
        solver.add_clause([-var_nx(j)] + bits)
    for i in range(64):
        bits = [var_y(i, b) for b in range(8)]
        for v in bits:
            solver.add_clause([-v, var_ny(i)])
        solver.add_clause([-var_ny(i)] + bits)
    # Exclude x=0 (Lambda is invertible, but the explicit clause is cheap).
    solver.add_clause([var_nx(j) for j in range(64)])
    # Valid symmetry reduction: the coordinate cyclic shifts on the three
    # tensor axes commute with the MDS map, and GF(256) scaling preserves
    # byte weight, so any nonzero input can be moved to x[0]=1.
    if fix_first:
        solver.add_clause([var_x(0, 0)])
        for b in range(1, 8):
            solver.add_clause([-var_x(0, b)])
    # cardinality constraint on the 128 nonzero indicators
    enc = {
        "seqcounter": EncType.seqcounter,
        "totalizer": EncType.totalizer,
        "cardnetwrk": EncType.cardnetwrk,
        "bitwise": EncType.bitwise,
    }[encoding_name]
    cnf = CardEnc.atmost(
        lits=[var_nx(j) for j in range(64)] + [var_ny(i) for i in range(64)],
        bound=k,
        top_id=BASE_VARS,
        encoding=enc,
    )
    for cl in cnf.clauses:
        solver.add_clause(cl)
    return solver, cnf.nv, len(cnf.clauses)


def main():
    k = int(sys.argv[1])
    timeout = float(sys.argv[2]) if len(sys.argv) > 2 else 300.0
    threads = int(sys.argv[3]) if len(sys.argv) > 3 else 1
    encname = sys.argv[4] if len(sys.argv) > 4 else "seqcounter"
    t0 = time.time()
    fix_first = int(os.environ.get("CMS_FIX0", "1"))
    solver, nvars, ncard = build(k, encname, fix_first, threads)
    tag = f"k{k}_{encname}"
    print(f"[{tag}] built vars~{nvars} card_clauses={ncard} in {time.time()-t0:.2f}s", flush=True)
    t1 = time.time()
    sat, sol = solver.solve(time_limit=timeout)
    dt = time.time() - t1
    report = {
        "tag": tag,
        "k": k,
        "encoding": encname,
        "fix_x0_to_1": bool(fix_first),
        "threads": threads,
        "result": "SAT" if sat else ("UNSAT" if sat is False else "UNKNOWN"),
        "seconds": dt,
        "nvars": nvars,
        "card_clauses": ncard,
        "solver": "pycryptosat " + getattr(pycryptosat, "__version__", "5.19.0"),
        "proof": "none (pycryptosat Python binding exposes no proof object)",
    }
    if sat:
        x = []
        for j in range(64):
            v = 0
            for b in range(8):
                if sol[var_x(j, b)]:
                    v |= 1 << b
            x.append(v)
        y = L.lam(x)
        report.update({
            "x_hex": bytes(x).hex(),
            "y_hex": bytes(y).hex(),
            "wt_x": L.wt(x),
            "wt_y": L.wt(y),
            "branch_sum": L.wt(x) + L.wt(y),
        })
        assert L.wt(x) + L.wt(y) <= k
        # also check y variables decode to the independently recomputed y
        y_enc = []
        for i in range(64):
            v = 0
            for b in range(8):
                if sol[var_y(i, b)]:
                    v |= 1 << b
            y_enc.append(v)
        assert y_enc == y
    (HERE / f"cms_byte_{tag}.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    print("RESULT_JSON " + json.dumps(report), flush=True)
    if sat is None:
        sys.exit(2)


if __name__ == "__main__":
    main()
