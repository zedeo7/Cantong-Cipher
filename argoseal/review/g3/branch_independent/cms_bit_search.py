"""Bit-weight bound search for Lambda with CryptoMiniSat native XOR clauses.

Objective is wt_bit(x)+wt_bit(Lambda x), counting each of the 512 input bits
and each of the 512 output bits directly.  Coordinate cyclic shifts on the
three tensor axes are weight-preserving automorphisms, so the first nonzero
byte may be moved to byte 0; the model only imposes x_byte0 != 0.

Usage: cms_bit_search.py K [timeout_s] [threads] [encoding]
"""
from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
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


def build(k, encoding_name="seqcounter", threads=1, fix_byte0=True):
    A = L.byte_matrix()
    solver = pycryptosat.Solver(threads=threads, verbose=1)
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
            solver.add_xor_clause(xs + [var_y(i, b)], False)
    if fix_byte0:
        solver.add_clause([var_x(0, b) for b in range(8)])
    else:
        solver.add_clause([var_x(j, b) for j in range(64) for b in range(8)])
    enc = {
        "seqcounter": EncType.seqcounter,
        "totalizer": EncType.totalizer,
        "cardnetwrk": EncType.cardnetwrk,
        "bitwise": EncType.bitwise,
    }[encoding_name]
    lits = [var_x(j, b) for j in range(64) for b in range(8)]
    lits += [var_y(i, b) for i in range(64) for b in range(8)]
    cnf = CardEnc.atmost(lits=lits, bound=k, top_id=1024, encoding=enc)
    for cl in cnf.clauses:
        solver.add_clause(cl)
    return solver, cnf.nv, len(cnf.clauses)


def main():
    k = int(sys.argv[1])
    timeout = float(sys.argv[2]) if len(sys.argv) > 2 else 300.0
    threads = int(sys.argv[3]) if len(sys.argv) > 3 else 1
    encname = sys.argv[4] if len(sys.argv) > 4 else "seqcounter"
    t0 = time.time()
    solver, nvars, ncard = build(k, encname, threads)
    tag = f"bit_k{k}_{encname}"
    print(f"[{tag}] built vars~{nvars} card_clauses={ncard} in {time.time()-t0:.2f}s", flush=True)
    t1 = time.time()
    sat, sol = solver.solve(time_limit=timeout)
    dt = time.time() - t1
    report = {
        "tag": tag,
        "k": k,
        "encoding": encname,
        "threads": threads,
        "result": "SAT" if sat else ("UNSAT" if sat is False else "UNKNOWN"),
        "seconds": dt,
        "nvars": nvars,
        "card_clauses": ncard,
        "solver": "pycryptosat 5.19.0",
        "proof": "none (Python binding exposes no proof object)",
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
        y_enc = []
        for i in range(64):
            v = 0
            for b in range(8):
                if sol[var_y(i, b)]:
                    v |= 1 << b
            y_enc.append(v)
        assert y_enc == y
        report.update({
            "x_hex": bytes(x).hex(),
            "y_hex": bytes(y).hex(),
            "wt_byte_x": L.wt(x),
            "bitwt_x": L.bit_wt(x),
            "bitwt_y": L.bit_wt(y),
            "bit_branch_sum": L.bit_wt(x) + L.bit_wt(y),
        })
        assert report["bit_branch_sum"] <= k
    (HERE / f"cms_{tag}.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    print("RESULT_JSON " + json.dumps(report), flush=True)
    if sat is None:
        sys.exit(2)


if __name__ == "__main__":
    main()
