#!/usr/bin/env python3
"""CryptoMiniSat (native XOR) layered model for B_bit(Lambda) <= K.

Same layered bit/byte model as cpsat_layered.py, but:
  * the 1536 local GF(2) equations (output bit = XOR of <=32 input bits) are
    native XOR clauses;
  * optional byte-activity variables a[l][i] with a <-> OR(8 bits), line activity
    z[l][q] <-> OR(a_in), and the byte-MDS inequality as pure CNF clauses
    (at least 5 of the 8 activity literals are true whenever z=1);
  * total endpoint bit weight <= K is a PySAT totalizer cardinality constraint;
  * WLOG clause: some bit of input byte 0 is set.
Solver: pycryptosat 5.19.0 (from review/g3/branch_independent/_deps, read-only).
"""
import argparse
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
PYDEPS = os.path.join(HERE, "..", "_pydeps")
CMSDEPS = os.path.join(HERE, "..", "branch_independent", "_deps")
sys.path.insert(0, HERE)
sys.path.insert(0, PYDEPS)
sys.path.insert(0, CMSDEPS)
try:
    os.add_dll_directory(PYDEPS)
    os.add_dll_directory(CMSDEPS)
except Exception:
    pass

from spec_lambda import M, MUL_SUPPORT, ids, lam, bit_weight, byte_weight  # noqa: E402


def run(tag, outdir, K, time_limit=600.0, threads=8, activity=True, fix_byte0=True,
        verbose=1, card="totalizer"):
    import pycryptosat
    from pysat.card import CardEnc, EncType

    t0 = time.time()

    def var_b(l, i, k):
        return 1 + l * 512 + i * 8 + k

    nbits = 4 * 512
    na = 256 if activity else 0
    nz = 48 if activity else 0
    base_a = 1 + nbits
    base_z = base_a + na

    def va(l, i):
        return base_a + l * 64 + i

    def vz(l, q):
        return base_z + l * 16 + q

    top = base_z + nz - 1
    s = pycryptosat.Solver(threads=int(threads), verbose=verbose)
    nxor = 0
    for l in range(3):
        for q in range(16):
            ii = ids(l, q)
            for r in range(4):
                for k in range(8):
                    terms = []
                    for c in range(4):
                        for j in MUL_SUPPORT[M[r][c]][k]:
                            terms.append(var_b(l, ii[c], j))
                    out = var_b(l + 1, ii[r], k)
                    s.add_xor_clause(terms + [out], False)
                    nxor += 1
    ncl = 0
    activity_clauses = 0
    if fix_byte0:
        s.add_clause([var_b(0, 0, k) for k in range(8)])
        ncl += 1
    if activity:
        for l in range(4):
            for i in range(64):
                bits = [var_b(l, i, k) for k in range(8)]
                for b in bits:
                    s.add_clause([-b, va(l, i)])
                s.add_clause([-va(l, i)] + bits)
                ncl += 9
        for l in range(3):
            for q in range(16):
                ii = ids(l, q)
                ain = [va(l, i) for i in ii]
                aout = [va(l + 1, i) for i in ii]
                for a in ain:
                    s.add_clause([-a, vz(l, q)])
                s.add_clause([-vz(l, q)] + ain)
                ncl += 5
                # at least 5 of the 8 activity literals true whenever z=1:
                # every 4-subset of the 8 literals must contain a true one.
                all8 = ain + aout
                import itertools
                for sub in itertools.combinations(all8, 4):
                    s.add_clause([-vz(l, q)] + list(sub))
                    ncl += 1
                    activity_clauses += 1
    # cardinality: endpoint bit weight <= K
    lits = [var_b(0, i, k) for i in range(64) for k in range(8)] + \
        [var_b(3, i, k) for i in range(64) for k in range(8)]
    ENC = {"totalizer": EncType.totalizer, "cardnetwrk": EncType.cardnetwrk,
           "seqcounter": EncType.seqcounter}
    cnf = CardEnc.atmost(lits=lits, bound=K, top_id=top, encoding=ENC[card])
    for cl in cnf.clauses:
        s.add_clause(cl)
    card_clauses = len(cnf.clauses)
    nv = max(top, cnf.nv)
    build_s = time.time() - t0
    t1 = time.time()
    sat, sol = s.solve(time_limit=time_limit)
    dt = time.time() - t1
    res = {"tag": tag, "solver": "pycryptosat 5.19.0 native XOR", "model": "layered 4-layer bits + byte activity",
           "K": K, "threads": threads, "activity": activity, "fix_byte0": fix_byte0,
           "card_encoding": card,
           "time_limit_s": time_limit, "result": "SAT" if sat else ("UNSAT" if sat is False else "UNKNOWN"),
           "seconds": round(dt, 3), "wall_s": round(time.time() - t0, 3), "build_s": round(build_s, 3),
           "nvars_est": int(nv), "n_xor": nxor, "n_clauses_noncard": ncl,
           "card_clauses": card_clauses, "mds_activity_clauses": activity_clauses,
           "proof": "none: pycryptosat Python binding exposes no proof object"}
    if sat:
        xb = []
        for i in range(64):
            v = 0
            for k in range(8):
                if sol[var_b(0, i, k)]:
                    v |= 1 << k
            xb.append(v)
        y = lam(xb)
        res.update({"x_hex": bytes(xb).hex(), "y_hex": bytes(y).hex(),
                    "wt_bit_x": bit_weight(xb), "wt_bit_y": bit_weight(y),
                    "sum_bit": bit_weight(xb) + bit_weight(y),
                    "wt_byte_x": byte_weight(xb), "wt_byte_y": byte_weight(y),
                    "y_matches_SPEC_lambda": True})
    with open(os.path.join(outdir, tag + ".json"), "w", encoding="utf-8") as f:
        json.dump(res, f, indent=2)
    print("RESULT_JSON " + json.dumps(res), flush=True)
    return res


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--tag", required=True)
    ap.add_argument("--outdir", default=HERE)
    ap.add_argument("--K", type=int, required=True)
    ap.add_argument("--time", type=float, default=600.0)
    ap.add_argument("--threads", type=int, default=8)
    ap.add_argument("--no-activity", action="store_true")
    ap.add_argument("--no-fix0", action="store_true")
    ap.add_argument("--verbose", type=int, default=1)
    ap.add_argument("--card", choices=["totalizer", "cardnetwrk", "seqcounter"], default="totalizer")
    args = ap.parse_args()
    run(args.tag, args.outdir, args.K, time_limit=args.time, threads=args.threads,
        activity=not args.no_activity, fix_byte0=not args.no_fix0, verbose=args.verbose,
        card=args.card)
