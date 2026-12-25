#!/usr/bin/env python3
"""CaDiCaL CNF encoding of the layered model for B_bit(Lambda) <= K.

Layers of 512 bit vars; each of the 1536 local XOR equations is Tseitin-chained
into 2-input XOR gates (4 clauses each).  Byte activity a<->OR(8 bits), line
activity z<->OR(a_in), byte MDS (>=5 of 8 active when z=1) as CNF, WLOG clause on
byte 0, and endpoint weight <= K as a PySAT totalizer.  CaDiCaL 1.9.5 with proof
logging: if UNSAT the DRUP proof is saved (sat-checked only if a checker is
available; result is still solver-certified).
"""
import argparse
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "_pydeps"))
from spec_lambda import M, MUL_SUPPORT, ids, lam, bit_weight, byte_weight  # noqa: E402


def var_b(l, i, k):
    return 1 + l * 512 + i * 8 + k


def build_cnf(K, activity=True, fix_byte0=True, card="totalizer"):
    import itertools
    from pysat.card import CardEnc, EncType

    clauses = []
    nxt = 1 + 4 * 512
    na = 256 if activity else 0
    nz = 48 if activity else 0
    base_a = nxt
    base_z = base_a + na
    nxt = base_z + nz

    def va(l, i):
        return base_a + l * 64 + i

    def vz(l, q):
        return base_z + l * 16 + q

    def newvar():
        nonlocal nxt
        nxt += 1
        return nxt - 1

    def xor2(a, b, c):
        # c = a XOR b
        clauses.extend([[-a, -b, -c], [a, b, -c], [a, -b, c], [-a, b, c]])

    nxor = 0
    ngates = 0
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
                    # chain: acc = terms[0]; for each next term t: acc = acc XOR t
                    # last gate output must be `out`, so chain n-1 terms then xor last with out? 
                    # build XOR of all terms then equate to out via chain ending at `out`:
                    acc = terms[0]
                    for t in terms[1:-1]:
                        g = newvar()
                        xor2(acc, t, g)
                        ngates += 1
                        acc = g
                    # final XOR2(acc, terms[-1]) = out
                    xor2(acc, terms[-1], out)
                    ngates += 1
                    nxor += 1
    ncl = len(clauses)
    if fix_byte0:
        clauses.append([var_b(0, 0, k) for k in range(8)])
    if activity:
        for l in range(4):
            for i in range(64):
                bits = [var_b(l, i, k) for k in range(8)]
                for b in bits:
                    clauses.append([-b, va(l, i)])
                clauses.append([-va(l, i)] + bits)
        for l in range(3):
            for q in range(16):
                ii = ids(l, q)
                ain = [va(l, i) for i in ii]
                aout = [va(l + 1, i) for i in ii]
                for a in ain:
                    clauses.append([-a, vz(l, q)])
                clauses.append([-vz(l, q)] + ain)
                for sub in itertools.combinations(ain + aout, 4):
                    clauses.append([-vz(l, q)] + list(sub))
    lits = [var_b(0, i, k) for i in range(64) for k in range(8)] + \
        [var_b(3, i, k) for i in range(64) for k in range(8)]
    ENC = {"totalizer": EncType.totalizer, "cardnetwrk": EncType.cardnetwrk,
           "seqcounter": EncType.seqcounter}
    cnf = CardEnc.atmost(lits=lits, bound=K, top_id=nxt - 1, encoding=ENC[card])
    clauses.extend(cnf.clauses)
    return clauses, {"nvars": max(nxt, cnf.nv), "nclauses": len(clauses),
                     "n_xor_eqs": nxor, "n_xor2_gates": ngates,
                     "noncard_clauses_before_card": ncl, "card_clauses": len(cnf.clauses),
                     "card_encoding": card}


def main():
    from pysat.solvers import Cadical195

    ap = argparse.ArgumentParser()
    ap.add_argument("--tag", required=True)
    ap.add_argument("--K", type=int, required=True)
    ap.add_argument("--time", type=float, default=600.0)
    ap.add_argument("--no-activity", action="store_true")
    ap.add_argument("--no-fix0", action="store_true")
    ap.add_argument("--write-cnf", action="store_true")
    ap.add_argument("--card", choices=["totalizer", "cardnetwrk", "seqcounter"], default="totalizer")
    args = ap.parse_args()
    t0 = time.time()
    clauses, meta = build_cnf(args.K, activity=not args.no_activity,
                              fix_byte0=not args.no_fix0, card=args.card)
    build_s = time.time() - t0
    print("built", json.dumps(meta), "in", round(build_s, 2), "s", flush=True)
    if args.write_cnf:
        with open(os.path.join(HERE, args.tag + ".cnf"), "w", encoding="ascii") as f:
            f.write(f"p cnf {meta['nvars']} {len(clauses)}\n")
            for c in clauses:
                f.write(" ".join(map(str, c)) + " 0\n")
    t1 = time.time()
    with Cadical195(bootstrap_with=clauses, with_proof=True) as s:
        import threading
        th = threading.Thread(target=lambda: (time.sleep(args.time), s.interrupt()), daemon=True)
        th.start()
        res = s.solve_limited(expect_interrupt=True)
        dt = time.time() - t1
        out = {"tag": args.tag, "solver": "CaDiCaL 1.9.5 via pysat", "model": "layered bit XOR Tseitin CNF + activity + totalizer",
               "K": args.K, "activity": not args.no_activity, "fix_byte0": not args.no_fix0,
               "time_limit_s": args.time, "wall_s": round(time.time() - t0, 3),
               "build_s": round(build_s, 3), "solve_s": round(dt, 3),
               "result": "SAT" if res is True else ("UNSAT" if res is False else "UNKNOWN"),
               "proof": "none"}
        for k, v in meta.items():
            out[k] = v
        if res is True:
            model = s.get_model()
            pos = set(x for x in model if x > 0)
            xb = []
            for i in range(64):
                v = 0
                for b in range(8):
                    if var_b(0, i, b) in pos:
                        v |= 1 << b
                xb.append(v)
            y = lam(xb)
            out.update({"x_hex": bytes(xb).hex(), "y_hex": bytes(y).hex(),
                        "wt_bit_x": bit_weight(xb), "wt_bit_y": bit_weight(y),
                        "sum_bit": bit_weight(xb) + bit_weight(y),
                        "wt_byte_x": byte_weight(xb), "wt_byte_y": byte_weight(y)})
        if res is False:
            proof = s.get_proof()
            pf = os.path.join(HERE, args.tag + ".drup")
            with open(pf, "w", encoding="ascii") as f:
                f.write("\n".join(proof) + "\n")
            out["proof"] = "DRUP additions, solver-produced, not independently RUP-checked here"
            out["proof_file"] = pf
            out["proof_lines"] = len(proof)
    with open(os.path.join(HERE, args.tag + ".json"), "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2)
    print("RESULT_JSON " + json.dumps(out), flush=True)


if __name__ == "__main__":
    main()
