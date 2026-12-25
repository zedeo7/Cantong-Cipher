#!/usr/bin/env python3
"""G3.6 P1 single-cube solver: CryptoMiniSat native-XOR or CaDiCaL with proof logging.

Writes <outdir>/<tag>.json.  Logs are captured by the launcher to <tag>.console.log.
A SAT model is extracted from layer 0 and independently recomputed with TWO SPEC
implementations (spec_lambda.lam and bit/bit_model.lam); both must agree and the
bit weights must satisfy the K bound and the cube constraints.
"""
import argparse
import hashlib
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.abspath(os.path.join(HERE, "..", "_pydeps")))
sys.path.insert(0, os.path.abspath(os.path.join(HERE, "..", "bit_milp2")))
sys.path.insert(0, os.path.abspath(os.path.join(HERE, "..", "bit")))
sys.path.insert(0, os.path.abspath(os.path.join(HERE, "..", "branch_independent", "_deps")))
for p in (os.path.join(HERE, "..", "_pydeps"), os.path.join(HERE, "..", "branch_independent", "_deps")):
    try:
        os.add_dll_directory(os.path.abspath(p))
    except Exception:
        pass

import g37_model as GM  # noqa: E402
import spec_lambda as SPEC  # noqa: E402
import bit_model as BM  # noqa: E402


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def extract_and_verify(sol, K, cube):
    """sol is a model tuple (index 1..) for both CMS and PySAT-converted models."""
    xb = []
    for i in range(64):
        v = 0
        for k in range(8):
            if sol[GM.var_b(0, i, k)]:
                v |= 1 << k
        xb.append(v)
    y = SPEC.lam(xb)                       # implementation 1, from SPEC
    y2 = BM.lam(xb)                        # implementation 2, from bit matrix
    yhex = bytes(y).hex()
    yhex2 = bytes(y2).hex()
    wx, wy = SPEC.bit_weight(xb), SPEC.bit_weight(y)
    info = {
        "x_hex": bytes(xb).hex(), "y_hex": yhex, "y_hex_impl2": yhex2,
        "two_Spec_impls_agree": yhex == yhex2,
        "wt_bit_x": wx, "wt_bit_y": wy, "sum_bit": wx + wy,
        "wt_byte_x": SPEC.byte_weight(xb), "wt_byte_y": SPEC.byte_weight(y),
        "x_byte0_nonzero": xb[0] != 0, "w0": xb[0].bit_count(),
        "pass": (wx + wy <= K and yhex == yhex2 and xb[0] != 0),
    }
    # check layer bits too (model consistency with SPEC layers)
    layers = SPEC.lam_layers(xb)
    ok_layers = True
    for i in range(64):
        v = 0
        for k in range(8):
            if sol[GM.var_b(3, i, k)]:
                v |= 1 << k
        if v != layers[3][i]:
            ok_layers = False
            break
    info["layer3_matches_SPEC_layers"] = ok_layers
    # cube constraints
    s = sum(1 for v in xb if v)
    t = SPEC.byte_weight(y)
    ok = True
    if "w0" in cube:
        ok = ok and xb[0].bit_count() == cube["w0"]
    if "s" in cube:
        ok = ok and s == cube["s"]
    if "t" in cube:
        ok = ok and t == cube["t"]
    info["cube_ok"] = ok
    info["pass"] = bool(info["pass"] and ok and ok_layers)
    return info


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tag", required=True)
    ap.add_argument("--backend", choices=["cms", "cadical", "kissat"], required=True)
    ap.add_argument("--K", type=int, default=31)
    ap.add_argument("--time", type=float, required=True)
    ap.add_argument("--threads", type=int, default=1)
    ap.add_argument("--w0", type=int, default=0)
    ap.add_argument("--s", type=int, default=0)
    ap.add_argument("--t", type=int, default=0)
    ap.add_argument("--L", type=int, default=0)
    ap.add_argument("--card", default="cardnetwrk")
    ap.add_argument("--no-line6", action="store_true")
    ap.add_argument("--no-byte20", action="store_true")
    ap.add_argument("--byte-ub", action="store_true")
    ap.add_argument("--line-cuts", action="store_true")
    ap.add_argument("--outdir", default=HERE)
    ap.add_argument("--proof", action="store_true")
    ap.add_argument("--cms-options", default="")
    args = ap.parse_args()

    cube = {}
    if args.w0:
        cube["w0"] = args.w0
    if args.s:
        cube["s"] = args.s
    if args.t:
        cube["t"] = args.t
    if args.L:
        cube["L"] = args.L
    outdir = os.path.abspath(args.outdir)
    os.makedirs(outdir, exist_ok=True)

    t0 = time.time()
    tseitin = args.backend in ("cadical", "kissat") or args.proof
    model = GM.build(K=args.K, cube=cube, line6=not args.no_line6,
                     byte20=not args.no_byte20, card=args.card, tseitin=tseitin,
                     byte_ub=args.byte_ub, line_cuts=args.line_cuts)
    clauses, xors = model["clauses"], model["xors"]
    build_s = time.time() - t0

    out = {
        "tag": args.tag, "backend": args.backend, "K": args.K, "cube": cube,
        "threads": args.threads, "time_limit_s": args.time,
        "card": args.card, "line6": not args.no_line6, "byte20": not args.no_byte20,
        "byte_ub": args.byte_ub, "line_cuts": args.line_cuts,
        "build_s": round(build_s, 3), "started_epoch": time.time(),
    }
    out.update(model["meta"])
    out["cube"] = cube

    t1 = time.time()
    res = None
    sol = None
    proof_lines = []
    if args.backend == "cms":
        import pycryptosat
        opts = {}
        for kv in args.cms_options.split(","):
            if kv.strip():
                k, v = kv.split("=")
                opts[k.strip()] = v.strip()
        solver = pycryptosat.Solver(threads=int(args.threads), verbose=1, options=opts or None)
        for x in xors:
            # each equation is XOR(all vars in x) == False, i.e. XOR(terms) == out
            solver.add_xor_clause(list(x), False)
        for c in clauses:
            solver.add_clause(c)
        solve_t = time.time()
        sat, sol = solver.solve(time_limit=float(args.time))
        solve_s = time.time() - solve_t
        res = "SAT" if sat is True else ("UNSAT" if sat is False else "UNKNOWN")
        out["proof"] = "none (pycryptosat Python binding exposes no proof)"
    elif args.backend in ("cadical", "kissat"):
        from pysat.solvers import Cadical195, Kissat404
        import threading
        cls = Cadical195 if args.backend == "cadical" else Kissat404
        with_proof = bool(args.proof) and args.backend == "cadical"
        solve_t = time.time()
        with cls(bootstrap_with=clauses, with_proof=with_proof) as s:
            timer = threading.Timer(float(args.time), s.interrupt)
            timer.daemon = True
            timer.start()
            try:
                r = s.solve_limited(expect_interrupt=True)
            finally:
                timer.cancel()
            solve_s = time.time() - solve_t
            res = "SAT" if r is True else ("UNSAT" if r is False else "UNKNOWN")
            if r is True:
                m = s.get_model()
                pos = set(v for v in m if v > 0)
                sol = tuple([None] + [i in pos for i in range(1, model["nvars"] + 1000)])
            if r is False and with_proof:
                proof_lines = s.get_proof()
                pf = os.path.join(outdir, args.tag + ".drup")
                with open(pf, "w", encoding="ascii", newline="\n") as f:
                    for ln in proof_lines:
                        f.write(str(ln).rstrip("\n") + "\n")
                out["proof_file"] = os.path.basename(pf)
                out["proof_lines"] = len(proof_lines)
                out["proof_bytes"] = os.path.getsize(pf)
                out["proof_sha256"] = sha256(pf)
                out["proof"] = "CaDiCaL195 DRUP additions (solver-produced); see proof_file; RUP check recorded separately"
            elif r is False:
                out["proof"] = "none requested"
            else:
                out["proof"] = "none: interrupted/unknown"
    out["solve_s"] = round(solve_s, 3)
    out["wall_s"] = round(time.time() - t0, 3)
    out["result"] = res

    if res == "SAT":
        info = extract_and_verify(sol, args.K, cube)
        out.update(info)
        out["independent_verify"] = bool(info.get("pass"))
    out["finished_epoch"] = time.time()
    # hashes of inputs
    out["hashes"] = {
        "g37_model.py": sha256(os.path.join(HERE, "g37_model.py")),
        "g37_solve.py": sha256(os.path.abspath(__file__)),
        "spec_lambda.py": sha256(os.path.join(HERE, "..", "bit_milp2", "spec_lambda.py")),
        "bit_model.py": sha256(os.path.join(HERE, "..", "bit", "bit_model.py")),
    }
    with open(os.path.join(outdir, args.tag + ".json"), "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2)
    print("RESULT_JSON " + json.dumps({k: out[k] for k in ("tag", "backend", "result", "solve_s", "sum_bit") if k in out}), flush=True)


if __name__ == "__main__":
    main()
