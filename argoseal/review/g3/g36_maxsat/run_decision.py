#!/usr/bin/env python3
"""Run one decision SAT instance (hard CNF + sum(endpoint bits) <= K), with a hard
wall-clock deadline (timer thread -> write result -> os._exit).  If UNSAT and the
solver supports proof logging, dump the proof text.
"""
import argparse
import json
import os
import sys
import threading
import time
import traceback
from pathlib import Path

HERE = Path(__file__).resolve().parent
REVIEW = HERE.parent
sys.path.insert(0, str(REVIEW / "_pydeps"))
sys.path.insert(0, str(REVIEW / "bit_milp2"))

from pysat.solvers import Solver  # noqa: E402
from spec_lambda import lam, bit_weight  # noqa: E402


def read_cnf(path):
    nv = 0
    clauses = []
    with open(path, "r", encoding="ascii") as f:
        for line in f:
            if not line or line[0] in "c%":
                continue
            if line.startswith("p "):
                nv = int(line.split()[2])
                continue
            cl = [int(x) for x in line.split()]
            if cl and cl[-1] == 0:
                cl = cl[:-1]
            if cl:
                clauses.append(cl)
    return nv, clauses


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tag", required=True)
    ap.add_argument("--cnf", required=True)
    ap.add_argument("--solver", default="cadical195")
    ap.add_argument("--time", type=float, default=1200.0)
    ap.add_argument("--with-proof", action="store_true")
    ap.add_argument("--outdir", default=str(HERE))
    a = ap.parse_args()
    out = Path(a.outdir)
    out.mkdir(parents=True, exist_ok=True)
    res_path = out / (a.tag + ".result.json")
    t0 = time.time()
    result = {"tag": a.tag, "cnf": a.cnf, "solver": a.solver, "time_limit_s": a.time,
              "with_proof": a.with_proof, "started": time.strftime("%Y-%m-%dT%H:%M:%S"),
              "status": "STARTED"}

    def write_result():
        result["wall_s"] = round(time.time() - t0, 2)
        res_path.write_text(json.dumps(result, indent=2), encoding="utf-8")

    try:
        nv, clauses = read_cnf(a.cnf)
        result["nv"] = nv
        result["n_clauses"] = len(clauses)
        write_result()

        def on_timer():
            result["status"] = "TIME_LIMIT_KILLED"
            write_result()
            os._exit(0)

        timer = threading.Timer(a.time + 120, on_timer)   # watchdog / hard deadline
        timer.daemon = True
        timer.start()
        supports_interrupt = a.solver not in ("cadical103", "cadical153", "cadical195", "lingeling")
        try:
            with Solver(name=a.solver, bootstrap_with=clauses, with_proof=a.with_proof) as s:
                inner = None
                if supports_interrupt:
                    def on_inner():
                        try:
                            s.interrupt()
                        except Exception:
                            pass
                    inner = threading.Timer(a.time, on_inner)
                    inner.daemon = True
                    inner.start()
                    r = s.solve_limited(expect_interrupt=True)
                    inner.cancel()
                else:
                    r = s.solve()
                timer.cancel()
                result["status"] = "SAT" if r else ("UNSAT" if r is False else "TIMEOUT")
                result["solver_time_s"] = round(time.time() - t0, 2)
                if r:
                    model = s.get_model()
                    pos = {l for l in model if l > 0}
                    x = []
                    for i in range(64):
                        v = 0
                        for k in range(8):
                            if (1 + i * 8 + k) in pos:
                                v |= 1 << k
                        x.append(v)
                    y = lam(x)
                    result.update({"x_hex": bytes(x).hex(), "y_hex": bytes(y).hex(),
                                   "wt_x": bit_weight(x), "wt_y": bit_weight(y),
                                   "sum_bit": bit_weight(x) + bit_weight(y),
                                   "x_byte0_nonzero": any(x[:8])})
                elif r is False and a.with_proof:
                    try:
                        proof = "\n".join(str(l) for l in s.get_proof())
                        (out / (a.tag + ".proof.txt")).write_text(proof + "\n", encoding="utf-8")
                        result["proof_bytes"] = len(proof)
                    except Exception as e:
                        result["proof_error"] = repr(e)
        except Exception as e:
            result["status"] = "ERROR"
            result["error"] = repr(e)
            result["traceback"] = traceback.format_exc()
        write_result()
    except Exception as e:
        result["status"] = "ERROR"
        result["error"] = repr(e)
        result["traceback"] = traceback.format_exc()
        write_result()


if __name__ == "__main__":
    main()
