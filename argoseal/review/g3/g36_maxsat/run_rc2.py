#!/usr/bin/env python3
"""Run PySAT RC2 (core-guided MaxSAT) on one of the G3.6 P2 WCNF instances.

Writes:
  <outdir>/<tag>.result.json   final status (OPTIMUM / INTERRUPTED / ...)
  <outdir>/<tag>.progress.jsonl  per-core lower-bound / weight progress + ticks
stdout (redirected to <tag>.console.log by the launcher) has RC2 verbose=2 log.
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

from pysat.formula import WCNF  # noqa: E402
from pysat.examples.rc2 import RC2  # noqa: E402
from spec_lambda import lam, lam_layers, bit_weight  # noqa: E402

B_END = 1 + 3 * 512  # exclusive: layer-3 bit vars begin at 1537


def parse_args():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tag", required=True)
    ap.add_argument("--wcnf", required=True)
    ap.add_argument("--solver", default="cadical195")
    ap.add_argument("--adapt", action="store_true")
    ap.add_argument("--exhaust", action="store_true")
    ap.add_argument("--minz", action="store_true")
    ap.add_argument("--trim", type=int, default=0)
    ap.add_argument("--time", type=float, default=1200.0)
    ap.add_argument("--grace", type=float, default=240.0)
    ap.add_argument("--outdir", default=str(HERE))
    ap.add_argument("--verbose", type=int, default=2)
    return ap.parse_args()


def main():
    a = parse_args()
    out = Path(a.outdir)
    out.mkdir(parents=True, exist_ok=True)
    prog_path = out / (a.tag + ".progress.jsonl")
    prog_f = open(prog_path, "w", encoding="utf-8", buffering=1)
    t0 = time.time()

    def rec(d):
        d = dict(d)
        d["t"] = round(time.time() - t0, 2)
        prog_f.write(json.dumps(d) + "\n")
        prog_f.flush()

    result = {"tag": a.tag, "wcnf": a.wcnf, "solver": a.solver,
              "adapt": a.adapt, "exhaust": a.exhaust, "minz": a.minz, "trim": a.trim,
              "time_limit_s": a.time, "started": time.strftime("%Y-%m-%dT%H:%M:%S"),
              "status": "STARTED"}
    res_path = out / (a.tag + ".result.json")

    def write_result():
        result["wall_s"] = round(time.time() - t0, 2)
        res_path.write_text(json.dumps(result, indent=2), encoding="utf-8")

    try:
        w = WCNF(from_file=a.wcnf)
        result["n_hard"] = len(w.hard)
        result["n_soft"] = len(w.soft)
        result["nv"] = w.nv
        write_result()
        rec({"type": "load", "hard": len(w.hard), "soft": len(w.soft), "nv": w.nv})

        rc2 = RC2(w, solver=a.solver, adapt=a.adapt, exhaust=a.exhaust,
                  incr=False, minz=a.minz, trim=a.trim, verbose=a.verbose)
        result["formula_loaded_s"] = round(time.time() - t0, 2)

        state = {"last_model": None, "last_model_t": None, "iters": 0}
        # ---- wrap process_core to record every core-guided step ----
        orig_process_core = rc2.process_core

        def process_core_wrapped():
            orig_process_core()
            state["iters"] += 1
            rec({"type": "core", "iter": state["iters"], "lb": int(rc2.cost),
                 "core_len": len(rc2.core) if rc2.core else 0,
                 "core_sels": len(rc2.core_sels) if rc2.core else 0,
                 "n_live": len(rc2.sels) + len(rc2.sums),
                 "top": rc2.pool.top})

        rc2.process_core = process_core_wrapped

        # ---- wrap oracle solve to remember the last SAT model (upper bound) ----
        orig_solve_limited = rc2.oracle.solve_limited

        def solve_limited_wrapped(*args, **kwargs):
            r = orig_solve_limited(*args, **kwargs)
            if r:
                m = rc2.oracle.get_model()
                if m:
                    state["last_model"] = list(m)
                    state["last_model_t"] = round(time.time() - t0, 2)
            return r

        try:
            rc2.oracle.solve_limited = solve_limited_wrapped
        except Exception as e:  # pragma: no cover
            rec({"type": "warn", "msg": "could not wrap oracle: %r" % (e,)})

        stop_flag = {"stop": False}

        def ticker():
            while not stop_flag["stop"]:
                time.sleep(15.0)
                if stop_flag["stop"]:
                    break
                try:
                    rec({"type": "tick", "lb": int(rc2.cost), "iters": state["iters"]})
                except Exception:
                    break

        tk = threading.Thread(target=ticker, daemon=True)
        tk.start()

        # CaDiCaL / Lingeling do not implement PySAT's limited-solve interrupt
        # (solver.interrupt() raises NotImplementedError).  For those solvers the
        # deadline is enforced by a hard process exit; the progress JSONL has been
        # flushed after every core, and a partial result JSON is written first.
        kill_mode = a.solver in ("cadical103", "cadical153", "cadical195", "lingeling")

        def on_timer():
            try:
                rec({"type": "timer_fire", "lb": int(rc2.cost), "iters": state["iters"]})
                if kill_mode:
                    result["status"] = "TIME_LIMIT_KILLED"
                    result["lb"] = int(rc2.cost)
                    result["iterations"] = state["iters"]
                    result["wall_s"] = round(time.time() - t0, 2)
                    res_path.write_text(json.dumps(result, indent=2), encoding="utf-8")
                    rec({"type": "killed", "lb": int(rc2.cost), "iters": state["iters"]})
                    os._exit(0)
                rc2.interrupt()
            except Exception:
                pass

        timer = threading.Timer(a.time, on_timer)
        timer.daemon = True
        timer.start()

        try:
            r = rc2.compute(expect_interrupt=True)
            # compute() returns the model list on optimality, None if interrupted,
            # False if the hard part is UNSAT.
            status = "OPTIMUM" if r else ("INTERRUPTED" if r is None else "HARD_UNSAT")
        except Exception as e:
            status = "ERROR"
            result["error"] = repr(e)
            result["traceback"] = traceback.format_exc()
            r = None
        finally:
            timer.cancel()
            stop_flag["stop"] = True

        result["status"] = status
        result["lb"] = int(rc2.cost)
        result["iterations"] = state["iters"]
        result["interrupted"] = bool(getattr(rc2, "interrupted", False))

        def primary_from(model):
            pos = {l for l in model if l > 0}
            xb = []
            for i in range(64):
                v = 0
                for k in range(8):
                    if (1 + i * 8 + k) in pos:   # B(0,i,k)
                        v |= 1 << k
                xb.append(v)
            return xb

        if r:
            model = list(rc2.model) if rc2.model else []
            x = primary_from(model)
            y = lam(list(x))
            result.update({
                "optimum": int(rc2.cost),
                "model_literals": len(model),
                "x_hex": bytes(x).hex(), "y_hex": bytes(y).hex(),
                "wt_x": bit_weight(x), "wt_y": bit_weight(y),
                "sum_bit": bit_weight(x) + bit_weight(y),
                "cost_equals_wt": (bit_weight(x) + bit_weight(y) == int(rc2.cost)),
                "x_byte0_nonzero": any(x[:8]),
            })
            (out / (a.tag + ".model.json")).write_text(
                json.dumps({"tag": a.tag, "nv": w.nv, "model": model}), encoding="utf-8")
            rec({"type": "optimum", "lb": int(rc2.cost), "sum_bit": result["sum_bit"]})
        elif state["last_model"] is not None:
            x = primary_from(state["last_model"])
            y = lam(list(x))
            result["last_model"] = {
                "t": state["last_model_t"], "x_hex": bytes(x).hex(), "y_hex": bytes(y).hex(),
                "wt_x": bit_weight(x), "wt_y": bit_weight(y),
                "sum_bit": bit_weight(x) + bit_weight(y),
            }
            result["ub_from_last_model"] = result["last_model"]["sum_bit"]
        rec({"type": "end", "status": status, "lb": int(rc2.cost), "iters": state["iters"]})
        write_result()
        try:
            rc2.delete()
        except Exception:
            pass
    except Exception as e:
        result["status"] = "ERROR"
        result["error"] = repr(e)
        result["traceback"] = traceback.format_exc()
        write_result()
        print(result["traceback"], flush=True)
    finally:
        try:
            prog_f.close()
        except Exception:
            pass


if __name__ == "__main__":
    main()
