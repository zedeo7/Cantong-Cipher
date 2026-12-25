#!/usr/bin/env python3
"""Launch the G3.6 P2 main wave: 8 RC2 configurations + 2 decision SAT configs."""
import json
import os
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TIME = float(os.environ.get("G36_P2_TIME", "1200"))

RC2 = [
    # tag, wcnf, solver, adapt, exhaust, minz, trim
    ("p2_h1e_g3", "layered_H1E.wcnf", "g3", False, False, False, 0),
    ("p2_h1e_g3_adapt", "layered_H1E.wcnf", "g3", True, False, False, 0),
    ("p2_h1e_g42_adapt_minz", "layered_H1E.wcnf", "glucose42", True, False, True, 0),
    ("p2_h1e_cadical195", "layered_H1E.wcnf", "cadical195", False, False, False, 0),
    ("p2_h0_g3_adapt", "layered_H0.wcnf", "g3", True, False, False, 0),
    ("p2_h0_cadical195", "layered_H0.wcnf", "cadical195", False, False, False, 0),
    ("p2_flate_g3_adapt", "flat_D0E.wcnf", "g3", True, False, False, 0),
    ("p2_h1e_g3_trim1", "layered_H1E.wcnf", "g3", False, False, False, 1),
]
DEC = [
    # tag, cnf, solver, with_proof
    ("p2_dec_h1e_k30_cadical195", "layered_H1E_K30.cnf", "cadical195", True),
    ("p2_dec_h1e_k30_g3", "layered_H1E_K30.cnf", "g3", False),
]


def main():
    t0 = time.time()
    procs = []
    for tag, wcnf, solver, adapt, exhaust, minz, trim in RC2:
        cmd = [sys.executable, str(HERE / "run_rc2.py"), "--tag", tag,
               "--wcnf", str(HERE / wcnf), "--solver", solver, "--time", str(TIME),
               "--outdir", str(HERE)]
        for flag, on in (("--adapt", adapt), ("--exhaust", exhaust), ("--minz", minz)):
            if on:
                cmd.append(flag)
        if trim:
            cmd += ["--trim", str(trim)]
        log = open(HERE / (tag + ".console.log"), "w", encoding="utf-8")
        p = subprocess.Popen(cmd, cwd=str(ROOT), stdout=log, stderr=subprocess.STDOUT)
        procs.append((tag, p, log))
        print("launched", tag, p.pid, flush=True)
    for tag, cnf, solver, with_proof in DEC:
        cmd = [sys.executable, str(HERE / "run_decision.py"), "--tag", tag,
               "--cnf", str(HERE / cnf), "--solver", solver, "--time", str(TIME),
               "--outdir", str(HERE)]
        if with_proof:
            cmd.append("--with-proof")
        log = open(HERE / (tag + ".console.log"), "w", encoding="utf-8")
        p = subprocess.Popen(cmd, cwd=str(ROOT), stdout=log, stderr=subprocess.STDOUT)
        procs.append((tag, p, log))
        print("launched", tag, p.pid, flush=True)

    deadline = t0 + TIME + 45
    while True:
        alive = [(t, p) for t, p, _ in procs if p.poll() is None]
        if not alive:
            break
        if time.time() > deadline:
            for t, p in alive:
                print("HARD KILL", t, p.pid, flush=True)
                p.kill()
            break
        time.sleep(5)
    summary = {"started": time.strftime("%Y-%m-%dT%H:%M:%S"), "time_limit_s": TIME,
               "wall_s": round(time.time() - t0, 1), "runs": []}
    for tag, p, log in procs:
        rc = p.wait()
        log.close()
        resf = HERE / (tag + ".result.json")
        st = None
        if resf.exists():
            try:
                st = json.loads(resf.read_text(encoding="utf-8")).get("status")
            except Exception:
                st = "unreadable"
        summary["runs"].append({"tag": tag, "pid": p.pid, "returncode": rc, "status": st})
        print("done", tag, "rc=", rc, "status=", st, flush=True)
    (HERE / "launch_main_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps(summary, indent=2), flush=True)


if __name__ == "__main__":
    main()
