#!/usr/bin/env python3
"""Run independent activity-relaxation solver jobs concurrently with hard walls."""
import json
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))


def main():
    spec_path = sys.argv[1]
    summary_path = sys.argv[2]
    with open(spec_path, encoding="utf-8") as f:
        jobs = json.load(f)
    states = []
    for job in jobs:
        tag = job["tag"]
        cmd = [sys.executable, os.path.join(HERE, "activity_solver.py"), tag]
        cmd += ["--K", str(job.get("K", 19))]
        cmd += ["--solver", job["solver"]]
        cmd += ["--encoding", job["encoding"]]
        if job.get("nofix"):
            cmd.append("--nofix")
        if job.get("no_proof", True):
            cmd.append("--no-proof")
        if "threads" in job:
            cmd += ["--threads", str(job["threads"])]
        logpath = os.path.join(HERE, tag + ".stdout.log")
        logfile = open(logpath, "w", encoding="utf-8", buffering=1)
        proc = subprocess.Popen(
            cmd, cwd=ROOT, stdout=logfile, stderr=subprocess.STDOUT
        )
        states.append({
            "job": job, "tag": tag, "proc": proc, "logfile": logfile,
            "cmd": cmd, "started": time.time(),
            "deadline": time.time() + job["timeout"],
        })
        print("LAUNCHED", tag, "pid", proc.pid, "timeout", job["timeout"], flush=True)

    active = list(states)
    while active:
        now = time.time()
        for st in list(active):
            rc = st["proc"].poll()
            timed_out = rc is None and now >= st["deadline"]
            if rc is None and not timed_out:
                continue
            if timed_out:
                st["proc"].kill()
                try:
                    rc = st["proc"].wait(timeout=10)
                except subprocess.TimeoutExpired:
                    rc = None
                st["timed_out"] = True
            else:
                st["timed_out"] = False
            st["returncode"] = rc
            st["wall_s"] = round(time.time() - st["started"], 3)
            st["logfile"].close()
            resultpath = os.path.join(HERE, st["tag"] + ".result.json")
            result = None
            if os.path.exists(resultpath):
                try:
                    with open(resultpath, encoding="utf-8") as f:
                        result = json.load(f)
                except Exception as e:
                    result = {"read_error": repr(e)}
            st["result_json"] = result
            st["observed"] = (
                "TIMEOUT" if st["timed_out"] and not result
                else (result or {}).get("result", "NO_RESULT")
            )
            active.remove(st)
            print("FINISHED", st["tag"], st["observed"], "rc", rc,
                  "wall", st["wall_s"], flush=True)
        if active:
            time.sleep(0.2)

    summary = []
    for st in states:
        r = st["result_json"] or {}
        summary.append({
            "tag": st["tag"],
            "job": st["job"],
            "cmd": st["cmd"],
            "observed": st["observed"],
            "reader_observed_timed_out": st["timed_out"],
            "returncode": st["returncode"],
            "wall_s": st["wall_s"],
            "log": os.path.basename(st["logfile"].name),
            "result_json": os.path.join(os.path.basename(HERE), st["tag"] + ".result.json"),
            "cnf": r.get("cnf"),
            "cnf_sha256": r.get("cnf_sha256"),
            "proof": r.get("proof"),
            "proof_sha256": r.get("proof_sha256"),
            "solver_elapsed_s": r.get("elapsed_s"),
            "num_original_clauses": r.get("num_original_clauses"),
            "num_vars": r.get("num_vars"),
        })
    out = {"summary_path": os.path.basename(summary_path), "jobs": summary}
    with open(summary_path, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2)
    print("ALL_DONE", summary_path, flush=True)


if __name__ == "__main__":
    main()
