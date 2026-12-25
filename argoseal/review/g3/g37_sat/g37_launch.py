#!/usr/bin/env python3
"""G3.6 P1 parallel cube launcher.

Usage: python g36_launch.py --jobs jobs.json --workers 8 --outdir DIR [--wave name]
Each job: {"tag":..., "backend":"cms|cadical|kissat", "K":31, "time":600,
           "threads":2, "w0":0, "s":0, "t":0, "L":0, "card":"cardnetwrk", "proof":false}
Spawns one subprocess per cube, captures console to <tag>.console.log, then writes
<wave>_manifest.json with exit codes, wall times, results and (for SAT) the full JSON.
"""
import argparse
import json
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--jobs", required=True)
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--outdir", default=HERE)
    ap.add_argument("--wave", default="wave")
    args = ap.parse_args()

    with open(args.jobs, "r", encoding="utf-8") as f:
        jobs = json.load(f)
    outdir = os.path.abspath(args.outdir)
    os.makedirs(outdir, exist_ok=True)
    pending = list(jobs)
    running = []  # dict(job, popen, logf, t0)
    done = []
    t0 = time.time()
    print(f"launch: {len(jobs)} jobs, workers={args.workers}, outdir={outdir}", flush=True)

    def start(job):
        tag = job["tag"]
        cmd = [sys.executable, os.path.join(HERE, "g37_solve.py"), "--tag", tag,
               "--backend", job["backend"], "--K", str(job.get("K", 31)),
               "--time", str(job["time"]), "--threads", str(job.get("threads", 1)),
               "--card", job.get("card", "cardnetwrk"), "--outdir", outdir]
        for key in ("w0", "s", "t", "L"):
            if job.get(key):
                cmd += ["--" + key, str(job[key])]
        if job.get("proof"):
            cmd.append("--proof")
        if job.get("no_line6"):
            cmd.append("--no-line6")
        if job.get("no_byte20"):
            cmd.append("--no-byte20")
        if job.get("byte_ub"):
            cmd.append("--byte-ub")
        if job.get("line_cuts"):
            cmd.append("--line-cuts")
        if job.get("cms_options"):
            cmd += ["--cms-options", job["cms_options"]]
        logpath = os.path.join(outdir, tag + ".console.log")
        logf = open(logpath, "wb")
        p = subprocess.Popen(cmd, stdout=logf, stderr=subprocess.STDOUT, cwd=outdir)
        return {"job": job, "popen": p, "logf": logf, "t0": time.time(), "cmd": cmd}

    while pending or running:
        while pending and len(running) < args.workers:
            running.append(start(pending.pop(0)))
        time.sleep(2.0)
        still = []
        for r in running:
            rc = r["popen"].poll()
            if rc is None:
                still.append(r)
                continue
            r["logf"].close()
            wall = time.time() - r["t0"]
            tag = r["job"]["tag"]
            jp = os.path.join(outdir, tag + ".json")
            result = None
            if os.path.exists(jp):
                try:
                    with open(jp, "r", encoding="utf-8") as f:
                        result = json.load(f)
                except Exception as e:
                    result = {"json_error": str(e)}
            rec = {"tag": tag, "job": r["job"], "returncode": rc, "wall_s": round(wall, 3),
                   "result": result.get("result") if result else "NO_JSON",
                   "solve_s": result.get("solve_s") if result else None,
                   "sum_bit": result.get("sum_bit") if result else None,
                   "proof_file": result.get("proof_file") if result else None,
                   "proof_lines": result.get("proof_lines") if result else None,
                   "proof_sha256": result.get("proof_sha256") if result else None,
                   "json": result}
            done.append(rec)
            print(f"done {tag}: rc={rc} result={rec['result']} wall={wall:.1f}s "
                  f"(elapsed {time.time()-t0:.1f}s)", flush=True)
        running = still
    manifest = {"wave": args.wave, "started_epoch": t0, "elapsed_s": round(time.time() - t0, 3),
                "workers": args.workers, "n_jobs": len(jobs), "jobs": done,
                "counts": {s: sum(1 for d in done if d["result"] == s)
                           for s in ("SAT", "UNSAT", "UNKNOWN", "NO_JSON")}}
    mp = os.path.join(outdir, args.wave + "_manifest.json")
    with open(mp, "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)
    print("MANIFEST " + json.dumps({k: manifest[k] for k in ("wave", "elapsed_s", "n_jobs", "counts")}), flush=True)


if __name__ == "__main__":
    main()
