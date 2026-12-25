#!/usr/bin/env python3
"""Verify all w2a UNSAT DRUP proofs against rebuilt exact CNFs with g36_rup_check.py.

For each UNSAT job in a manifest: rebuild the CNF with the same deterministic builder,
check nvars/nclauses equal the solver record, write <tag>.cnf, run the pure-Python
RUP checker in a subprocess, save <tag>.rupcheck.json / .rupcheck.console.log.
Writes <wave>_rupcheck_manifest.json.
"""
import argparse
import json
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.abspath(os.path.join(HERE, "..", "_pydeps")))
import g36_model as GM  # noqa: E402


def write_cnf(path, K, cube, line6, byte20, card):
    m = GM.build(K=K, cube=cube, line6=line6, byte20=byte20, card=card, tseitin=True)
    with open(path, "w", encoding="ascii", newline="\n") as f:
        f.write("p cnf %d %d\n" % (m["nvars"], len(m["clauses"])))
        for c in m["clauses"]:
            f.write(" ".join(map(str, c)) + " 0\n")
    return m["nvars"], len(m["clauses"])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--manifest", required=True)
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--out-manifest", default="")
    args = ap.parse_args()
    with open(args.manifest, "r", encoding="utf-8") as f:
        man = json.load(f)
    jobs = [d for d in man["jobs"] if d.get("result") == "UNSAT" and d.get("proof_file")]
    pending = list(jobs)
    running = []
    done = []
    t0 = time.time()

    def start(rec):
        rj = rec["json"]
        tag = rec["tag"]
        cube = rj["cube"]
        cnfp = os.path.join(HERE, tag + ".cnf")
        nv, nc = write_cnf(cnfp, rj["K"], cube, rj["line6"], rj["byte20"], rj["card"])
        if (nv, nc) != (rj["nvars"], rj["nclauses_total"]):
            return {"tag": tag, "error": "CNF mismatch", "rebuilt": [nv, nc],
                    "solver": [rj["nvars"], rj["nclauses_total"]]}, None
        proofp = os.path.join(HERE, rj["proof_file"])
        outp = os.path.join(HERE, tag + ".rupcheck.json")
        logp = os.path.join(HERE, tag + ".rupcheck.console.log")
        logf = open(logp, "wb")
        cmd = [sys.executable, os.path.join(HERE, "g36_rup_check.py"), "--cnf", cnfp,
               "--proof", proofp, "--out", outp]
        p = subprocess.Popen(cmd, stdout=logf, stderr=subprocess.STDOUT, cwd=HERE)
        return {"tag": tag, "popen": p, "logf": logf, "out": outp, "cnf": cnfp,
                "t0": time.time()}, None

    while pending or running:
        while pending and len(running) < args.workers:
            rec = pending.pop(0)
            r, err = start(rec)
            if err is not None:
                done.append(err)
                print("ERROR", err, flush=True)
                continue
            running.append(r)
        time.sleep(2.0)
        still = []
        for r in running:
            if r["popen"].poll() is None:
                still.append(r)
                continue
            r["logf"].close()
            wall = time.time() - r["t0"]
            try:
                with open(r["out"], "r", encoding="utf-8") as f:
                    chk = json.load(f)
            except Exception as e:
                chk = {"pass": False, "error": "cannot read checker output: %s" % e}
            chk["tag"] = r["tag"]
            chk["wall_s"] = round(wall, 2)
            done.append(chk)
            print("checked %s: pass=%s lines=%s sec=%s wall=%.1fs (elapsed %.1fs)" % (
                r["tag"], chk.get("pass"), chk.get("lines_read"), chk.get("seconds"), wall,
                time.time() - t0), flush=True)
        running = still
    out = {"source_manifest": args.manifest, "seconds": round(time.time() - t0, 2),
           "n": len(done), "all_pass": all(d.get("pass") for d in done), "checks": done}
    p = args.out_manifest or (os.path.join(HERE, "w2a_rupcheck_manifest.json"))
    with open(p, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2)
    print("RUPCHECK_MANIFEST", json.dumps({k: out[k] for k in ("n", "all_pass", "seconds")}), flush=True)


if __name__ == "__main__":
    main()
