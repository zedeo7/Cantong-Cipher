#!/usr/bin/env python3
"""Rebuild exact CNFs for a G3.7 CaDiCaL wave and run the fast standalone C#
RUP checker on each DRUP proof.  The checker ignores deletion lines (sound).
"""
import argparse
import hashlib
import json
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.abspath(os.path.join(HERE, "..", "_pydeps")))
import g36_model as GM36  # noqa: E402
import g37_model as GM  # noqa: E402


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def write_cnf(path, rj):
    enhanced = bool(rj.get("byte_ub") or rj.get("line_cuts"))
    if enhanced:
        m = GM.build(K=rj["K"], cube=rj["cube"], line6=rj["line6"],
                     byte20=rj["byte20"], card=rj["card"], tseitin=True,
                     byte_ub=bool(rj.get("byte_ub")), line_cuts=bool(rj.get("line_cuts")))
    else:
        m = GM36.build(K=rj["K"], cube=rj["cube"], line6=rj["line6"],
                       byte20=rj["byte20"], card=rj["card"], tseitin=True)
    with open(path, "w", encoding="ascii", newline="\n") as f:
        f.write("p cnf %d %d\n" % (m["nvars"], len(m["clauses"])))
        for c in m["clauses"]:
            f.write(" ".join(map(str, c)) + " 0\n")
    return m["nvars"], len(m["clauses"]), int(enhanced)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--manifest", required=True)
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--out-manifest", default="")
    args = ap.parse_args()
    man = json.load(open(args.manifest, encoding="utf-8"))
    jobs = [d for d in man["jobs"] if d.get("result") == "UNSAT" and d.get("proof_file")]
    exe = os.path.join(HERE, "rup_check_fast.exe")
    pending = list(jobs)
    running = []
    done = []
    t0 = time.time()

    def start(rec):
        rj = rec["json"]
        tag = rec["tag"]
        cnfp = os.path.join(HERE, tag + ".cnf")
        nv, nc, enhanced = write_cnf(cnfp, rj)
        if (nv, nc) != (rj["nvars"], rj["nclauses_total"]):
            return None, {"tag": tag, "error": "CNF mismatch", "rebuilt": [nv, nc],
                          "solver": [rj["nvars"], rj["nclauses_total"]]}
        pf = os.path.join(HERE, rj["proof_file"])
        if sha256(pf) != rj.get("proof_sha256"):
            return None, {"tag": tag, "error": "proof SHA-256 mismatch"}
        logpath = os.path.join(HERE, tag + ".fastrup.console.log")
        logf = open(logpath, "wb")
        cmd = [exe, "--cnf", cnfp, "--proof", pf]
        p = subprocess.Popen(cmd, stdout=logf, stderr=subprocess.STDOUT, cwd=HERE)
        return {"tag": tag, "popen": p, "logf": logf, "cnf": cnfp,
                "proof": pf, "json_path": pf + ".fastrup.json", "t0": time.time(),
                "enhanced": enhanced, "cmd": cmd}, None

    while pending or running:
        while pending and len(running) < args.workers:
            rec = pending.pop(0)
            r, err = start(rec)
            if err is not None:
                done.append(err)
                print("ERROR", err, flush=True)
                continue
            running.append(r)
        time.sleep(1.0)
        still = []
        for r in running:
            if r["popen"].poll() is None:
                still.append(r)
                continue
            r["logf"].close()
            wall = time.time() - r["t0"]
            try:
                chk = json.load(open(r["json_path"], encoding="utf-8"))
            except Exception as e:
                chk = {"pass": False, "error": "cannot read checker output: %s" % e}
            chk["tag"] = r["tag"]
            chk["wall_s"] = round(wall, 2)
            chk["enhanced_model"] = bool(r["enhanced"])
            chk["cnf_path"] = r["cnf"]
            chk["cnf_sha256"] = sha256(r["cnf"])
            chk["proof_path"] = r["proof"]
            done.append(chk)
            print("checked %s: pass=%s lines=%s add=%s sec=%s wall=%.1fs (elapsed %.1fs)" % (
                r["tag"], chk.get("pass"), chk.get("lines_read"), chk.get("additions"),
                chk.get("seconds"), wall, time.time() - t0), flush=True)
        running = still
    out = {"source_manifest": args.manifest, "source_wave": man.get("wave"),
           "seconds": round(time.time() - t0, 2), "n": len(done),
           "all_pass": all(d.get("pass") for d in done),
           "n_pass": sum(1 for d in done if d.get("pass")),
           "n_fail": sum(1 for d in done if d.get("pass") is False),
           "errors": [d for d in done if d.get("error") and not d.get("pass")],
           "checks": done}
    p = args.out_manifest or (os.path.splitext(args.manifest)[0] + "_rupcheck_fast_manifest.json")
    json.dump(out, open(p, "w", encoding="utf-8"), indent=2)
    print("FASTRUP_MANIFEST", json.dumps({k: out[k] for k in ("n", "n_pass", "n_fail", "all_pass", "seconds")}), flush=True)


if __name__ == "__main__":
    main()
