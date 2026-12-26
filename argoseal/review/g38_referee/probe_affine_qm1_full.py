# Referee-only corrected q=-1 (affine reverser) necessary-condition test.
# Uses relations among the forward P_T-orbit x_i=P_T^i(0):
#   A P_T A^{-1}=P_T^{-1}, A(0)=a  =>  XOR_{i in R}(P_T^{-i}(a) xor a)=0.
# This is NOT what affine_search.py's q=-1 branch evaluates (that branch
# evaluates the same expression with P_T^{+i}(a) on P_T^{-1}-orbit relations,
# i.e. the affine-centralizer condition for P_T^{-1}).
import argparse
import json
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
AFF = HERE / "argoseal" / "review" / "g38_affine"
sys.path.insert(0, str(AFF))
import affine_search as asr
import t64_affine_ref as ref


def lhs_iterate(a, g, rel):
    y = ref.from_int(a)
    acc = 0
    for i in range(1, rel.bit_length() + 1):
        y = g(y)
        if (rel >> (i - 1)) & 1:
            acc ^= ref.to_int(y)
    if rel.bit_count() & 1:
        acc ^= a
    return acc


def worker(args):
    rels = asr.relation_for(ref.pt, 3)
    ub = asr.build_u()
    vals = [x for x in asr.enumerate_span(ub) if x != 0]
    rnd = asr.make_random(38038038, args.random_n)
    items = [("U", i, a) for i, a in enumerate(vals)] + [("R", i, a) for i, a in enumerate(rnd)]
    out = {"tested": 0, "survivor_U": [], "survivor_random": []}
    for kind, i, a in items:
        if i % args.shards != args.shard:
            continue
        out["tested"] += 1
        ok = all(lhs_iterate(a, ref.ptinv, r) == 0 for r in rels)
        if ok:
            out["survivor_" + ("U" if kind == "U" else "random")].append(i)
    Path(args.out).write_text(json.dumps(out), encoding="utf-8")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--shards", type=int, default=16)
    ap.add_argument("--shard", type=int, default=-1)
    ap.add_argument("--random-n", type=int, default=1024)
    ap.add_argument("--out", default="")
    args = ap.parse_args()
    if args.shard >= 0:
        worker(args)
        return
    t0 = time.time()
    shard_dir = HERE / "_shards_qm1_corrected"
    shard_dir.mkdir(parents=True, exist_ok=True)
    procs = []
    for k in range(args.shards):
        so = shard_dir / ("shard_%02d.json" % k)
        logp = shard_dir / ("shard_%02d.log" % k)
        lf = open(logp, "w", encoding="utf-8")
        cmd = [sys.executable, "-u", str(Path(__file__).resolve()), "--shard", str(k),
               "--shards", str(args.shards), "--random-n", str(args.random_n), "--out", str(so)]
        procs.append((subprocess.Popen(cmd, stdout=lf, stderr=subprocess.STDOUT, cwd=str(HERE)), lf, k))
    for p, lf, k in procs:
        rc = p.wait()
        lf.close()
        if rc != 0:
            raise RuntimeError("shard %d failed: %s" % (k, rc))
    total = 0
    su, sr = [], []
    for k in range(args.shards):
        d = json.loads((shard_dir / ("shard_%02d.json" % k)).read_text(encoding="utf-8"))
        total += d["tested"]
        su += d["survivor_U"]
        sr += d["survivor_random"]
    res = {"condition": "XOR_{i in R_forward(P_T)}(P_T^{-i}(a) xor a)=0 for first 3 forward-orbit relations",
           "tested_U_nonzero": 4095, "tested_random": args.random_n, "tested_total": total,
           "survivor_U_indices": sorted(su), "survivor_random_indices": sorted(sr),
           "elapsed_seconds": round(time.time() - t0, 2)}
    (HERE / "probe_affine_qm1_full_results.json").write_text(json.dumps(res, indent=1), encoding="utf-8")
    print(json.dumps(res, indent=1))


if __name__ == "__main__":
    main()
