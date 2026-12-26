# -*- coding: utf-8 -*-
"""Necessary-condition search for affine centralizers / affine reversers.

For A(x)=Lx+a and h=P_T:
  q=1  (centralizer):  A h   = h   A  => L(h^i(0)) = h^{ i}(a) + a.
  q=-1 (reverser):     A h^{-1}= h A  => L(h^{-i}(0)) = h^{ i}(a) + a.
We ALWAYS take relations among the forward orbit x_i=h^i(0), i>=1.  For q=1
the candidate images iterate h forward; for q=-1 they must iterate h^{-1}
(and equivalently one may use inverse-orbit relations with forward images).
Getting this direction wrong turns q=-1 into the centralizer test for h^{-1}.
The earlier G3.8 implementation did exactly that and is superseded; corrected
q=-1 below is the forward-relation/backward-image predicate.

Any F2 relation among the x_i must also hold among the right-hand sides.  We
use the first few orbit relations as a fast rigorous refutation test: if a
relation fails, no affine A with A(0)=a can exist.  (The orbit reaches rank
512 at index 513, but there is an earlier relation at index 512; we do not
assume that x_1,...,x_513 are independent or that a alone uniquely determines
L.)  Passing is only necessary and is reported explicitly as a survivor.

a ranges over a declared 12-dim natural subspace U plus 1024 fixed-seed random
vectors.

The parent process starts independent child processes through subprocess.Popen
(no multiprocessing named pipes, which are unavailable in this Windows
sandbox).  Each child writes its own JSON shard; the parent merges them.
"""
import argparse
import json
import random
import subprocess
import sys
import time
from pathlib import Path

import t64_affine_ref as ref

HERE = Path(__file__).resolve().parent
DIM_U_EXPECTED = 12
_G = {}


def relation_for(h, extra_relations=3):
    """Return coefficient masks for relations on the 0-orbit."""
    xs = []
    x = [0] * 64
    for _ in range(520):
        xs.append(ref.to_int(x))
        x = h(x)
    basis = {}
    rels = []
    for i in range(1, len(xs)):
        v = xs[i]
        coeff = 1 << (i - 1)
        while v:
            p = v.bit_length() - 1
            if p in basis:
                bv, bc = basis[p]
                v ^= bv
                coeff ^= bc
            else:
                basis[p] = (v, coeff)
                break
        if v == 0:
            rels.append(coeff)
            if len(rels) >= extra_relations:
                break
    for rel in rels:
        z = 0
        for j in range(rel.bit_length()):
            if (rel >> j) & 1:
                z ^= xs[j + 1]
        assert z == 0
    return rels


def build_u():
    """U = span(Fix(Lambda) basis, RC0, RC1, C20c(0), P_T(0))."""
    basis = []
    piv = {}

    def add(v):
        w = ref.to_int(v)
        while w:
            p = w.bit_length() - 1
            if p in piv:
                w ^= piv[p]
            else:
                piv[p] = w
                basis.append(v)
                return True
        return False

    for j in range(8):
        add([1 << j] * 64)
    add(ref.RC0)
    add(ref.RC1)
    add(ref.c20c([0] * 64))
    add(ref.pt([0] * 64))
    return basis


def enumerate_span(basis):
    vals = [0]
    for vec in basis:
        z = ref.to_int(vec)
        vals += [x ^ z for x in vals]
    return vals


def init_worker(q):
    _G["q"] = q
    # Relations are ALWAYS from the forward P_T 0-orbit.  The q=-1 case
    # applies the INVERSE map to candidate images (see module docstring).
    _G["rels"] = relation_for(ref.pt, extra_relations=3)
    _G["iter_h"] = ref.pt if q == 1 else ref.ptinv


def pass_candidate(a):
    """Check q=1: forward images; q=-1: inverse images, on forward relations."""
    h = _G["iter_h"]
    rels = _G["rels"]
    y = ref.from_int(a)
    acc = [0] * len(rels)
    max_i = max(r.bit_length() for r in rels)
    for i in range(1, max_i + 1):
        y = h(y)
        yi = ref.to_int(y)
        for j, rel in enumerate(rels):
            if (rel >> (i - 1)) & 1:
                acc[j] ^= yi
    for j, rel in enumerate(rels):
        rhs = acc[j] ^ (a if rel.bit_count() & 1 else 0)
        if rhs != 0:
            return False
    return True


def make_random(seed, n):
    rng = random.Random(seed)
    return [ref.to_int([rng.randrange(256) for _ in range(64)]) for _ in range(n)]


def worker_main(args):
    ub = build_u()
    assert len(ub) == DIM_U_EXPECTED, len(ub)
    vals = [x for x in enumerate_span(ub) if x != 0]
    if args.limit > 0:
        vals = vals[:args.limit]
    my_indices = list(range(args.shard, len(vals), args.shards))
    rnd = make_random(38038038, args.random_n)
    my_rand = list(range(args.shard, len(rnd), args.shards))
    out = {"shard": args.shard, "shards": args.shards, "n_vals_total": len(vals),
           "n_random_total": args.random_n, "q1": {}, "qm1": {}}
    for q, key in [(1, "q1"), (-1, "qm1")]:
        init_worker(q)
        surv = [i for i in my_indices if pass_candidate(vals[i])]
        rsurv = [i for i in my_rand if pass_candidate(rnd[i])]
        out[key] = {"candidate_indices": my_indices, "survivor_indices": surv,
                    "random_indices": my_rand, "random_survivor_indices": rsurv}
    Path(args.shard_out).write_text(json.dumps(out, ensure_ascii=False), encoding="utf-8")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--workers", type=int, default=12)
    ap.add_argument("--limit", type=int, default=0, help="search only first N of U (debug)")
    ap.add_argument("--random-n", type=int, default=1024)
    ap.add_argument("--out", default=str(HERE / "affine_search_results.json"))
    ap.add_argument("--shard", type=int, default=0)
    ap.add_argument("--shards", type=int, default=1)
    ap.add_argument("--shard-out", default="")
    ap.add_argument("--shard-dir", default=str(HERE / "_shards"))
    args = ap.parse_args()
    if args.shard_out:
        worker_main(args)
        return
    started = time.time()
    shard_dir = Path(args.shard_dir)
    shard_dir.mkdir(parents=True, exist_ok=True)
    procs = []
    logfiles = []
    for k in range(args.workers):
        so = shard_dir / ("shard_%02d.json" % k)
        logp = shard_dir / ("shard_%02d.log" % k)
        lf = open(logp, "w", encoding="utf-8")
        logfiles.append(lf)
        cmd = [sys.executable, "-u", str(Path(__file__).resolve()), "--shard", str(k),
               "--shards", str(args.workers), "--shard-out", str(so.resolve()),
               "--limit", str(args.limit), "--random-n", str(args.random_n)]
        procs.append(subprocess.Popen(cmd, stdout=lf, stderr=subprocess.STDOUT, cwd=str(HERE)))
    for k, p in enumerate(procs):
        rc = p.wait()
        if rc != 0:
            raise RuntimeError("shard %d exited %d; see %s" % (k, rc, shard_dir / ("shard_%02d.log" % k)))
    for lf in logfiles:
        lf.close()
    ub = build_u()
    vals = [x for x in enumerate_span(ub) if x != 0]
    if args.limit > 0:
        vals = vals[:args.limit]
    rnd = make_random(38038038, args.random_n)
    result = {
        "meta": {
            "script": "review/g38_affine/affine_search.py",
            "started_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "workers": args.workers,
            "python": sys.version,
            "dimension_U": len(ub),
            "U_definition": "span{Fix(Lambda) basis, RC0, RC1, C20c(0), P_T(0)}",
            "U_basis_hex": [ref.hexvec(v) for v in ub],
            "n_candidates_U": 1 << len(ub),
            "n_nonzero_U_tested": len(vals),
            "n_fixed_seed_random": args.random_n,
            "random_seed": 38038038,
            "note": ("zero a is excluded from the nonzero scan. For q=1 it is the linear case, "
                     "closed by G3.4. For q=-1 it is handled separately by "
                     "linear_reverser_zero_check.py (the forward-orbit basis images have rank 511). "
                     "Passing the relation test is necessary, not sufficient. Nonzero survivors "
                     "are not claimed to be symmetries."),
            "predicate": {
                "q1_centralizer": "R from forward P_T 0-orbit; XOR_{i in R}(P_T^{+i}(a) xor a)=0",
                "qm1_reverser": "R from forward P_T 0-orbit; XOR_{i in R}(P_T^{-i}(a) xor a)=0",
                "supersedes": "The pre-fix q=-1 branch used inverse-orbit relations with inverse candidate images, i.e. centralizer of P_T^{-1}; its q=-1 result is invalid and archived under superseded_qm1_wrong/.",
            },
        },
        "q1_centralizer": {},
        "qm1_reverser": {},
    }
    merged = {
        "q1": {"surv": set(), "rand": set(), "tested": 0},
        "qm1": {"surv": set(), "rand": set(), "tested": 0},
    }
    for k in range(args.workers):
        d = json.loads((shard_dir / ("shard_%02d.json" % k)).read_text(encoding="utf-8"))
        for key in ("q1", "qm1"):
            merged[key]["surv"].update(d[key]["survivor_indices"])
            merged[key]["rand"].update(d[key]["random_survivor_indices"])
            merged[key]["tested"] += len(d[key]["candidate_indices"])
    for q, key in [(1, "q1_centralizer"), (-1, "qm1_reverser")]:
        sk = "q1" if q == 1 else "qm1"
        surv = sorted(merged[sk]["surv"])
        rs = sorted(merged[sk]["rand"])
        result[key] = {
            "q": q,
            "tested": merged[sk]["tested"],
            "nonzero_accepting_indices": surv,
            "nonzero_accepting_hex": [ref.hexvec(ref.from_int(vals[i])) for i in surv],
            "random_survivor_indices": rs,
            "random_all_rejected": len(rs) == 0,
        }
        print(key, "tested", result[key]["tested"], "survivors", len(surv),
              "random_ok", result[key]["random_all_rejected"], flush=True)
    result["meta"]["elapsed_seconds"] = round(time.time() - started, 3)
    Path(args.out).write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    print("wrote", args.out, "total elapsed", result["meta"]["elapsed_seconds"])


if __name__ == "__main__":
    main()
