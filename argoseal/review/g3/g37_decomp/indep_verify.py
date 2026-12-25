"""Independent verification of G3.7 P3's layered rank cuts.

This module intentionally does not import strong_lib's oracle.  It rebuilds
the four layer maps from the SPEC's GF(256) matrices, solves the homogeneous
systems by 512-bit integer elimination in *uncompressed* coordinates, and
enumerates the nullspace itself.  Every emitted cut (not only its orbit
representative) is checked.
"""
from __future__ import annotations

import json
import re
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
G3 = HERE.parents[1] / "g3"
G36 = G3 / "g36_decomp"
for p in (G3 / "_pydeps", G3 / "bit", G3 / "bit_milp2"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import bit_model as BM
import spec_lambda as SL


def gf_mul(a, b):
    res = 0
    for _ in range(8):
        if b & 1:
            res ^= a
        a <<= 1
        if a & 0x100:
            a ^= 0x11B
        b >>= 1
    return res & 0xFF


def idx(mode, line, n):
    if mode == 0:
        return 16 * n + 4 * (line >> 2) + (line & 3)
    if mode == 1:
        return 16 * (line >> 2) + 4 * n + (line & 3)
    return 16 * (line >> 2) + 4 * (line & 3) + n


def apply_mode(a, mode):
    b = list(a)
    for line in range(16):
        ins = [idx(mode, line, n) for n in range(4)]
        v = [a[i] for i in ins]
        for r in range(4):
            acc = 0
            for c in range(4):
                acc ^= gf_mul(BM.M[r][c], v[c])
            b[ins[r]] = acc
    return b


def apply_modes(a, lo, hi):
    v = list(a)
    for mode in range(lo, hi):
        v = apply_mode(v, mode)
    return v


class IndependentLayers:
    def __init__(self):
        self._rows = {}
        # columns[(lo,hi)][input bit 8*b+k] = 512-bit output at layer hi.
        self.columns = {}
        for lo in range(4):
            for hi in range(lo + 1, 4):
                cols = []
                for byte in range(64):
                    for bit in range(8):
                        v = [0] * 64
                        v[byte] = 1 << bit
                        w = apply_modes(v, lo, hi)
                        mask = 0
                        for j, z in enumerate(w):
                            mask |= z << (8 * j)
                        cols.append(mask)
                self.columns[(lo, hi)] = cols
        # sanity against the audited Lambda columns (lo=0,hi=3 plus sigma)
        # and spec_lambda's independent full Lambda.
        self.crosscheck_ok = True
        for bitpos in range(0, 512, 37):
            v = [0] * 64
            v[bitpos // 8] = 1 << (bitpos % 8)
            w = apply_modes(v, 0, 3)
            y = SL.lam(v)
            for j in range(64):
                if w[j] != y[(5 * j + 17) & 63]:
                    self.crosscheck_ok = False
            # IndependentLayer's columns are pre-sigma A; BM.COLS is Lambda.
            # Compare after moving each output byte through sigma.
            ours = self.columns[(0, 3)][bitpos]
            moved = 0
            for j in range(64):
                moved |= ((ours >> (8 * j)) & 0xFF) << (8 * ((5 * j + 17) & 63))
            if moved != BM.COLS[bitpos]:
                self.crosscheck_ok = False
        assert self.crosscheck_ok

    def rows(self, lo, hi):
        if (lo, hi) in self._rows:
            return self._rows[(lo, hi)]
        cols = self.columns[(lo, hi)]
        rows = [0] * 512
        for cidx, c in enumerate(cols):
            z = c
            while z:
                lb = z & -z
                rows[lb.bit_length() - 1] |= 1 << cidx
                z ^= lb
        self._rows[(lo, hi)] = rows
        return rows

    def subspace(self, layers, supports):
        layers = tuple(layers)
        lo = layers[0]
        allowed_pos = [8 * b + k for b in supports[0] for k in range(8)]
        allowed_mask = 0
        for p in allowed_pos:
            allowed_mask |= 1 << p
        piv = {}
        for hi in layers[1:]:
            out_allowed = set(supports[layers.index(hi)])
            rows = self.rows(lo, hi)
            for j in range(512):
                if (j >> 3) in out_allowed:
                    continue
                r = rows[j] & allowed_mask
                while r:
                    p = r.bit_length() - 1
                    q = piv.get(p)
                    if q is None:
                        piv[p] = r
                        break
                    r ^= q
        dim = len(allowed_pos) - len(piv)
        if dim == 0:
            return 0, [], 0
        for p in sorted(piv):
            rp = piv[p]
            for q in list(piv):
                if q != p and ((piv[q] >> p) & 1):
                    piv[q] ^= rp
        free = [p for p in allowed_pos if p not in piv]
        basis = []
        for f in free:
            v = 1 << f
            for p, rp in piv.items():
                if (rp >> f) & 1:
                    v |= 1 << p
            basis.append(v)
        # verify each basis vector satisfies every forbidden equation.
        for hi in layers[1:]:
            out_allowed = set(supports[layers.index(hi)])
            rows = self.rows(lo, hi)
            for j in range(512):
                if (j >> 3) in out_allowed:
                    continue
                for v in basis:
                    if (v & rows[j]).bit_count() & 1:
                        raise AssertionError("independent nullspace basis fails equation")
        return dim, basis, len(piv)

    def apply_map(self, lo, hi, xmask):
        cols = self.columns[(lo, hi)]
        y = 0
        z = xmask
        while z:
            lb = z & -z
            y ^= cols[lb.bit_length() - 1]
            z ^= lb
        return y

    def min_weight_03(self, basis, stop_at=30):
        d = len(basis)
        by = [self.apply_map(0, 3, v) for v in basis]
        x = 0
        y = 0
        best = 10 ** 9
        bx = 0
        exhaustive = True
        for g in range(1, 1 << d):
            bit = (g & -g).bit_length() - 1
            x ^= basis[bit]
            y ^= by[bit]
            w = x.bit_count() + y.bit_count()
            if w < best:
                best = w
                bx = x
                if best <= stop_at:
                    exhaustive = False
                    break
        return best, bx, exhaustive, y


def verify_cut(oi, cut, basis_cache=None):
    layers = tuple(cut[0])
    supports = tuple(tuple(x) for x in cut[1])
    kind = cut[2]
    if len(layers) < 2 or any(l not in range(4) for l in layers):
        return {"ok": False, "reason": "bad layers", "cut": cut}
    d, basis, rank = oi.subspace(layers, supports)
    m = re.search(r"minw_(\d+)", kind)
    if m:
        label = int(m.group(1))
        if not (0 in layers and 3 in layers):
            return {"ok": False, "reason": "minw cut lacks endpoints", "cut": cut}
        if d == 0:
            # A minw cut is still a valid no-good if the space is zero, but
            # labels from the runner should have dim>0. Flag for inspection.
            return {"ok": False, "reason": "minw label but dim=0", "cut": cut}
        if d > 22:
            return {"ok": False, "reason": "dim>22 not independently enumerated", "dim": d, "cut": cut}
        best, bx, ex, y = oi.min_weight_03(basis, stop_at=30)
        ok = ex and best > 30
        return {"ok": ok, "kind": "minweight", "dim": d, "minw": best,
                "label": label, "label_matches": best == label,
                "exhaustive": ex, "wt_x": bx.bit_count(), "wt_y": y.bit_count(),
                "layers": list(layers)}
    else:
        ok = d == 0
        return {"ok": ok, "kind": "rank_zero", "dim": d, "layers": list(layers)}


def main():
    t0 = time.time()
    oi = IndependentLayers()
    seed = json.loads((G36 / "merged_cuts.json").read_text(encoding="utf-8"))
    seed_cuts = [[[0, 3], [S, U], "seed_" + k] for S, U, k in seed]
    tags = [x for x in sys.argv[1:] if not x.startswith("--")]
    if not tags:
        tags = ["v3_cp_sym8", "v3_cp_sym16", "v3_highs_sym8"]
    states = {}
    for tag in tags:
        p = HERE / f"{tag}_state.json"
        if p.exists():
            states[tag] = json.loads(p.read_text(encoding="utf-8"))
    print("loaded states", {k: len(v["cuts"]) for k, v in states.items()}, flush=True)

    # Check state/log count consistency and where the extra rows are.
    log_check = {}
    for tag, st in states.items():
        recs = [json.loads(l) for l in (HERE / f"{tag}.jsonl").read_text().splitlines() if l.strip()]
        iters = [r for r in recs if r.get("event") == "iter"]
        log_check[tag] = {
            "iters_logged": len(iters),
            "state_iters": st["iters"],
            "log_cuts_added_sum": sum(r.get("cuts_added", 0) for r in iters),
            "state_rows_minus_seed": len(st["cuts"]) - len(seed),
            "final_log": recs[-1].get("final") if recs and recs[-1].get("event") == "end" else None,
            "elapsed_s": recs[-1].get("elapsed_s") if recs and recs[-1].get("event") == "end" else st.get("elapsed_s"),
        }
    print("log_check", json.dumps(log_check), flush=True)

    # Verify all seed cuts with the second implementation, then all new union.
    seed_res = [verify_cut(oi, c) for c in seed_cuts]
    print("seed checked", len(seed_res), "bad", sum(not r["ok"] for r in seed_res),
          "time", round(time.time() - t0, 2), flush=True)
    new_union = {}
    for tag, st in states.items():
        for c in st["cuts"][len(seed):]:
            key = (tuple(c[0]), tuple(tuple(x) for x in c[1]))
            if key not in new_union:
                new_union[key] = c
    new_res = [verify_cut(oi, c) for c in new_union.values()]
    bad = [{"cut": c, "res": r} for c, r in zip(new_union.values(), new_res) if not r["ok"]]
    print("new union", len(new_union), "bad", len(bad),
          "time", round(time.time() - t0, 2), flush=True)
    if bad:
        print("BAD sample", bad[:3], flush=True)

    by_kind = {}
    by_layers = {}
    minw_hist = {}
    for r in new_res:
        by_kind[r["kind"]] = by_kind.get(r["kind"], 0) + 1
        key = "".join(map(str, r["layers"]))
        by_layers[key] = by_layers.get(key, 0) + 1
        if r["kind"] == "minweight":
            minw_hist[str(r["minw"])] = minw_hist.get(str(r["minw"]), 0) + 1
    union_stats = {
        "n_seed": len(seed_cuts), "seed_bad": sum(not r["ok"] for r in seed_res),
        "n_new_union": len(new_union), "new_bad": len(bad),
        "new_by_kind": by_kind, "new_by_layers": by_layers,
        "new_minw_hist": minw_hist,
        "new_rank_zero": sum(r["kind"] == "rank_zero" for r in new_res),
        "new_minweight": sum(r["kind"] == "minweight" for r in new_res),
        "minw_label_mismatches": sum(r.get("kind") == "minweight" and not r.get("label_matches", False) for r in new_res),
        "max_new_dim_enumerated": max([r.get("dim", 0) for r in new_res if r["kind"] == "minweight"] or [0]),
        "log_check": log_check,
        "time_seconds_verify": round(time.time() - t0, 2),
        "time_utc": datetime.now(timezone.utc).isoformat(),
        "oi_crosscheck_ok": oi.crosscheck_ok,
    }
    (HERE / "indep_verify_report.json").write_text(json.dumps({
        "summary": union_stats,
        "bad": bad[:20],
        "per_run": {tag: {"summary": json.loads((HERE / f"{tag}_summary.json").read_text())} for tag in states},
    }, indent=2), encoding="utf-8")
    print(json.dumps(union_stats, indent=2), flush=True)

    # Independent replays of the union with CP-SAT and HiGHS.
    if "--no-replay" not in sys.argv:
        from cpsat_master import CPSATMaster
        from strong_lib import Master
        union_cuts = seed_cuts + list(new_union.values())
        print("replay union rows", len(union_cuts), flush=True)
        cp = CPSATMaster(workers=8, seed=7)
        for c in union_cuts:
            cp.add_support_cut({l: s for l, s in zip(c[0], c[1])})
        t = time.time()
        st, obj, db, sup = cp.solve(300.0)
        cp_res = {"status": st, "objective": obj, "dual_bound": db,
                  "seconds": round(time.time() - t, 2),
                  "sizes": [len(x) for x in sup] if sup else None,
                  "supports": [list(x) for x in sup] if sup else None}
        # The returned support pair is just useful diagnostics (master may
        # return a relaxation point, not a real codeword).
        print("CP-SAT union replay", cp_res, flush=True)
        h = Master(threads=8, seed=1)
        for c in union_cuts:
            h.add_support_cut({l: s for l, s in zip(c[0], c[1])})
        t = time.time()
        st2, info2, sup2 = h.solve(300.0)
        hi_res = {"status": st2, "objective": info2.objective_function_value,
                  "dual_bound": info2.mip_dual_bound,
                  "nodes": info2.mip_node_count,
                  "seconds": round(time.time() - t, 2),
                  "sizes": [len(x) for x in sup2] if sup2 else None,
                  "supports": [list(x) for x in sup2] if sup2 else None}
        print("HiGHS union replay", hi_res, flush=True)
        replay = {"union_rows": len(union_cuts), "cpsat": cp_res, "highs": hi_res}
        (HERE / "union_replay.json").write_text(json.dumps(replay, indent=2), encoding="utf-8")
        d = json.loads((HERE / "indep_verify_report.json").read_text())
        d["replay"] = replay
        (HERE / "indep_verify_report.json").write_text(json.dumps(d, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
