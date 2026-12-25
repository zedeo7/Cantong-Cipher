"""Random walk / iterated local search over feasible byte-support pairs.

At each state (S,T), kernel(K_{S,T}) over GF(256) is computed exactly; every
basis direction is scanned over all 255 nonzero scalars (plus random
combinations if dim>1).  Random add/remove/swap moves are accepted only when
the new support pair still has a nonzero codeword kernel.
"""
from __future__ import annotations
import argparse, json, random, time, hashlib
from pathlib import Path
import independent_spec as S
from support_kernel import nullspace, vector_to_mask
from pair_orbit import gen_shift

HERE = Path(__file__).resolve().parent
GM = S.GFMUL
INV = [0] + [S.gf_inv(a) for a in range(1, 256)]


def normalize_x(x: int) -> str:
    b = S.mask_to_bytes(x)
    j0 = next((j for j, a in enumerate(b) if a), None)
    if j0 is None:
        return ""
    iv = INV[b[j0]]
    nb = [GM[iv][a] for a in b]
    return bytes(nb).hex()


def scan(Ss, Ts, rng, max_random=24, early=True):
    basis, piv, _ = nullspace(Ss, Ts)
    d = len(basis)
    if d == 0:
        return None, 0, 0, []
    best = None
    low = []
    for b in basis:
        for c in range(1, 256):
            v = [GM[c][a] for a in b]
            x = vector_to_mask(Ss, v)
            y = S.lam_mask(x)
            f = x.bit_count() + y.bit_count()
            if f == 0:
                continue
            if best is None or f < best[0]:
                best = (f, x, y, d)
            if f <= 33:
                low.append((f, x, y, d))
            if early and f < 32:
                return best, d, 255, low
    if d > 1:
        for _ in range(max_random):
            v = [0] * len(Ss)
            for b in basis:
                c = rng.randrange(256)
                if c:
                    for k, a in enumerate(b):
                        v[k] ^= GM[c][a]
            x = vector_to_mask(Ss, v)
            if x == 0:
                continue
            y = S.lam_mask(x)
            f = x.bit_count() + y.bit_count()
            if best is None or f < best[0]:
                best = (f, x, y, d)
            if f <= 33:
                low.append((f, x, y, d))
            if early and f < 32:
                return best, d, 255 + max_random, low
    return best, d, 255 * d + max_random, low


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--seconds", type=float, default=300)
    ap.add_argument("--tag", default="walk")
    ap.add_argument("--max-s", type=int, default=16)
    ap.add_argument("--max-t", type=int, default=16)
    ap.add_argument("--max-total", type=int, default=30)
    ap.add_argument("--max-dim", type=int, default=6)
    args = ap.parse_args()
    d0 = json.load(open(HERE.parent / "bit2/cms_k32_byte20_only.json"))
    x0 = int.from_bytes(bytes.fromhex(d0["x_hex"]), "little")
    y0 = S.lam_mask(x0)
    S0 = {j for j in range(64) if x0 & (255 << (8 * j))}
    T0 = {j for j in range(64) if y0 & (255 << (8 * j))}
    orbit_norm = set()
    for a in range(4):
        for b in range(4):
            for c in range(4):
                orbit_norm.add(normalize_x(gen_shift(x0, (a, b, c))))
    rng = random.Random(args.seed)
    t0 = time.time()
    Ss, Ts = set(S0), set(T0)
    visited = set()
    stats = {"steps": 0, "feasible": 0, "dim": {}, "best": 10**9, "scalar_evals": 0,
             "new32_orbits": 0, "total_retries": 0}
    new_path = HERE / f"WALK_{args.tag}_new32.jsonl"
    new_out = open(new_path, "a", encoding="utf-8")
    hit = False
    sig = (tuple(sorted(Ss)), tuple(sorted(Ts)))
    cur_basis = None
    bestrec = None
    lastlog = t0
    def propose():
        nonlocal Ss, Ts
        op = rng.random()
        if op < 0.36 and len(Ss) < args.max_s:
            add = rng.choice([j for j in range(64) if j not in Ss])
            return Ss | {add}, Ts, ("addS", add)
        if op < 0.72 and len(Ts) < args.max_t:
            add = rng.choice([j for j in range(64) if j not in Ts])
            return Ss, Ts | {add}, ("addT", add)
        if op < 0.86 and len(Ss) > 8:
            rem = rng.choice(list(Ss))
            return Ss - {rem}, Ts, ("dropS", rem)
        if len(Ts) > 7:
            rem = rng.choice(list(Ts))
            return Ss, Ts - {rem}, ("dropT", rem)
        add = rng.choice([j for j in range(64) if j not in Ss])
        return Ss | {add}, Ts, ("addS", add)
    while time.time() - t0 < args.seconds:
        sig = (tuple(sorted(Ss)), tuple(sorted(Ts)))
        if sig in visited:
            # perturb from current by a few add/drop moves regardless of feasibility,
            # then require feasibility below
            pass
        visited.add(sig)
        # Occasionally jump to a random larger support containing a basis-family
        # neighbourhood (diversification).
        best, dim, nev, low = scan(Ss, Ts, rng)
        stats["steps"] += 1
        stats["scalar_evals"] += nev
        stats["dim"][str(dim)] = stats["dim"].get(str(dim), 0) + 1
        if dim == 0:
            # infeasible state; fall back to a random feasible neighbourhood of origin
            Ss, Ts = set(S0), set(T0)
            for _ in range(rng.randint(1, 3)):
                Ss2, Ts2, _ = propose()
                if len(Ss2) + len(Ts2) <= args.max_total:
                    Ss, Ts = Ss2, Ts2
            continue
        stats["feasible"] += 1
        if best is not None and best[0] < stats["best"]:
            stats["best"] = best[0]
            f, x, y, dd = best
            bestrec = {"f": f, "x_hex": x.to_bytes(64, "little").hex(), "y_hex": y.to_bytes(64, "little").hex(),
                       "wt_x": x.bit_count(), "wt_y": y.bit_count(), "S": sorted(Ss), "T": sorted(Ts),
                       "dim": dd, "step": stats["steps"], "elapsed": time.time() - t0, "seed": args.seed}
            (HERE / f"WALK_{args.tag}_best.json").write_text(json.dumps(bestrec, indent=2))
            print(f"[{time.time()-t0:.1f}s] best {f} ({x.bit_count()}+{y.bit_count()}) dim {dd} |S|={len(Ss)} |T|={len(Ts)} step={stats['steps']}", flush=True)
            if f < 32:
                (HERE / "HIT.json").write_text(json.dumps(bestrec, indent=2))
                hit = True
                break
        if low:
            for f, x, y, dd in low:
                nx = normalize_x(x)
                if nx not in orbit_norm:
                    orbit_norm.add(nx)
                    stats["new32_orbits"] += 1
                    rec = {"f": f, "x_hex": x.to_bytes(64, "little").hex(), "y_hex": y.to_bytes(64, "little").hex(),
                           "wt_x": x.bit_count(), "wt_y": y.bit_count(), "S": sorted(Ss), "T": sorted(Ts),
                           "dim": dd, "step": stats["steps"], "elapsed": time.time() - t0}
                    new_out.write(json.dumps(rec) + "\n")
                    new_out.flush()
                    print(f"[{time.time()-t0:.1f}s] NEW f={f} orbit normalized={nx[:16]}...", flush=True)
        # Move: try proposals until a feasible kernel appears (bounded retries).
        moved = False
        for attempt in range(30):
            stats["total_retries"] += 1
            Ss2, Ts2, desc = propose()
            if len(Ss2) + len(Ts2) > args.max_total:
                continue
            b2, p2, _ = nullspace(sorted(Ss2), sorted(Ts2))
            d2 = len(b2)
            if d2 == 0 or d2 > args.max_dim:
                continue
            Ss, Ts = Ss2, Ts2
            moved = True
            break
        if not moved:
            # restart from the original support plus a random feasible perturbation
            Ss, Ts = set(S0), set(T0)
            for _ in range(rng.randint(1, 4)):
                for attempt in range(40):
                    Ss2, Ts2, _ = propose()
                    if len(Ss2) + len(Ts2) > args.max_total:
                        continue
                    b2, _, _ = nullspace(sorted(Ss2), sorted(Ts2))
                    if 0 < len(b2) <= args.max_dim:
                        Ss, Ts = Ss2, Ts2
                        break
        if time.time() - lastlog > 20:
            lastlog = time.time()
            print(f"[{lastlog-t0:.1f}s] steps={stats['steps']} feasible={stats['feasible']} dims={stats['dim']} best={stats['best']} new32={stats['new32_orbits']}", flush=True)
    new_out.close()
    summary = {"tag": args.tag, "seed": args.seed, "seconds": time.time() - t0, "seconds_requested": args.seconds,
               **stats, "hit": hit, "best_record": bestrec,
               "exit_code": 0}
    (HERE / f"WALK_{args.tag}_summary.json").write_text(json.dumps(summary, indent=2))
    print("DONE", json.dumps({k: v for k, v in summary.items() if k not in ("best_record", "dim")}), flush=True)


if __name__ == "__main__":
    main()
