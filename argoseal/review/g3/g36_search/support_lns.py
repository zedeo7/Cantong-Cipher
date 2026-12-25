"""P6 support-space large-neighbourhood search around the 32 witness.

For a pair of allowed byte supports (S for x, T for y), solve the exact
GF(256) linear system x|_{S^c}=0, (Lambda x)|_{T^c}=0, then scan the resulting
codewords (all GF(256) scalars; random combinations if nullity > 1).
"""
from __future__ import annotations
import argparse, hashlib, itertools, json, os, random, time
from pathlib import Path
import independent_spec as S
from support_kernel import nullspace, vector_to_mask

HERE = Path(__file__).resolve().parent
GM = S.GFMUL
_S0 = _T0 = None


def _init(s0, t0):
    global _S0, _T0
    _S0, _T0 = s0, t0


def eval_word(Ss, vec, T=None):
    x = vector_to_mask(Ss, vec)
    y = S.lam_mask(x)
    return x.bit_count() + y.bit_count(), x, y


def scan_kernel(Ss, Ts, rng, max_random=384):
    """Return (best_tuple, dim, nscalar, nrandom, basis_idxs)."""
    basis, piv, _ = nullspace(Ss, Ts)
    d = len(basis)
    if d == 0:
        return None, 0, 0, 0, None
    best = None
    for bi, b in enumerate(basis):
        for c in range(1, 256):
            v = [GM[c][a] for a in b]
            f, x, y = eval_word(Ss, v)
            if best is None or f < best[0]:
                best = (f, x, y, Ss, Ts, d, ("scalar", bi, c))
                if f < 32:
                    return best, d, 255, 0, None
    nsc = 255 * d
    nrand = 0
    if d > 1:
        # Single-basis and pair combinations first (cheap deterministic coverage).
        combos = []
        for i in range(d):
            for j in range(i + 1, d):
                combos.append((i, j))
        random.shuffle(combos)
        for i, j in combos[:max_random]:
            for _ in range(6):
                c1 = rng.randrange(1, 256)
                c2 = rng.randrange(1, 256)
                v = [GM[c1][a] ^ GM[c2][b] for a, b in zip(basis[i], basis[j])]
                f, x, y = eval_word(Ss, v)
                nrand += 1
                if f < best[0]:
                    best = (f, x, y, Ss, Ts, d, ("pair", i, j, c1, c2))
                    if f < 32:
                        return best, d, nsc, nrand, None
        # Random dense coefficient combinations.
        for _ in range(max_random):
            v = [0] * len(Ss)
            for b in basis:
                c = rng.randrange(256)
                if c:
                    for k, a in enumerate(b):
                        v[k] ^= GM[c][a]
            f, x, y = eval_word(Ss, v)
            nrand += 1
            if f < best[0]:
                best = (f, x, y, Ss, Ts, d, ("random",))
                if f < 32:
                    return best, d, nsc, nrand, None
    return best, d, nsc, nrand, None


def solve_task(pair):
    Ss, Ts, seed = pair
    rng = random.Random(seed)
    best, d, nsc, nr, _ = scan_kernel(Ss, Ts, rng)
    if best is None:
        return None, 0, 0, 0
    f, x, y, Ss2, Ts2, dd, how = best
    if f > 32 and d <= 1:
        return None, d, nsc, nr
    return {
        "f": f, "x_hex": x.to_bytes(64, "little").hex(), "y_hex": y.to_bytes(64, "little").hex(),
        "wt_x": x.bit_count(), "wt_y": y.bit_count(), "S": Ss2, "T": Ts2,
        "dim": d, "how": str(how),
    }, d, nsc, nr


def make_pairs(S0, T0, phase, n=0, seed=0):
    rng = random.Random(seed)
    outS = [j for j in range(64) if j not in S0]
    outT = [j for j in range(64) if j not in T0]
    seq = 0
    def gen():
        nonlocal seq
        if phase == "small":
            for a in S0:
                for b in outS:
                    seq += 1
                    yield (sorted(set(S0) - {a} | {b}), T0, seed * 1000003 + seq)
            for a in T0:
                for b in outT:
                    seq += 1
                    yield (S0, sorted(set(T0) - {a} | {b}), seed * 1000003 + seq)
            for b in outS:
                for d in outT:
                    seq += 1
                    yield (sorted(set(S0) | {b}), sorted(set(T0) | {d}), seed * 1000003 + seq)
            for b in outS:
                seq += 1
                yield (sorted(set(S0) | {b}), T0, seed * 1000003 + seq)
            for d in outT:
                seq += 1
                yield (S0, sorted(set(T0) | {d}), seed * 1000003 + seq)
            # one add to each and one drop? (keeps sizes 13+7 or 11+9)
            for a in S0:
                for d in outT:
                    seq += 1
                    yield (sorted(set(S0) - {a}), sorted(set(T0) | {d}), seed * 1000003 + seq)
            for b in outS:
                for a in T0:
                    seq += 1
                    yield (sorted(set(S0) | {b}), sorted(set(T0) - {a}), seed * 1000003 + seq)
        elif phase == "swap1both":
            for a in S0:
                for b in outS:
                    Ss = sorted(set(S0) - {a} | {b})
                    for c in T0:
                        for d in outT:
                            seq += 1
                            yield (Ss, sorted(set(T0) - {c} | {d}), seed * 1000003 + seq)
        elif phase == "swap2S":
            for a, b in itertools.combinations(S0, 2):
                for c, d in itertools.combinations(outS, 2):
                    seq += 1
                    yield (sorted(set(S0) - {a, b} | {c, d}), T0, seed * 1000003 + seq)
        elif phase == "swap2T":
            for a, b in itertools.combinations(T0, 2):
                for c, d in itertools.combinations(outT, 2):
                    seq += 1
                    yield (S0, sorted(set(T0) - {a, b} | {c, d}), seed * 1000003 + seq)
        elif phase == "swap2S_1T":
            for a, b in itertools.combinations(S0, 2):
                for c, d in itertools.combinations(outS, 2):
                    Ss = sorted(set(S0) - {a, b} | {c, d})
                    for e in T0:
                        for g in outT:
                            seq += 1
                            yield (Ss, sorted(set(T0) - {e} | {g}), seed * 1000003 + seq)
        elif phase == "swap1S_2T":
            for a in S0:
                for b in outS:
                    Ss = sorted(set(S0) - {a} | {b})
                    for c, d in itertools.combinations(T0, 2):
                        for e, g in itertools.combinations(outT, 2):
                            seq += 1
                            yield (Ss, sorted(set(T0) - {c, d} | {e, g}), seed * 1000003 + seq)
        elif phase == "random":
            nfixed = n
            s_choices = [8, 9, 10, 11, 12, 13]
            t_choices = [8, 9, 10, 11, 12, 13]
            for _ in range(nfixed):
                s = rng.choice(s_choices)
                t = rng.choice(t_choices)
                if s + t > 31 or s + t < 20:
                    continue
                # bias toward full hyperplane slices / known structure for x
                if rng.random() < 0.5:
                    axis = rng.randrange(3)
                    fixed = rng.randrange(4)
                    plane = [j for j in range(64) if ((j >> (4 + 2 * (2 - axis))) & 3) == fixed]
                    # simpler: use explicit coordinate function
                    plane = []
                    for j in range(64):
                        i, jj, k = j >> 4, (j >> 2) & 3, j & 3
                        coord = (i, jj, k)[axis]
                        if coord == fixed:
                            plane.append(j)
                    if len(plane) >= s:
                        Ss = sorted(rng.sample(plane, s))
                    else:
                        Ss = sorted(rng.sample(range(64), s))
                else:
                    Ss = sorted(rng.sample(range(64), s))
                Ts = sorted(rng.sample(range(64), t))
                seq += 1
                yield (Ss, Ts, seed * 1000003 + seq)
        else:
            raise ValueError(phase)
    return gen()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("phase")
    ap.add_argument("--shard", type=int, default=0)
    ap.add_argument("--nshards", type=int, default=1)
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--n", type=int, default=1000)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--chunk", type=int, default=64)
    ap.add_argument("--anchor", default="")
    args = ap.parse_args()
    if args.anchor:
        d = json.load(open(args.anchor))
        x = int.from_bytes(bytes.fromhex(d["x_hex"]), "little")
        y = S.lam_mask(x)
    else:
        d = json.load(open(HERE.parent / "bit2/cms_k32_byte20_only.json"))
        x = int.from_bytes(bytes.fromhex(d["x_hex"]), "little")
        y = S.lam_mask(x)
    anchor_id = hashlib.sha256(x.to_bytes(64, "little")).hexdigest()[:8]
    S0 = [j for j in range(64) if x & (255 << (8 * j))]
    T0 = [j for j in range(64) if y & (255 << (8 * j))]
    tag = f"lns_{args.phase}_a{anchor_id}_s{args.seed}" + (f"_{args.limit}" if args.limit else "") + f"_sh{args.shard}of{args.nshards}"
    best = None
    stats = {}
    total = total_dimpos = nsc = nr = 0
    t0 = time.time()
    pool_path = HERE / f"POOL_f32_a{anchor_id}_{args.phase}_sh{args.shard}of{args.nshards}.jsonl"
    pool_seen = set()
    if pool_path.exists():
        for line in pool_path.read_text().splitlines():
            try:
                pool_seen.add(json.loads(line)["x_hex"])
            except Exception:
                pass
    pool_file = open(pool_path, "a", encoding="utf-8")
    gen = make_pairs(S0, T0, args.phase, args.n, args.seed)
    stop = False
    _init(S0, T0)
    def chunks():
        nonlocal total
        buf = []
        for gi, pair in enumerate(gen):
            if gi % args.nshards != args.shard:
                continue
            buf.append(pair)
            total += 1
            if len(buf) >= args.chunk:
                yield buf
                buf = []
            if args.limit and total >= args.limit:
                break
        if buf:
            yield buf
    try:
        for ci, chunk in enumerate(chunks()):
            res = [solve_task(p) for p in chunk]
            for item, dim, ns, n_r in res:
                if dim:
                    total_dimpos += 1
                stats[dim] = stats.get(dim, 0) + 1
                nsc += ns
                nr += n_r
                if item is not None and (best is None or item["f"] < best["f"]):
                    best = item
                    print(f"[{time.time()-t0:.1f}s] best {best['f']} ({best['wt_x']}+{best['wt_y']}) dim {dim} S={best['S']} T={best['T']} how={best['how']} total={total}", flush=True)
                    (HERE / f"{tag}_best.json").write_text(json.dumps(best, indent=2))
                    if best["f"] < 32:
                        (HERE / "HIT.json").write_text(json.dumps(best, indent=2))
                        print("HIT FOUND; stopping", flush=True)
                        stop = True
                        break
                if item is not None and item["f"] <= 32 and item["x_hex"] not in pool_seen:
                    pool_seen.add(item["x_hex"])
                    pool_file.write(json.dumps({"f": item["f"], "x_hex": item["x_hex"], "y_hex": item["y_hex"],
                                                "wt_x": item["wt_x"], "wt_y": item["wt_y"], "phase": args.phase,
                                                "seed": args.seed, "anchor": anchor_id}) + "\n")
                    pool_file.flush()
            if stop:
                break
            if ci % 20 == 0:
                print(f"[{time.time()-t0:.1f}s] total={total} dims={stats} best={best['f'] if best else None} nsc={nsc} nr={nr}", flush=True)
    finally:
        pool_file.close()
    summary = {"tag": tag, "phase": args.phase, "limit": args.limit, "n": args.n, "seed": args.seed,
               "shard": args.shard, "nshards": args.nshards, "total": total,
               "dim_hist": {str(k): v for k, v in sorted(stats.items())},
               "dimpos": total_dimpos, "scalar_evals": nsc, "random_evals": nr,
               "anchor": anchor_id, "pool_unique": len(pool_seen),
               "best": best, "seconds": time.time() - t0, "hit": bool(best and best["f"] < 32)}
    (HERE / f"{tag}_summary.json").write_text(json.dumps(summary, indent=2))
    print("DONE", json.dumps({k: v for k, v in summary.items() if k != "best"}), flush=True)


if __name__ == "__main__":
    main()
