"""Baseline bit/byte-level local search with incremental Lambda evaluation.

The output mask is updated by XORing precomputed SPEC columns (single bit) or
byte columns (byte replacement).  This is the direct, unrestricted search
space; most random moves are far above 32, so these runs mainly document
baseline difficulty rather than being expected to find the algebraic witness.
"""
from __future__ import annotations
import argparse, json, math, random, time
from pathlib import Path
import independent_spec as S
from pair_orbit import gen_shift

HERE = Path(__file__).resolve().parent
COLS = S.COLS
BYTECOLS = [[S.lam_mask(c << (8 * j)) for c in range(256)] for j in range(64)]


def witness_values():
    d = json.load(open(HERE.parent / "bit2/cms_k32_byte20_only.json"))
    return int.from_bytes(bytes.fromhex(d["x_hex"]), "little")


def seed_x(rng, kind):
    if kind == "witness":
        return witness_values()
    if kind == "witness_shift":
        z = gen_shift(witness_values(), (rng.randrange(4), rng.randrange(4), rng.randrange(4)))
        return S.byte_scalar_mask(z, rng.randrange(1, 256))
    if kind == "orbit_sum":
        w = witness_values()
        a = S.byte_scalar_mask(gen_shift(w, (rng.randrange(4), rng.randrange(4), rng.randrange(4))), rng.randrange(1, 256))
        b = S.byte_scalar_mask(gen_shift(w, (rng.randrange(4), rng.randrange(4), rng.randrange(4))), rng.randrange(1, 256))
        return a ^ b
    if kind == "random_sparse":
        x = 0
        for i in rng.sample(range(512), rng.choice([16, 32, 64, 128, 256])):
            x |= 1 << i
        return x
    if kind == "random_dense":
        return rng.getrandbits(512)
    if kind == "low_byte":
        # random input restricted to a 4x4 slice (16 bytes), the structural family
        # containing the known witness; this is a seed, not a codeword constraint.
        pivot = rng.randrange(4)
        plane = [j for j in range(64) if (j >> 4) == pivot]
        x = 0
        for j in rng.sample(plane, rng.choice([6, 8, 10, 12])):
            x |= rng.randrange(1, 256) << (8 * j)
        return x
    if kind == "low_byte_shift":
        # known 20-byte codeword orbit as a strong structured seed
        z = gen_shift(witness_values(), (rng.randrange(4), rng.randrange(4), rng.randrange(4)))
        return S.byte_scalar_mask(z, rng.randrange(1, 256))
    raise ValueError(kind)


def initial_best(rng, kind, seconds, mode, tag, tx_best=None):
    best = (10**9, None, None, None)
    t0 = time.time()
    restarts = iters = 0
    n = 512
    while time.time() - t0 < seconds:
        x = seed_x(rng, kind)
        y = S.lam_mask(x)
        f = x.bit_count() + y.bit_count()
        restarts += 1
        if mode == "bit_sa":
            steps = 4000
            while time.time() - t0 < seconds:
                for s in range(steps):
                    T = 30.0 * (0.3 / 30.0) ** (s / steps)
                    i = rng.randrange(n)
                    nx = x ^ (1 << i)
                    ny = y ^ COLS[i]
                    nf = nx.bit_count() + ny.bit_count()
                    if nf == 0:
                        continue
                    d = nf - f
                    if d <= 0 or rng.random() < math.exp(-d / T):
                        x, y, f = nx, ny, nf
                    iters += 1
                    if f < best[0]:
                        best = (f, x, y, iters)
                        save_best(tag, mode, kind, best, rng, seconds, t0)
                        if f < 32:
                            return best, iters, restarts, time.time() - t0, True
                    if time.time() - t0 >= seconds:
                        break
        elif mode == "bit_tabu":
            tabu = [0] * n
            it = 0
            miss = 0
            while it < 3000 and time.time() - t0 < seconds:
                bestmove = None
                bestval = 10**9
                xw = x
                yw = y
                for i in range(n):
                    nx = xw ^ (1 << i)
                    ny = yw ^ COLS[i]
                    nf = nx.bit_count() + ny.bit_count()
                    if nf == 0:
                        continue
                    if nf < bestval and (it >= tabu[i] or nf < best[0]):
                        bestval = nf
                        bestmove = i
                if bestmove is None:
                    break
                x ^= 1 << bestmove
                y ^= COLS[bestmove]
                f = bestval
                tabu[bestmove] = it + rng.randint(8, 24)
                it += 1
                iters += 1
                if f < best[0]:
                    best = (f, x, y, iters)
                    miss = 0
                    save_best(tag, mode, kind, best, rng, seconds, t0)
                    if f < 32:
                        return best, iters, restarts, time.time() - t0, True
                else:
                    miss += 1
                    if miss > 600:
                        break
        elif mode == "byte_tabu":
            tabu = [[0] * 256 for _ in range(64)]
            it = 0
            miss = 0
            while it < 400 and time.time() - t0 < seconds:
                bestmove = None
                bestval = 10**9
                xw = x
                yw = y
                for j in range(64):
                    old = (xw >> (8 * j)) & 255
                    base = xw & ~(255 << (8 * j))
                    for v in range(256):
                        if v == old:
                            continue
                        nx = base | (v << (8 * j))
                        ny = yw ^ BYTECOLS[j][old] ^ BYTECOLS[j][v]
                        nf = nx.bit_count() + ny.bit_count()
                        if nf == 0:
                            continue
                        if nf < bestval and (it >= tabu[j][v] or nf < best[0]):
                            bestval = nf
                            bestmove = (j, v)
                if bestmove is None:
                    break
                j, v = bestmove
                old = (x >> (8 * j)) & 255
                x = (x & ~(255 << (8 * j))) | (v << (8 * j))
                y ^= BYTECOLS[j][old] ^ BYTECOLS[j][v]
                f = bestval
                tabu[j][old] = it + rng.randint(4, 12)
                it += 1
                iters += 1
                if f < best[0]:
                    best = (f, x, y, iters)
                    miss = 0
                    save_best(tag, mode, kind, best, rng, seconds, t0)
                    if f < 32:
                        return best, iters, restarts, time.time() - t0, True
                else:
                    miss += 1
                    if miss > 60:
                        break
        else:
            raise ValueError(mode)
    return best, iters, restarts, time.time() - t0, False


def save_best(tag, mode, kind, best, rng, seconds, t0):
    f, x, y, iters = best
    out = {"f": f, "x_hex": x.to_bytes(64, "little").hex(), "y_hex": y.to_bytes(64, "little").hex(),
           "wt_x": x.bit_count(), "wt_y": y.bit_count(), "iter": iters, "mode": mode, "kind": kind,
           "tag": tag, "seed_state": str(rng.getstate())[:200], "elapsed": time.time() - t0}
    (HERE / f"BIT_{tag}_best.json").write_text(json.dumps(out, indent=2))
    if f < 32:
        (HERE / "HIT_BIT.json").write_text(json.dumps(out, indent=2))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=["bit_sa", "bit_tabu", "byte_tabu"], default="bit_sa")
    ap.add_argument("--kind", default="witness")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--seconds", type=float, default=60)
    ap.add_argument("--tag", default="bit_run")
    args = ap.parse_args()
    rng = random.Random(args.seed)
    t0 = time.time()
    best, iters, restarts, sec, hit = initial_best(rng, args.kind, args.seconds, args.mode, args.tag)
    f, x, y, _ = best
    summary = {"tag": args.tag, "mode": args.mode, "kind": args.kind, "seed": args.seed,
               "seconds": sec, "iterations": iters, "restarts": restarts, "best_f": f,
               "best": {"x_hex": x.to_bytes(64, "little").hex() if x is not None else None,
                        "y_hex": y.to_bytes(64, "little").hex() if y is not None else None,
                        "wt_x": x.bit_count() if x is not None else None,
                        "wt_y": y.bit_count() if y is not None else None},
               "hit": hit, "wall_start_unix": time.time() - sec}
    (HERE / f"BIT_{args.tag}_summary.json").write_text(json.dumps(summary, indent=2))
    print("DONE", json.dumps({k: v for k, v in summary.items() if k != "best"}), flush=True)


if __name__ == "__main__":
    main()
