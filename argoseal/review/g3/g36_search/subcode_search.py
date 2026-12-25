"""Tabu / simulated-annealing search in the GF(256) shift-orbit subcode C0.

C0 = GF(256)-span of the 32 distinct tensor-axis shifts of the weight-32
witness.  Every generator has bit weight 32, every GF(256) multiple of every
generator is scanned separately and has weight >=32.  Here arbitrary
multi-generator combinations are explored, so this is a restricted but larger
search than pair sums.
"""
from __future__ import annotations
import argparse, json, math, random, time
from pathlib import Path
import independent_spec as S
from pair_orbit import gen_shift

HERE = Path(__file__).resolve().parent


def build_generators():
    d = json.load(open(HERE.parent / "bit2/cms_k32_byte20_only.json"))
    x = int.from_bytes(bytes.fromhex(d["x_hex"]), "little")
    gx = list(dict.fromkeys(gen_shift(x, (a, b, c)) for a in range(4) for b in range(4) for c in range(4)))
    gy = [S.lam_mask(z) for z in gx]
    return gx, gy


def make_tables(gx, gy):
    # tabx[i][c] = c (GF256 scalar) times generator i
    n = len(gx)
    tx = [[0] * 256 for _ in range(n)]
    ty = [[0] * 256 for _ in range(n)]
    for i in range(n):
        bx = S.mask_to_bytes(gx[i])
        by = S.mask_to_bytes(gy[i])
        for c in range(1, 256):
            gm = S.GFMUL[c]
            tx[i][c] = S.bytes_to_mask([gm[a] for a in bx])
            ty[i][c] = S.bytes_to_mask([gm[a] for a in by])
    return tx, ty


def eval_u(u, tx, ty):
    cx = cy = 0
    for i, c in enumerate(u):
        cx ^= tx[i][c]
        cy ^= ty[i][c]
    return cx, cy, cx.bit_count() + cy.bit_count()


def initial_u(rng, kind, n):
    u = [0] * n
    if kind == "orbit":
        u[rng.randrange(n)] = rng.randrange(1, 256)
    elif kind == "sparse2":
        for i in rng.sample(range(n), 2):
            u[i] = rng.randrange(1, 256)
    elif kind == "sparse":
        for i in rng.sample(range(n), rng.randint(2, 8)):
            u[i] = rng.randrange(1, 256)
    elif kind == "dense":
        u = [rng.randrange(1, 256) for _ in range(n)]
    else:
        raise ValueError(kind)
    return u


def run_tabu(tx, ty, rng, seconds, kind, max_iter, patience, tenure_lo, tenure_hi,
             verbose=False, tag="", global_best=None):
    n = len(tx)
    t0 = time.time()
    if global_best is None:
        global_best = (10**9, None, None, None, None)
    it_total = 0
    restarts = 0
    since_improve = 0
    while time.time() - t0 < seconds:
        u = initial_u(rng, kind, n)
        cx, cy, f = eval_u(u, tx, ty)
        tabu = [[0] * 256 for _ in range(n)]
        local_best = f
        patience_used = 0
        miss = 0
        it = 0
        while it < max_iter and time.time() - t0 < seconds:
            best_move = None
            best_val = 10**9
            for i in range(n):
                cur = u[i]
                bx = cx ^ tx[i][cur]
                by = cy ^ ty[i][cur]
                rowx = tx[i]
                rowy = ty[i]
                trow = tabu[i]
                for v in range(256):
                    if v == cur:
                        continue
                    nf = (bx ^ rowx[v]).bit_count() + (by ^ rowy[v]).bit_count()
                    if nf == 0:       # x=0 is not an admissible separator witness
                        continue
                    if nf < best_val:
                        if it < trow[v] and nf >= global_best[0]:
                            continue
                        best_val = nf
                        best_move = (i, v)
            if best_move is None:
                break
            i, v = best_move
            old = u[i]
            cx ^= tx[i][old] ^ tx[i][v]
            cy ^= ty[i][old] ^ ty[i][v]
            u[i] = v
            f = best_val
            tabu[i][old] = it + rng.randint(tenure_lo, tenure_hi)
            it += 1
            it_total += 1
            if f < local_best:
                local_best = f
                since_improve = 0
                miss = 0
            else:
                miss += 1
            if f < global_best[0]:
                global_best = (f, list(u), cx, cy, it_total)
                out = {"f": f, "u": list(u), "x_hex": cx.to_bytes(64, "little").hex(),
                       "y_hex": cy.to_bytes(64, "little").hex(), "wt_x": cx.bit_count(),
                       "wt_y": cy.bit_count(), "iter": it_total, "kind": kind, "tag": tag,
                       "elapsed": time.time() - t0}
                (HERE / f"SUBC0_{tag}_best.json").write_text(json.dumps(out, indent=2))
                if verbose:
                    print(f"[{time.time()-t0:.1f}s] global best {f} ({out['wt_x']}+{out['wt_y']}) it={it_total} kind={kind}", flush=True)
                if f < 32:
                    (HERE / "HIT_SUBC0.json").write_text(json.dumps(out, indent=2))
                    return global_best, it_total, restarts, time.time() - t0, True
            # Restart from a fresh seed after a long non-improving walk.
            if miss > patience:
                break
        restarts += 1
    return global_best, it_total, restarts, time.time() - t0, False


def run_sa(tx, ty, rng, seconds, kind, t_hi=24.0, t_lo=0.6, verbose=False, tag="",
           global_best=None):
    n = len(tx)
    t0 = time.time()
    if global_best is None:
        global_best = (10**9, None, None, None, None)
    it_total = 0
    restarts = 0
    while time.time() - t0 < seconds:
        u = initial_u(rng, kind, n)
        cx, cy, f = eval_u(u, tx, ty)
        # one geometric temperature schedule per restart, ~1.0 second nominal
        steps = 1500
        while time.time() - t0 < seconds:
            for s in range(steps):
                frac = s / steps
                T = t_hi * (t_lo / t_hi) ** frac
                i = rng.randrange(n)
                old = u[i]
                v = rng.randrange(256)
                if v == old:
                    continue
                nf = (cx ^ tx[i][old] ^ tx[i][v]).bit_count() + (cy ^ ty[i][old] ^ ty[i][v]).bit_count()
                if nf == 0:
                    continue
                d = nf - f
                if d <= 0 or rng.random() < math.exp(-d / T):
                    cx ^= tx[i][old] ^ tx[i][v]
                    cy ^= ty[i][old] ^ ty[i][v]
                    u[i] = v
                    f = nf
                    it_total += 1
                    if f < global_best[0]:
                        global_best = (f, list(u), cx, cy, it_total)
                        out = {"f": f, "u": list(u), "x_hex": cx.to_bytes(64, "little").hex(),
                               "y_hex": cy.to_bytes(64, "little").hex(), "wt_x": cx.bit_count(),
                               "wt_y": cy.bit_count(), "iter": it_total, "kind": kind, "tag": tag,
                               "elapsed": time.time() - t0}
                        (HERE / f"SUBC0_{tag}_best.json").write_text(json.dumps(out, indent=2))
                        if verbose:
                            print(f"[{time.time()-t0:.1f}s] global best {f} it={it_total} kind={kind}", flush=True)
                        if f < 32:
                            (HERE / "HIT_SUBC0.json").write_text(json.dumps(out, indent=2))
                            return global_best, it_total, restarts, time.time() - t0, True
                if time.time() - t0 >= seconds:
                    break
        restarts += 1
    return global_best, it_total, restarts, time.time() - t0, False


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=["tabu", "sa"], default="tabu")
    ap.add_argument("--kind", default="orbit")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--seconds", type=float, default=60)
    ap.add_argument("--tag", default="run")
    ap.add_argument("--max-iter", type=int, default=500)
    ap.add_argument("--patience", type=int, default=80)
    ap.add_argument("--tenure-lo", type=int, default=3)
    ap.add_argument("--tenure-hi", type=int, default=10)
    args = ap.parse_args()
    gx, gy = build_generators()
    assert len(gx) == 32 and all((z.bit_count() + S.lam_mask(z).bit_count()) == 32 for z in gx)
    tx, ty = make_tables(gx, gy)
    rng = random.Random(args.seed)
    t0 = time.time()
    if args.mode == "tabu":
        best, it, restarts, sec, hit = run_tabu(tx, ty, rng, args.seconds, args.kind, args.max_iter,
                                                args.patience, args.tenure_lo, args.tenure_hi,
                                                verbose=True, tag=args.tag)
    else:
        best, it, restarts, sec, hit = run_sa(tx, ty, rng, args.seconds, args.kind, verbose=True, tag=args.tag)
    summary = {"tag": args.tag, "mode": args.mode, "kind": args.kind, "seed": args.seed,
               "seconds_requested": args.seconds, "seconds": sec, "iterations": it, "restarts": restarts,
               "best_f": best[0], "best": {"f": best[0], "u": best[1],
                    "x_hex": best[2].to_bytes(64, "little").hex() if best[2] is not None else None,
                    "y_hex": best[3].to_bytes(64, "little").hex() if best[3] is not None else None,
                    "wt_x": best[2].bit_count() if best[2] is not None else None,
                    "wt_y": best[3].bit_count() if best[3] is not None else None},
               "hit": hit, "wall_start_unix": time.time() - sec}
    (HERE / f"SUBC0_{args.tag}_summary.json").write_text(json.dumps(summary, indent=2))
    print("DONE", json.dumps({k: v for k, v in summary.items() if k != "best"}), flush=True)


if __name__ == "__main__":
    main()
