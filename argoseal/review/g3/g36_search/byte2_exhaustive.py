"""Exhaustive 2-byte replacement neighbourhood of the 32 witness (all 64 bytes).

For each of C(64,2)=2016 byte pairs, all 256^2 replacements are evaluated using
precomputed SPEC byte columns; this strictly contains the active-byte-only
2-byte scans and checks a very large immediate neighbourhood exactly.
"""
from __future__ import annotations
import argparse, itertools, json, time
from pathlib import Path
import independent_spec as S

HERE = Path(__file__).resolve().parent
_cache = {}


def bytecols(inverse=False):
    key = inverse
    if key not in _cache:
        cols = S.INV_COLS if inverse else S.COLS
        _cache[key] = [[S.lam_mask(c << (8 * j), cols) for c in range(256)] for j in range(64)]
    return _cache[key]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("side", choices=["x", "y"])
    ap.add_argument("--seconds", type=float, default=3600)
    args = ap.parse_args()
    d = json.load(open(HERE.parent / "bit2/cms_k32_byte20_only.json"))
    x = int.from_bytes(bytes.fromhex(d["x_hex"]), "little")
    y = int.from_bytes(bytes.fromhex(d["y_hex"]), "little")
    if args.side == "x":
        v, z = x, y
        inv = False
    else:
        v, z = y, x
        inv = True
    BC = bytecols(inv)
    t0 = time.time()
    best = (z.bit_count() + v.bit_count(), None)
    n = 0
    hit = None
    for i, j in itertools.combinations(range(64), 2):
        mi, mj = 255 << (8 * i), 255 << (8 * j)
        oi, oj = (v >> (8 * i)) & 255, (v >> (8 * j)) & 255
        basev = v & ~mi & ~mj
        basez = z ^ BC[i][oi] ^ BC[j][oj]
        for c in range(256):
            v1 = basev | (c << (8 * i))
            z1 = basez ^ BC[i][c]
            rowj = BC[j]
            for e in range(256):
                v2 = v1 | (e << (8 * j))
                z2 = z1 ^ rowj[e]
                f = v2.bit_count() + z2.bit_count()
                n += 1
                if f < best[0]:
                    best = (f, (i, j, c, e, v2, z2))
                    print(f"[{time.time()-t0:.1f}s] new best {f} bytes {i}<-{c}, {j}<-{e}", flush=True)
                    if args.side == "x":
                        rec = {"f": f, "side": "x", "i": i, "j": j, "c": c, "e": e,
                               "x_hex": v2.to_bytes(64, "little").hex(), "y_hex": z2.to_bytes(64, "little").hex(),
                               "wt_x": v2.bit_count(), "wt_y": z2.bit_count(), "evaluated": n,
                               "seconds": time.time() - t0}
                    else:
                        # v is y and z is x
                        rec = {"f": f, "side": "y", "i": i, "j": j, "c": c, "e": e,
                               "x_hex": z2.to_bytes(64, "little").hex(), "y_hex": v2.to_bytes(64, "little").hex(),
                               "wt_x": z2.bit_count(), "wt_y": v2.bit_count(), "evaluated": n,
                               "seconds": time.time() - t0}
                    (HERE / f"BYTE2_{args.side}_best.json").write_text(json.dumps(rec, indent=2))
                    if f < 32:
                        hit = rec
                        (HERE / "HIT.json").write_text(json.dumps(rec, indent=2))
                        break
            if hit:
                break
        if hit:
            break
        if time.time() - t0 > args.seconds:
            break
    summary = {"side": args.side, "seconds": time.time() - t0, "evaluated": n,
               "complete": n == 2016 * 65536, "best_f": best[0], "hit": bool(hit),
               "best": (HERE / f"BYTE2_{args.side}_best.json").exists()}
    (HERE / f"BYTE2_{args.side}_summary.json").write_text(json.dumps(summary, indent=2))
    print("DONE", json.dumps(summary), flush=True)


if __name__ == "__main__":
    main()
