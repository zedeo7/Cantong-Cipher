"""Scan sums of two axis-shift orbits of the 32 witness (GF(256) scaling included).

The 64-element translation group is abelian, so up to a common translation every
pair of orbit elements is (x, S*x) with S != identity.  We scan all 63 such S,
all nonzero GF(256) ratios a and all nonzero common scalars c.
"""
import json, time
from pathlib import Path
import independent_spec as S

HERE = Path(__file__).resolve().parent


def shift_mask(x: int, axis: int) -> int:
    """Cyclic coordinate shift along tensor axis 0/1/2 (weight preserving)."""
    v = S.mask_to_bytes(x)
    out = [0] * 64
    for line in range(16):
        for n in range(4):
            out[S.byte_index(axis, line, (n + 1) & 3)] = v[S.byte_index(axis, line, n)]
    return S.bytes_to_mask(out)


def gen_shift(x: int, steps: tuple[int, int, int]) -> int:
    z = x
    for axis, k in enumerate(steps):
        for _ in range(k):
            z = shift_mask(z, axis)
    return z


def byte_wt(z: int) -> int:
    return sum(1 for q in S.mask_to_bytes(z) if q)


if __name__ == "__main__":
    d = json.load(open(HERE.parent / "bit2/cms_k32_byte20_only.json"))
    x = int.from_bytes(bytes.fromhex(d["x_hex"]), "little")
    y = S.lam_mask(x)
    gx_all = [gen_shift(x, (a, b, c)) for a in range(4) for b in range(4) for c in range(4)]
    gx = list(dict.fromkeys(gx_all))
    gy = [S.lam_mask(z) for z in gx]
    m = len(gx)
    print("distinct orbit elements", m, flush=True)
    # scalars[c][i] = c * g_i, for c=0..255
    sx = [[0] * m for _ in range(256)]
    sy = [[0] * m for _ in range(256)]
    for i, (zx, zy) in enumerate(zip(gx, gy)):
        for c in range(1, 256):
            sx[c][i] = S.byte_scalar_mask(zx, c)
            sy[c][i] = S.byte_scalar_mask(zy, c)
    mul = S.GFMUL
    t0 = time.time()
    best = (10**9, None)
    minbyte = (10**9, None)
    lowbyte_candidates = []
    n = 0
    for j in range(1, m):
        for a in range(1, 256):
            # z = x + a*g_j, yz = y + a*gy_j
            z = gx[0] ^ sx[a][j]
            yz = gy[0] ^ sy[a][j]
            wb = byte_wt(z)
            if wb < minbyte[0]:
                minbyte = (wb, (j, a, z))
                print("new min byte", wb, "j", j, "a", a, "t", time.time() - t0, flush=True)
            if wb <= 31:
                lowbyte_candidates.append((wb, j, a))
            for c in range(1, 256):
                ca = mul[c][a]
                zz = sx[c][0] ^ sx[ca][j]
                yy = sy[c][0] ^ sy[ca][j]
                f = zz.bit_count() + yy.bit_count()
                n += 1
                if f < best[0]:
                    best = (f, {"j": j, "a": a, "c": c, "x": zz, "y": yy, "wt_byte": wb})
                    print("new best", f, "j", j, "a", a, "c", c, "wb", wb, "t", time.time() - t0, flush=True)
                    if f < 32:
                        out = {"f": f, "j": j, "a": a, "c": c, "x_hex": zz.to_bytes(64, "little").hex(),
                               "y_hex": yy.to_bytes(64, "little").hex()}
                        (HERE / "PAIR_ORBIT_HIT.json").write_text(json.dumps(out))
    print("DONE", best[0], {k: v for k, v in best[1].items() if k not in ("x", "y")}, "n", n,
          "sec", time.time() - t0, "lowbyte_candidates", len(lowbyte_candidates), flush=True)
    result = {"best": best[0], "params": {k: v for k, v in best[1].items() if k not in ("x", "y")},
              "x_hex": best[1]["x"].to_bytes(64, "little").hex(),
              "y_hex": best[1]["y"].to_bytes(64, "little").hex(),
              "min_byte_weight_pair": minbyte[0], "evaluated": n, "seconds": time.time() - t0}
    (HERE / "pair_orbit_result.json").write_text(json.dumps(result, indent=2))
