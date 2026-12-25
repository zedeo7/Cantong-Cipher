"""Independent SPEC-A2 5.1 bit model used by the G3.6 P6 search.

Written from the prose definition (three GF(2^8) MDS modes followed by sigma),
not from any earlier search/model script.  A 512-bit vector is a Python int;
byte j occupies bits 8*j..8*j+7 (little-endian within the byte).
"""
from __future__ import annotations

M = ((2, 3, 1, 1), (1, 2, 3, 1), (1, 1, 2, 3), (3, 1, 1, 2))
# Inverse of M over GF(2^8) with modulus 0x11B; checked by matrix multiply below.
MINV = ((14, 11, 13, 9), (9, 14, 11, 13), (13, 9, 14, 11), (11, 13, 9, 14))


def gf_mul(a: int, b: int) -> int:
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        a <<= 1
        if a & 0x100:
            a ^= 0x11B
        b >>= 1
    return p & 0xFF


GFMUL = [[gf_mul(a, b) for b in range(256)] for a in range(256)]


def gf_inv(a: int) -> int:
    if a == 0:
        raise ZeroDivisionError
    # a^254 in GF(2^8)
    r, b, e = 1, a, 254
    while e:
        if e & 1:
            r = gf_mul(r, b)
        b = gf_mul(b, b)
        e >>= 1
    return r


def byte_index(mode: int, line: int, n: int) -> int:
    """Flat byte index 16*i+4*j+k for the nth coordinate of one mode line."""
    i = line >> 2
    k = line & 3
    if mode == 0:       # vary i; line encodes (j,k)
        return 16 * n + 4 * (line >> 2) + (line & 3)
    if mode == 1:       # vary j; line encodes (i,k)
        return 16 * (line >> 2) + 4 * n + (line & 3)
    return 16 * (line >> 2) + 4 * (line & 3) + n   # mode 2: vary k


def apply_mode(v: list[int], mode: int, matrix=M) -> list[int]:
    out = list(v)
    for line in range(16):
        src = [v[byte_index(mode, line, n)] for n in range(4)]
        for row in range(4):
            acc = 0
            for col in range(4):
                acc ^= GFMUL[matrix[row][col]][src[col]]
            out[byte_index(mode, line, row)] = acc
    return out


def mds(v: list[int], inverse: bool = False) -> list[int]:
    v = list(v)
    if not inverse:
        for mode in (0, 1, 2):
            v = apply_mode(v, mode, M)
    else:
        for mode in (2, 1, 0):
            v = apply_mode(v, mode, MINV)
    return v


def sigma(v: list[int]) -> list[int]:
    out = [0] * 64
    for n, val in enumerate(v):
        out[(5 * n + 17) & 63] = val
    return out


def sigma_inv(v: list[int]) -> list[int]:
    return [v[(5 * n + 17) & 63] for n in range(64)]


def lam_bytes(v: list[int]) -> list[int]:
    return sigma(mds(v))


def lam_inv_bytes(v: list[int]) -> list[int]:
    return mds(sigma_inv(v), inverse=True)


def bytes_to_mask(v: list[int]) -> int:
    return int.from_bytes(bytes(v), "little")


def mask_to_bytes(mask: int) -> list[int]:
    return list(int(mask).to_bytes(64, "little"))


def make_cols(inverse: bool = False) -> list[int]:
    """512 output masks, one for each input bit 8*byte+bit."""
    cols = []
    for j in range(64):
        for b in range(8):
            v = [0] * 64
            v[j] = 1 << b
            out = lam_inv_bytes(v) if inverse else lam_bytes(v)
            cols.append(bytes_to_mask(out))
    return cols


COLS = make_cols(False)
INV_COLS = make_cols(True)


def lam_mask(x: int, cols=None) -> int:
    y = 0
    cols = COLS if cols is None else cols
    while x:
        low = x & -x
        y ^= cols[low.bit_length() - 1]
        x ^= low
    return y


def wt(mask: int) -> int:
    return mask.bit_count()


def check_inverse() -> bool:
    # M*MINV=I and Lambda inverse on all columns.
    for i in range(4):
        for j in range(4):
            acc = 0
            for k in range(4):
                acc ^= gf_mul(M[i][k], MINV[k][j])
            if acc != (i == j):
                return False
    for c in COLS:
        x = 0
        z = c
        while z:
            low = z & -z
            x ^= INV_COLS[low.bit_length() - 1]
            z ^= low
        if x.bit_count() != 1:
            return False
    return True


# GF(2^8) scalar multiplication of a 512-bit byte vector; Lambda is GF(256)-linear.
SCALAR_MAP: dict[int, tuple[int, ...]] = {}


def byte_scalar_mask(v: int, c: int) -> int:
    b = mask_to_bytes(v)
    return bytes_to_mask([GFMUL[c][x] for x in b])


if __name__ == "__main__":
    import json
    from pathlib import Path
    print(json.dumps({"inverse_ok": check_inverse(), "ncols": len(COLS)}))
