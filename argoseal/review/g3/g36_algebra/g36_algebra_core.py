"""G3.6 P4 shared core: GF(2^8), AES MDS M, Lambda_tensor; independent of other branches.
Written from docs/SPEC-A2.md section 5.1.
"""
import itertools, json
from pathlib import Path

M = ((2, 3, 1, 1), (1, 2, 3, 1), (1, 1, 2, 3), (3, 1, 1, 2))
MINV = ((14, 11, 13, 9), (9, 14, 11, 13), (13, 9, 14, 11), (11, 13, 9, 14))


def gf_mul(a, b):
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        a <<= 1
        if a & 0x100:
            a ^= 0x11B
        b >>= 1
    return p & 0xFF


def gf_pow(a, e):
    r = 1
    while e:
        if e & 1:
            r = gf_mul(r, a)
        a = gf_mul(a, a)
        e >>= 1
    return r


def gf_inv(a):
    assert a
    return gf_pow(a, 254)


# multiplication-by-a tables
MULT = [[gf_mul(a, b) for b in range(256)] for a in range(256)]


def idx(mode, line, n):
    """byte index of line n in transition mode."""
    if mode == 0:
        return 16 * n + 4 * (line >> 2) + (line & 3)
    if mode == 1:
        return 16 * (line >> 2) + 4 * n + (line & 3)
    return 16 * (line >> 2) + 4 * (line & 3) + n


def mode_apply(x, mode, matrix=M):
    b = list(x)
    for line in range(16):
        v = [x[idx(mode, line, n)] for n in range(4)]
        for r in range(4):
            acc = 0
            for c in range(4):
                acc ^= MULT[matrix[r][c]][v[c]]
            b[idx(mode, line, r)] = acc
    return b


def A(x):
    for mode in (0, 1, 2):
        x = mode_apply(x, mode)
    return x


def sigma_index(n):
    return (5 * n + 17) & 63


def lam(x):
    a = A(x)
    y = [0] * 64
    for n in range(64):
        y[sigma_index(n)] = a[n]
    return y


def lam_inv(y):
    a = [y[sigma_index(n)] for n in range(64)]
    for mode in (2, 1, 0):
        a = mode_apply(a, mode, MINV)
    return a


def wt(v):
    return sum(1 for t in v if t)


def bitwt(v):
    return sum(t.bit_count() for t in v)


def byte_lines(mode):
    """list of 16 lists of 4 byte indices (input+output share indices)."""
    return [[idx(mode, l, n) for n in range(4)] for l in range(16)]


def support(x):
    return {i for i, v in enumerate(x) if v}


def support_profile(x):
    x = list(x)
    return {
        "wt_bit_x": bitwt(x), "wt_bit_lx": bitwt(lam(x)),
        "wt_byte_x": wt(x), "wt_byte_lx": wt(lam(x)),
        "sum_bit": bitwt(x) + bitwt(lam(x)),
        "sum_byte": wt(x) + wt(lam(x)),
    }


def selftest():
    # M * MINV = I
    for i in range(4):
        for j in range(4):
            acc = 0
            for k in range(4):
                acc ^= gf_mul(M[i][k], MINV[k][j])
            assert acc == (i == j)
    # lam inverse on basis and a few vectors
    for i in range(64):
        e = [0] * 64
        e[i] = 1
        assert lam_inv(lam(e)) == e
    # known witnesses
    x = [0] * 64
    x[:4] = [0x0E, 0x09, 0x0D, 0x0B]
    r = support_profile(x)
    assert (r["wt_byte_x"], r["wt_byte_lx"], r["wt_bit_x"], r["wt_bit_lx"]) == (4, 16, 11, 23)
    xb = bytes.fromhex("080e00020000000000000000000000000e0a02000000000000000000000000000002080e00000000000000000000000002000e0a000000000000000000000000")
    r2 = support_profile(list(xb))
    assert r2["sum_bit"] == 32 and r2["wt_byte_x"] == 12 and r2["wt_byte_lx"] == 8, r2
    return True


if __name__ == "__main__":
    print(json.dumps({"selftest": selftest()}))
