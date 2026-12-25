#!/usr/bin/env python3
"""G3.2 adversarial verification: independent T64-2 / TEM-512 model.

Written from docs/SPEC-A2.md section 5 only.  Does not import any G3 author
script.  GF(2^8) arithmetic uses xtime-based full multiplication tables; the
Lambda tensor uses a flat byte array with explicit index lines; ChaCha uses
struct words.  Everything here is analysis-only, no production code is touched.
"""
from __future__ import annotations

import hashlib
import hmac
import struct

MASK32 = 0xFFFFFFFF
BLOCK = 64


# ---------------------------------------------------------------- GF(2^8) ----
def _xtime(a: int) -> int:
    a <<= 1
    if a & 0x100:
        a ^= 0x11B
    return a & 0xFF


# 256x256 full multiplication table built from repeated xtime (no log/exp).
MUL = [[0] * 256 for _ in range(256)]
for _a in range(256):
    for _b in range(256):
        _x, _r = _a, 0
        _y = _b
        while _y:
            if _y & 1:
                _r ^= _x
            _x = _xtime(_x)
            _y >>= 1
        MUL[_a][_b] = _r

M = ((2, 3, 1, 1), (1, 2, 3, 1), (1, 1, 2, 3), (3, 1, 1, 2))
MINV = ((14, 11, 13, 9), (9, 14, 11, 13), (13, 9, 14, 11), (11, 13, 9, 14))


def _mds_lines(axis: int):
    """16 disjoint 4-byte lines for one tensor mode (each line listed once)."""
    lines = []
    if axis == 0:
        for j in range(4):
            for k in range(4):
                lines.append(tuple(16 * i + 4 * j + k for i in range(4)))
    elif axis == 1:
        for i in range(4):
            for k in range(4):
                lines.append(tuple(16 * i + 4 * j + k for j in range(4)))
    else:
        for i in range(4):
            for j in range(4):
                lines.append(tuple(16 * i + 4 * j + k for k in range(4)))
    return lines


LINES = {0: _mds_lines(0), 1: _mds_lines(1), 2: _mds_lines(2)}


def _apply_mds(t, axis, mat):
    m0, m1, m2, m3 = (MUL[mat[0][0]], MUL[mat[0][1]], MUL[mat[0][2]], MUL[mat[0][3]])
    n0, n1, n2, n3 = (MUL[mat[1][0]], MUL[mat[1][1]], MUL[mat[1][2]], MUL[mat[1][3]])
    o0, o1, o2, o3 = (MUL[mat[2][0]], MUL[mat[2][1]], MUL[mat[2][2]], MUL[mat[2][3]])
    p0, p1, p2, p3 = (MUL[mat[3][0]], MUL[mat[3][1]], MUL[mat[3][2]], MUL[mat[3][3]])
    for a, b, c, d in LINES[axis]:
        x0, x1, x2, x3 = t[a], t[b], t[c], t[d]
        t[a] = m0[x0] ^ m1[x1] ^ m2[x2] ^ m3[x3]
        t[b] = n0[x0] ^ n1[x1] ^ n2[x2] ^ n3[x3]
        t[c] = o0[x0] ^ o1[x1] ^ o2[x2] ^ o3[x3]
        t[d] = p0[x0] ^ p1[x1] ^ p2[x2] ^ p3[x3]


def lam(x: bytes) -> bytes:
    assert len(x) == 64
    t = list(x)
    for axis in (0, 1, 2):
        _apply_mds(t, axis, M)
    out = bytearray(64)
    for n in range(64):
        out[(5 * n + 17) % 64] = t[n]
    return bytes(out)


def lam_inv(y: bytes) -> bytes:
    t = [0] * 64
    for n in range(64):
        t[n] = y[(5 * n + 17) % 64]
    for axis in (2, 1, 0):
        _apply_mds(t, axis, MINV)
    return bytes(t)


# --------------------------------------------------------------- ChaCha C20 --
def _rotl(v, n):
    return ((v << n) | (v >> (32 - n))) & MASK32


def _qr(w, a, b, c, d):
    x, y, z, u = w[a], w[b], w[c], w[d]
    x = (x + y) & MASK32
    u = _rotl(u ^ x, 16)
    z = (z + u) & MASK32
    y = _rotl(y ^ z, 12)
    x = (x + y) & MASK32
    u = _rotl(u ^ x, 8)
    z = (z + u) & MASK32
    y = _rotl(y ^ z, 7)
    w[a], w[b], w[c], w[d] = x, y, z, u


def _qr_inv(w, a, b, c, d):
    x, y, z, u = w[a], w[b], w[c], w[d]
    y = _rotl(y, 25) ^ z
    z = (z - u) & MASK32
    u = _rotl(u, 24) ^ x
    x = (x - y) & MASK32
    y = _rotl(y, 20) ^ z
    z = (z - u) & MASK32
    u = _rotl(u, 16) ^ x
    x = (x - y) & MASK32
    w[a], w[b], w[c], w[d] = x, y, z, u


COL = ((0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15))
DIA = ((0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14))


def c20(x: bytes) -> bytes:
    w = list(struct.unpack("<16I", x))
    for _ in range(10):
        for a, b, c, d in COL:
            _qr(w, a, b, c, d)
        for a, b, c, d in DIA:
            _qr(w, a, b, c, d)
    return struct.pack("<16I", *w)


def c20_inv(y: bytes) -> bytes:
    w = list(struct.unpack("<16I", y))
    for _ in range(10):
        for a, b, c, d in reversed(DIA):
            _qr_inv(w, a, b, c, d)
        for a, b, c, d in reversed(COL):
            _qr_inv(w, a, b, c, d)
    return struct.pack("<16I", *w)


def bxor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def bnot(a: bytes) -> bytes:
    return bytes(x ^ 0xFF for x in a)


RC = hashlib.shake_256(b"ARGSEAL3/tensor64-v2/perm-const/v1\x00").digest(128)
RC0, RC1 = RC[:64], RC[64:]


def c20c(x: bytes) -> bytes:
    return bxor(c20(bxor(x, RC0)), RC1)


def c20c_inv(y: bytes) -> bytes:
    return bxor(c20_inv(bxor(y, RC1)), RC0)


def p_t(x: bytes) -> bytes:
    return c20c(lam(c20c(x)))


def p_t_inv(y: bytes) -> bytes:
    return c20c_inv(lam_inv(c20c_inv(y)))


# ------------------------------------------------------- word-grid maps ------
def word_translation(dr: int, dc: int) -> bytes:
    """T(dr,dc) moves word (r,c) to (r+dr,c+dc); bytes within a word preserved."""
    perm = [0] * 64
    for r in range(4):
        for c in range(4):
            src = 4 * r + c
            dst = 4 * ((r + dr) % 4) + ((c + dc) % 4)
            for b in range(4):
                perm[4 * src + b] = 4 * dst + b
    return bytes(perm)


def apply_byte_perm(x: bytes, perm) -> bytes:
    out = bytearray(64)
    for src, dst in enumerate(perm):
        out[dst] = x[src]
    return bytes(out)


LAMBDA_PERM = word_translation(0, 2)


def lam_word(x: bytes) -> bytes:  # lambda = T(0,2)
    return apply_byte_perm(x, LAMBDA_PERM)


# ----------------------------------------------------- GF(2) linear algebra --
def bytes_to_int(x: bytes) -> int:
    return int.from_bytes(x, "little")


def int_to_bytes(v: int) -> bytes:
    return (v & ((1 << 512) - 1)).to_bytes(64, "little")


def linear_map_matrix(fn):
    """rows[i] is a 512-bit int: output bit i as a GF(2) form of input bits."""
    cols = []
    for j in range(512):
        e = int_to_bytes(1 << j)
        cols.append(bytes_to_int(fn(e)))
    rows = [0] * 512
    for j, col in enumerate(cols):
        v = col
        while v:
            lsb = v & -v
            i = lsb.bit_length() - 1
            rows[i] |= 1 << j
            v ^= lsb
    return rows


def rank_of(rows) -> int:
    piv = {}
    for v in rows:
        while v:
            b = v.bit_length() - 1
            if b in piv:
                v ^= piv[b]
            else:
                piv[b] = v
                break
    return len(piv)


def rref(rows, n=512):
    """Return (pivot_cols, rows_in_rref)."""
    a = [r for r in rows if r]
    piv_cols = []
    r = 0
    for col in range(n):
        bit = 1 << col
        p = None
        for i in range(r, len(a)):
            if a[i] & bit:
                p = i
                break
        if p is None:
            continue
        a[r], a[p] = a[p], a[r]
        prow = a[r]
        for i in range(len(a)):
            if i != r and (a[i] & bit):
                a[i] ^= prow
        piv_cols.append(col)
        r += 1
        if r == len(a):
            break
    return piv_cols, a[:r]


def nullspace_basis(rows, n=512):
    piv_cols, a = rref(rows, n)
    pivset = set(piv_cols)
    free = [c for c in range(n) if c not in pivset]
    basis = []
    for f in free:
        x = 1 << f
        for row, pc in zip(a, piv_cols):
            if (row & x).bit_count() & 1:
                x |= 1 << pc
        basis.append(x)
    return piv_cols, free, basis


# ------------------------------------------------------------- HKDF / KAT ----
LABEL_IN = b"ARGSEAL3/tensor64-v2/key-in/v1\x00"
LABEL_OUT = b"ARGSEAL3/tensor64-v2/key-out/v1\x00"
P = bytes.fromhex("0005000200010001")


def hkdf_sha512(ikm: bytes, salt: bytes, info: bytes, length: int = 64) -> bytes:
    prk = hmac.new(salt, ikm, hashlib.sha512).digest()
    out, t, i = b"", b"", 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha512).digest()
        out += t
        i += 1
    return out[:length]


def derive_keys(ak: bytes, h_full: bytes):
    kin = hkdf_sha512(ak, h_full, LABEL_IN + P, 64)
    kout = hkdf_sha512(ak, h_full, LABEL_OUT + P, 64)
    return kin, kout


def em_enc(kin, kout, x):
    return bxor(p_t(bxor(x, kin)), kout)


def em_dec(kin, kout, y):
    return bxor(p_t_inv(bxor(y, kout)), kin)


def wt(x: bytes) -> int:
    return sum(1 for b in x if b)


def bitwt(x: bytes) -> int:
    return sum(b.bit_count() for b in x)


if __name__ == "__main__":
    # tiny self-test (not the main evidence; ex01/ex02/ex03 write the logs)
    import os

    x = bytes(range(64))
    assert lam_inv(lam(x)) == x
    assert c20_inv(c20(x)) == x
    assert p_t_inv(p_t(x)) == x
    print("lambda(x)          =", lam(x).hex())
    print("c20c(x)            =", c20c(x).hex())
    print("p_t(x)             =", p_t(x).hex())
    print("p_t(0)             =", p_t(bytes(64)).hex())
    print("RC0                =", RC0.hex())
    print("RC1                =", RC1.hex())
    print("selftest ok")
