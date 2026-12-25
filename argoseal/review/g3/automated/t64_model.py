#!/usr/bin/env python3
"""Self-contained reduced-round model for G3 T64-2/TEM-512 automated analysis.

Written for review/g3/automated only.  It intentionally does not import the Go
implementation or review/t64lab/t64v2_ref.py.  The full-round definitions
(ChaCha QR, 4x4x4 AES-MDS tensor Lambda, sigma, C20c masks) are re-typed from
SPEC-A2 section 5 and t64_2.go.

Terminology used by every script here:
  * "r single rounds" (or simply "r rounds") = the first r ChaCha round layers
    of C20: round 0 is the column-QR layer, round 1 the diagonal-QR layer, ...
    Thus C20 = 20 single rounds = 10 double rounds, and
    r=1 -> 4 QRs, r=2 -> 8 QRs (one double round), r=4 -> 16 QRs, r=6 -> 24 QRs.
  * P_T^(r)(X) = C20c^(r)( Lambda( C20c^(r)(X) ) ) is a synthetic reduced-round
    variant; it is NOT a claim about C20/C20c/P_T with 20 rounds.

This file is analysis code only, not a product dependency.
"""
from __future__ import annotations

import hashlib

MASK32 = 0xFFFFFFFF
BLOCK = 64

# rev.1 public constants, same definition as SPEC-A2 section 5.1
_RC = hashlib.shake_256(b"ARGSEAL3/tensor64-v2/perm-const/v1\x00").digest(128)
RC0, RC1 = _RC[:64], _RC[64:128]

M = [[2, 3, 1, 1], [1, 2, 3, 1], [1, 1, 2, 3], [3, 1, 1, 2]]
M_INV = [[14, 11, 13, 9], [9, 14, 11, 13], [13, 9, 14, 11], [11, 13, 9, 14]]
COL_QR = ((0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15))
DIAG_QR = ((0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14))


def rotl32(x: int, n: int) -> int:
    return ((x << n) | (x >> (32 - n))) & MASK32


def rotr32(x: int, n: int) -> int:
    return ((x >> n) | (x << (32 - n))) & MASK32


def qr(w, a, b, c, d):
    w[a] = (w[a] + w[b]) & MASK32
    w[d] = rotl32(w[d] ^ w[a], 16)
    w[c] = (w[c] + w[d]) & MASK32
    w[b] = rotl32(w[b] ^ w[c], 12)
    w[a] = (w[a] + w[b]) & MASK32
    w[d] = rotl32(w[d] ^ w[a], 8)
    w[c] = (w[c] + w[d]) & MASK32
    w[b] = rotl32(w[b] ^ w[c], 7)


def qr_inv(w, a, b, c, d):
    w[b] = rotr32(w[b], 7) ^ w[c]
    w[c] = (w[c] - w[d]) & MASK32
    w[d] = rotr32(w[d], 8) ^ w[a]
    w[a] = (w[a] - w[b]) & MASK32
    w[b] = rotr32(w[b], 12) ^ w[c]
    w[c] = (w[c] - w[d]) & MASK32
    w[d] = rotr32(w[d], 16) ^ w[a]
    w[a] = (w[a] - w[b]) & MASK32


def _qr_layer(w, round_index):
    for a, b, c, d in (COL_QR if round_index % 2 == 0 else DIAG_QR):
        qr(w, a, b, c, d)


def _qr_layer_inv(w, round_index):
    for a, b, c, d in reversed(COL_QR if round_index % 2 == 0 else DIAG_QR):
        qr_inv(w, a, b, c, d)


def bytes_to_words(x: bytes):
    assert len(x) == BLOCK
    return [int.from_bytes(x[4 * i:4 * i + 4], "little") for i in range(16)]


def words_to_bytes(w):
    return b"".join(v.to_bytes(4, "little") for v in w)


def c20_rounds(x: bytes, rounds: int) -> bytes:
    assert 0 <= rounds <= 20
    w = bytes_to_words(x)
    for i in range(rounds):
        _qr_layer(w, i)
    return words_to_bytes(w)


def c20_rounds_inv(x: bytes, rounds: int) -> bytes:
    assert 0 <= rounds <= 20
    w = bytes_to_words(x)
    for i in reversed(range(rounds)):
        _qr_layer_inv(w, i)
    return words_to_bytes(w)


def c20c_rounds(x: bytes, rounds: int) -> bytes:
    y = bytes(a ^ b for a, b in zip(x, RC0))
    y = c20_rounds(y, rounds)
    return bytes(a ^ b for a, b in zip(y, RC1))


def c20c_rounds_inv(y: bytes, rounds: int) -> bytes:
    x = bytes(a ^ b for a, b in zip(y, RC1))
    x = c20_rounds_inv(x, rounds)
    return bytes(a ^ b for a, b in zip(x, RC0))


def gf_mul(a: int, b: int) -> int:
    r = 0
    while b:
        if b & 1:
            r ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return r


def mds_mode_bytearray(x: bytes, mode: int, inverse: bool = False) -> bytes:
    out = bytearray(x)
    mat = M_INV if inverse else M
    for line in range(16):
        if mode == 0:      # vary i, fix j,k
            idx = [16 * n + 4 * (line >> 2) + (line & 3) for n in range(4)]
        elif mode == 1:    # vary j, fix i,k
            idx = [16 * (line >> 2) + 4 * n + (line & 3) for n in range(4)]
        else:              # vary k, fix i,j
            idx = [16 * (line >> 2) + 4 * (line & 3) + n for n in range(4)]
        v = [out[i] for i in idx]
        y = [0] * 4
        for row in range(4):
            acc = 0
            for col in range(4):
                acc ^= gf_mul(mat[row][col], v[col])
            y[row] = acc
        for i, val in zip(idx, y):
            out[i] = val
    return bytes(out)


def sigma(x: bytes) -> bytes:
    out = bytearray(BLOCK)
    for n in range(BLOCK):
        out[(5 * n + 17) & 63] = x[n]
    return bytes(out)


def sigma_inv(y: bytes) -> bytes:
    return bytes(y[(5 * n + 17) & 63] for n in range(BLOCK))


def lam(x: bytes) -> bytes:
    y = x
    for mode in (0, 1, 2):
        y = mds_mode_bytearray(y, mode)
    return sigma(y)


def lam_inv(y: bytes) -> bytes:
    x = sigma_inv(y)
    for mode in (2, 1, 0):
        x = mds_mode_bytearray(x, mode, inverse=True)
    return x


def p_t_rounds(x: bytes, rounds: int) -> bytes:
    return c20c_rounds(lam(c20c_rounds(x, rounds)), rounds)


def p_t_rounds_inv(y: bytes, rounds: int) -> bytes:
    return c20c_rounds_inv(lam_inv(c20c_rounds_inv(y, rounds)), rounds)


def rot_words(x: bytes, n: int) -> bytes:
    """Rotate each 32-bit word left by n bits (non-rotational test template)."""
    return words_to_bytes([rotl32(w, n) for w in bytes_to_words(x)])
