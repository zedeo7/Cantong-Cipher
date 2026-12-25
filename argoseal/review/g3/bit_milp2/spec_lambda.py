#!/usr/bin/env python3
"""Independent SPEC-A2 5.1 implementation of Lambda_tensor for G3.4 B_bit work.

Written from docs/SPEC-A2.md 5.1 / SPEC-T1 3.4.  Nothing here imports any other
analysis branch.  Bit index k=8*byte+bit (little-endian bit order inside a byte).

Lambda = sigma o (M mode 0) o (M mode 1) o (M mode 2), sigma(n)=(5n+17) mod 64.
"""
import json
import os
import sys

M = ((2, 3, 1, 1), (1, 2, 3, 1), (1, 1, 2, 3), (3, 1, 1, 2))
M_INV = ((14, 11, 13, 9), (9, 14, 11, 13), (13, 9, 14, 11), (11, 13, 9, 14))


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


def idx(mode, line, n):
    if mode == 0:
        return 16 * n + 4 * (line >> 2) + (line & 3)
    if mode == 1:
        return 16 * (line >> 2) + 4 * n + (line & 3)
    return 16 * (line >> 2) + 4 * (line & 3) + n


def ids(mode, line):
    return [idx(mode, line, n) for n in range(4)]


def mode_apply(a, mode):
    b = list(a)
    for line in range(16):
        ii = ids(mode, line)
        v = [a[i] for i in ii]
        for r in range(4):
            acc = 0
            for c in range(4):
                acc ^= gf_mul(M[r][c], v[c])
            b[ii[r]] = acc
    return b


def lam(x):
    a = list(x)
    for mode in (0, 1, 2):
        a = mode_apply(a, mode)
    y = [0] * 64
    for n in range(64):
        y[(5 * n + 17) & 63] = a[n]
    return y


def lam_layers(x):
    """Return [x, mode0(x), mode1(mode0(x)), mode2(mode1(mode0(x)))]; layer3 = sigma^{-1}(lam(x))."""
    a = list(x)
    out = [a]
    for mode in (0, 1, 2):
        a = mode_apply(a, mode)
        out.append(a)
    return out


def byte_weight(v):
    return sum(1 for b in v if b)


def bit_weight(v):
    return sum(b.bit_count() for b in v)


def apply_matrix(A, bits):
    return [sum(row[i] for i in range(512) if bits[i]) & 1 for row in A]


def build_matrix():
    """512x512 GF(2) matrix A with A[j][i] = output bit j when input bit i is 1."""
    A = [[0] * 512 for _ in range(512)]
    for i in range(512):
        e = [0] * 64
        e[i // 8] = 1 << (i % 8)
        y = lam(e)
        for j in range(512):
            A[j][i] = (y[j // 8] >> (j % 8)) & 1
    return A


# ---- GF(2^8) scalar multiplication as a bit matrix (for the layered model) ----
def mul_support():
    """MUL_SUPPORT[m][k] = list of input bit indices j with bit k of m*(1<<j) set."""
    sup = {}
    for m in set(sum((list(r) for r in M), [])):
        per = []
        for k in range(8):
            per.append([j for j in range(8) if (gf_mul(m, 1 << j) >> k) & 1])
        sup[m] = per
    return sup


MUL_SUPPORT = mul_support()


def layer3_to_y(a3):
    """Apply sigma to layer 3 to get y = Lambda x."""
    y = [0] * 64
    for n in range(64):
        y[(5 * n + 17) & 63] = a3[n]
    return y


def witness32():
    return bytes.fromhex(
        "080e00020000000000000000000000000e0a02000000000000000000000000000002080e00000000000000000000000002000e0a000000000000000000000000"
    )


def self_test():
    out = {}
    # 1) M * M_INV = I over GF(256)
    for i in range(4):
        for j in range(4):
            acc = 0
            for k in range(4):
                acc ^= gf_mul(M[i][k], M_INV[k][j])
            assert acc == (1 if i == j else 0)
    # 2) witness 32: recompute y, weights
    x = list(witness32())
    y = lam(x)
    out["witness32_x_hex"] = bytes(x).hex()
    out["witness32_y_hex"] = bytes(y).hex()
    out["witness32_wt_x"] = bit_weight(x)
    out["witness32_wt_y"] = bit_weight(y)
    out["witness32_sum"] = bit_weight(x) + bit_weight(y)
    out["witness32_byte_x"] = byte_weight(x)
    out["witness32_byte_y"] = byte_weight(y)
    nz_y = [i for i, b in enumerate(y) if b]
    nz_x = [i for i, b in enumerate(x) if b]
    out["witness32_nonzero_bytes_x"] = nz_x
    out["witness32_nonzero_bytes_y"] = nz_y
    # 3) sigma is a permutation, layer3 -> y consistency
    y_from_layers = layer3_to_y(lam_layers(x)[3])
    assert y_from_layers == y
    out["sigma_is_perm"] = sorted((5 * n + 17) & 63 for n in range(64)) == list(range(64))
    # 4) old 34 witness
    x34 = [0] * 64
    x34[:4] = [0x0E, 0x09, 0x0D, 0x0B]
    y34 = lam(x34)
    out["witness34_sum"] = bit_weight(x34) + bit_weight(y34)
    out["witness34_wt"] = [bit_weight(x34), bit_weight(y34)]
    # 5) linearity + bit matrix consistency on random vectors
    import random

    rng = random.Random(12345)
    A = build_matrix()
    for _ in range(20):
        xb = [rng.randrange(2) for _ in range(512)]
        xs = [sum(xb[8 * i + b] << b for b in range(8)) for i in range(64)]
        yb = apply_matrix(A, xb)
        ys = [sum(yb[8 * i + b] << b for b in range(8)) for i in range(64)]
        assert ys == lam(xs)
    out["matrix_random_checks"] = 20
    out["matrix_ones"] = sum(sum(r) for r in A)
    out["matrix_row_ones_min"] = min(sum(r) for r in A)
    out["matrix_row_ones_max"] = max(sum(r) for r in A)
    # 6) layered XOR support sanity: pick random input, check each line equation
    xs = [rng.randrange(256) for _ in range(64)]
    L = lam_layers(xs)
    for l in range(3):
        for q in range(16):
            ii = ids(l, q)
            for r in range(4):
                for k in range(8):
                    acc = 0
                    for c in range(4):
                        m = M[r][c]
                        for j in MUL_SUPPORT[m][k]:
                            acc ^= (L[l][ii[c]] >> j) & 1
                    assert acc == ((L[l + 1][ii[r]] >> k) & 1)
    out["layered_xor_checks"] = "3x16x4x8"
    return out


if __name__ == "__main__":
    print(json.dumps(self_test(), indent=2))
