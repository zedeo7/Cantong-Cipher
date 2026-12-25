"""Independent reference for Lambda_tensor of T64-2 rev.1.

Written from docs/SPEC-A2.md SS5.1 / docs/SPEC-T1.md and the frozen M matrix;
it does not import any other analysis code in this repository.
"""
from __future__ import annotations

import json
import sys

M = ((2, 3, 1, 1), (1, 2, 3, 1), (1, 1, 2, 3), (3, 1, 1, 2))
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


def gf_pow(a: int, e: int) -> int:
    r = 1
    while e:
        if e & 1:
            r = gf_mul(r, a)
        a = gf_mul(a, a)
        e >>= 1
    return r


def mode_index(mode: int, line: int, n: int) -> int:
    if mode == 0:  # vary i, fix j,k
        return 16 * n + 4 * (line >> 2) + (line & 3)
    if mode == 1:  # vary j, fix i,k
        return 16 * (line >> 2) + 4 * n + (line & 3)
    return 16 * (line >> 2) + 4 * (line & 3) + n  # vary k


def mds_forward(x):
    a = list(x)
    for mode in (0, 1, 2):
        b = list(a)
        for line in range(16):
            v = [a[mode_index(mode, line, n)] for n in range(4)]
            for row in range(4):
                acc = 0
                for col in range(4):
                    acc ^= gf_mul(M[row][col], v[col])
                b[mode_index(mode, line, row)] = acc
        a = b
    return a


def sigma(x):
    y = [0] * 64
    for n in range(64):
        y[(5 * n + 17) & 63] = x[n]
    return y


def lam(x):
    return sigma(mds_forward(x))


def sigma_inv(x):
    return [x[(5 * n + 17) & 63] for n in range(64)]


def mds_inverse(x):
    a = list(x)
    for mode in (2, 1, 0):
        b = list(a)
        for line in range(16):
            v = [a[mode_index(mode, line, n)] for n in range(4)]
            for row in range(4):
                acc = 0
                for col in range(4):
                    acc ^= gf_mul(MINV[row][col], v[col])
                b[mode_index(mode, line, row)] = acc
        a = b
    return a


def lam_inv(x):
    return mds_inverse(sigma_inv(x))


def wt(x):
    return sum(1 for v in x if v)


def bit_wt(x):
    return sum(v.bit_count() for v in x)


def byte_matrix():
    """64x64 GF(256) matrix of Lambda, rows=output, cols=input."""
    rows = [[0] * 64 for _ in range(64)]
    for j in range(64):
        e = [0] * 64
        e[j] = 1
        col = lam(e)
        for i in range(64):
            rows[i][j] = col[i]
    return rows


def matvec_gf256(A, x):
    out = []
    for row in A:
        acc = 0
        for c, v in zip(row, x):
            if c and v:
                acc ^= gf_mul(c, v)
        out.append(acc)
    return out


def selftest():
    A = byte_matrix()
    checks = []
    assert sorted((5 * n + 17) & 63 for n in range(64)) == list(range(64))
    test_vectors = []
    for j in range(64):
        e = [0] * 64
        e[j] = 1
        test_vectors.append(e)
    test_vectors.append([(37 * j + 11) & 255 for j in range(64)])
    for v in test_vectors:
        assert lam_inv(lam(v)) == v
        assert matvec_gf256(A, v) == lam(v)
    for i in range(4):
        for j in range(4):
            acc = 0
            for k in range(4):
                acc ^= gf_mul(M[i][k], MINV[k][j])
            assert acc == (1 if i == j else 0)
    # report's weight-4 sample, two readings, to clarify byte placement
    v = [0] * 64
    for pos, val in zip((0, 4, 8, 12), (0x0E, 0x09, 0x0D, 0x0B)):
        v[pos] = val
    out = lam(v)
    v_contig = [0] * 64
    v_contig[:4] = [0x0E, 0x09, 0x0D, 0x0B]
    out_contig = lam(v_contig)
    checks.append({
        "witness_strided_indices": [0, 4, 8, 12],
        "x_hex": bytes(v).hex(),
        "y_hex": bytes(out).hex(),
        "wt_x": wt(v),
        "wt_y": wt(out),
        "branch_sum": wt(v) + wt(out),
    })
    checks.append({
        "witness_contiguous_indices": [0, 1, 2, 3],
        "x_hex": bytes(v_contig).hex(),
        "y_hex": bytes(out_contig).hex(),
        "wt_x": wt(v_contig),
        "wt_y": wt(out_contig),
        "branch_sum": wt(v_contig) + wt(out_contig),
    })
    return checks


if __name__ == "__main__":
    for item in selftest():
        print(json.dumps(item, ensure_ascii=False))
    if len(sys.argv) > 1 and sys.argv[1] == "--dump-matrix":
        with open(sys.argv[2], "w", encoding="utf-8") as f:
            json.dump(byte_matrix(), f)
