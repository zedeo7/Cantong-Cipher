#!/usr/bin/env python3
"""Independent check that the AES MDS matrix M is MDS over GF(2^8)/0x11B.

MDS <=> every square submatrix (all sizes 1..4) is nonsingular.  For the 4x4
MDS matrix this implies for every nonzero line vector v: wt(v)+wt(Mv)>=5.
"""
import itertools, json, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))


def gf_mul(a, b):
    r = 0
    for _ in range(8):
        if b & 1:
            r ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return r


def gf_pow(a, e):
    r = 1
    for _ in range(e):
        r = gf_mul(r, a)
    return r


def det_gf(mat):
    n = len(mat)
    a = [row[:] for row in mat]
    det = 1
    for c in range(n):
        piv = None
        for r in range(c, n):
            if a[r][c]:
                piv = r
                break
        if piv is None:
            return 0
        if piv != c:
            a[c], a[piv] = a[piv], a[c]
        det = gf_mul(det, a[c][c])
        inv = gf_pow(a[c][c], 254)
        for r in range(c + 1, n):
            if a[r][c]:
                f = gf_mul(a[r][c], inv)
                for k in range(c, n):
                    a[r][k] ^= gf_mul(f, a[c][k])
    return det


M = [[2, 3, 1, 1], [1, 2, 3, 1], [1, 1, 2, 3], [3, 1, 1, 2]]
counts = {}
bad = []
for k in range(1, 5):
    cnt = 0
    for rows in itertools.combinations(range(4), k):
        for cols in itertools.combinations(range(4), k):
            sub = [[M[r][c] for c in cols] for r in rows]
            d = det_gf(sub)
            cnt += 1
            if d == 0:
                bad.append([rows, cols])
    counts[str(k)] = cnt
out = {"matrix": M, "submatrix_counts": counts, "singular_submatrices": bad,
       "mds": len(bad) == 0}
print(json.dumps(out, indent=2))
with open(os.path.join(HERE, "mds_check.json"), "w", encoding="utf-8") as f:
    json.dump(out, f, indent=2)
