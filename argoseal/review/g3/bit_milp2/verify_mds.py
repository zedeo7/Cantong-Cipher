#!/usr/bin/env python3
"""Independent check that the AES M matrix is MDS over GF(2^8)/0x11B.

All square submatrices (r x r, r=1..4) are enumerated (16+36+16+1=69) and their
determinants computed by Gaussian elimination over GF(256) (with division via
a^(254)).  Nonzero determinants imply: any s nonzero input bytes of a line give
at least 5-s nonzero output bytes, i.e. sum a_in + sum a_out >= 5 for any active
line (byte branch number 5).  This justifies the byte-MDS inequality used as a
redundant constraint in the layered CP-SAT/SAT models.
"""
import itertools
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from spec_lambda import M, gf_mul, M_INV  # noqa: E402


def gf_pow(a, e):
    r = 1
    b = a
    while e:
        if e & 1:
            r = gf_mul(r, b)
        b = gf_mul(b, b)
        e >>= 1
    return r


def det(mat):
    n = len(mat)
    a = [row[:] for row in mat]
    detv = 1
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
        detv = gf_mul(detv, a[c][c])
        inv = gf_pow(a[c][c], 254)
        for r in range(c + 1, n):
            if a[r][c]:
                f = gf_mul(a[r][c], inv)
                for j in range(c, n):
                    a[r][j] ^= gf_mul(f, a[c][j])
    return detv


def main():
    zero_minors = []
    count = 0
    for r in range(1, 5):
        for rs in itertools.combinations(range(4), r):
            for cs in itertools.combinations(range(4), r):
                sub = [[M[i][j] for j in cs] for i in rs]
                d = det(sub)
                count += 1
                if d == 0:
                    zero_minors.append([list(rs), list(cs)])
    out = {"square_minors_checked": count, "zero_minors": zero_minors,
           "M_is_MDS": len(zero_minors) == 0,
           "comment": "MDS => byte branch number of one MDS line is 5"}
    print(json.dumps(out, indent=2))
    with open(os.path.join(HERE, "verify_mds.json"), "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2)


if __name__ == "__main__":
    main()
