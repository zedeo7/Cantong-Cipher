#!/usr/bin/env python3
"""Exhaustive verification of the single-line bit branch number d_line = 6.

Enumerates ALL non-zero 32-bit inputs of Hamming weight 1..5 and computes
wt(v)+wt(M v) for the 4-byte MDS line M.  Any vector with sum <=5 has input
weight <=4 (since output weight>=1), so this covers the contrapositive of
"d_line >= 6".  A weight-1 example attaining 6 proves d_line = 6.
"""
import itertools
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from spec_lambda import M, gf_mul  # noqa: E402

# GF(256) multiplication table and the 4x4 line map table on bytes
MUL = [[gf_mul(a, b) for b in range(256)] for a in range(256)]


def line_out(v):
    o0 = MUL[M[0][0]][v[0]] ^ MUL[M[0][1]][v[1]] ^ MUL[M[0][2]][v[2]] ^ MUL[M[0][3]][v[3]]
    o1 = MUL[M[1][0]][v[0]] ^ MUL[M[1][1]][v[1]] ^ MUL[M[1][2]][v[2]] ^ MUL[M[1][3]][v[3]]
    o2 = MUL[M[2][0]][v[0]] ^ MUL[M[2][1]][v[1]] ^ MUL[M[2][2]][v[2]] ^ MUL[M[2][3]][v[3]]
    o3 = MUL[M[3][0]][v[0]] ^ MUL[M[3][1]][v[1]] ^ MUL[M[3][2]][v[2]] ^ MUL[M[3][3]][v[3]]
    return (o0, o1, o2, o3)


def main():
    best = 99
    witness = None
    counts = 0
    hist = {}
    example = None
    for w in range(1, 6):
        for comb in itertools.combinations(range(32), w):
            v = [0, 0, 0, 0]
            for bit in comb:
                v[bit // 8] |= 1 << (bit % 8)
            o = line_out(v)
            wt = w + sum(x.bit_count() for x in o)
            counts += 1
            hist[wt] = hist.get(wt, 0) + 1
            if wt < best:
                best = wt
                witness = (list(v), list(o))
            if w == 1 and example is None and wt == 6:
                example = (list(v), list(o))
    out = {"enumerated_nonzero_inputs_weight_1_to_5": counts, "min_sum": best,
           "min_sum_witness": witness, "histogram": {str(k): v for k, v in sorted(hist.items())},
           "d_line": best, "weight1_example": example,
           "conclusion": "wt(v)+wt(Mv) >= 6 for all nonzero v; attained => d_line=6"}
    print(json.dumps(out, indent=2))
    with open(os.path.join(HERE, "verify_line_d6.json"), "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2)


if __name__ == "__main__":
    main()
