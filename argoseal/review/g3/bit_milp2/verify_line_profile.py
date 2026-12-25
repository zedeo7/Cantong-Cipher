#!/usr/bin/env python3
"""Independent brute-force verification of the single-line profile table F(s,t).

For every input bit vector v of Hamming weight 1..7 (all C(32,w) of them) compute
  s = #nonzero input bytes, t = #nonzero output bytes, total = wt(v)+wt(Mv),
and record the best total per (s,t).  Justification that this covers all pairs:
if F(s,t) were smaller than the table entry, the input weight would be at most
F(s,t)-t, which is <=7 for every pair except (4,1).  The pair (4,1) is checked
separately by enumerating all 4*255 outputs of byte weight 1 and inverting M.
"""
import json
import os
import sys
from itertools import combinations

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from spec_lambda import M, M_INV, gf_mul  # noqa: E402

MUL = [[gf_mul(a, b) for b in range(256)] for a in range(256)]
# byte-level multiplication tables for each matrix entry
T = [[MUL[M[r][c]] for c in range(4)] for r in range(4)]


def out_bytes(v):
    a0, a1, a2, a3 = v
    return (T[0][0][a0] ^ T[0][1][a1] ^ T[0][2][a2] ^ T[0][3][a3],
            T[1][0][a0] ^ T[1][1][a1] ^ T[1][2][a2] ^ T[1][3][a3],
            T[2][0][a0] ^ T[2][1][a1] ^ T[2][2][a2] ^ T[2][3][a3],
            T[3][0][a0] ^ T[3][1][a1] ^ T[3][2][a2] ^ T[3][3][a3])


def main():
    with open(os.path.join(HERE, "line_profile.json"), encoding="utf-8") as f:
        F = {tuple(map(int, k.split(","))): v for k, v in json.load(f)["F"].items()}
    best = {}
    for w in range(1, 8):
        for comb in combinations(range(32), w):
            v = [0, 0, 0, 0]
            for bit in comb:
                v[bit // 8] |= 1 << (bit % 8)
            o = out_bytes(v)
            s = sum(1 for x in v if x)
            t = sum(1 for x in o if x)
            tot = w + sum(x.bit_count() for x in o)
            key = (s, t)
            if key not in best or tot < best[key]:
                best[key] = tot
    # (4,1): enumerate all outputs with one nonzero byte and invert
    TI = [[MUL[M_INV[r][c]] for c in range(4)] for r in range(4)]
    best41 = None
    for pos in range(4):
        for a in range(1, 256):
            y = [0, 0, 0, 0]
            y[pos] = a
            x = [TI[r][0][y[0]] ^ TI[r][1][y[1]] ^ TI[r][2][y[2]] ^ TI[r][3][y[3]]
                 for r in range(4)]
            assert sum(1 for z in x if z) == 4
            tot = sum(z.bit_count() for z in x) + a.bit_count()
            best41 = tot if best41 is None else min(best41, tot)
    best[(4, 1)] = best41
    # compare: for pairs not found at all with weight<=7, no value is needed if
    # the claimed F is <= the minimal total of any vector with weight<=7.
    mismatches = {}
    for key, fv in F.items():
        bv = best.get(key)
        if bv is None:
            # no vector of input weight <=7 attains this pair.  If fv - t <= 7 any
            # vector attaining fv would have been enumerated -> inconsistency.
            if fv - key[1] <= 7:
                mismatches[str(key)] = {"F": fv, "bruteforce_best": None}
            else:
                mismatches[str(key)] = {"F": fv, "note": "not covered by weight<=7"}
        elif bv != fv:
            mismatches[str(key)] = {"F": fv, "bruteforce_best": bv}
    out = {"F_table": {f"{s},{t}": v for (s, t), v in F.items()},
           "bruteforce_best_weight_le_7_plus_41": {f"{s},{t}": v for (s, t), v in sorted(best.items())},
           "mismatches": mismatches, "pass": len(mismatches) == 0,
           "covers": "all pairs: worse-than-F implies input weight <= F-t <= 7 except (4,1), checked via inverse over all 1020 single-byte outputs"}
    print(json.dumps(out, indent=2))
    with open(os.path.join(HERE, "verify_line_profile.json"), "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2)


if __name__ == "__main__":
    main()
