"""Corrected exhaustive line-type enumeration for (a,b)!=(4,4).

The earlier mds_line_types_full.py enumerated U_{A,B}={u: supp u subset A,
supp Mu subset B} but did NOT require every byte of A and B to be nonzero.
Thus its sets mixed in lower-support vectors.  Here we require all a input and
all b output coordinates to be nonzero, which is exactly the type (a,b).
"""
import itertools
import json
import sys
import time
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from g36_algebra_core import M, MULT
from mds_line_types import solve_nullspace, triples, W8, MN

EXPECTED_P5_MIN = {"1,4": 6, "2,3": 6, "2,4": 8, "3,2": 6, "3,3": 8,
                   "3,4": 10, "4,1": 12, "4,2": 8, "4,3": 10}


def exact_pair(a, b, chunk=1 << 22):
    S = set()
    for A in itertools.combinations(range(4), a):
        for B in itertools.combinations(range(4), b):
            rows = [[M[r][c] for c in A] for r in range(4) if r not in B]
            basis = solve_nullspace(rows, a)
            k = len(basis)
            assert k == a + b - 4, (A, B, k)
            coeff = [[basis[j][t] for j in range(k)] for t in range(a)]
            for r in B:
                cvv = []
                for j in range(k):
                    acc = 0
                    for t in range(a):
                        acc ^= MULT[M[r][A[t]]][basis[j][t]]
                    cvv.append(acc)
                coeff.append(cvv)
            T = triples(k)
            for st in range(0, T.shape[0], chunk):
                Tc = T[st:st + chunk]
                c_in = np.zeros(Tc.shape[0], dtype=np.uint16)
                c_out = np.zeros(Tc.shape[0], dtype=np.uint16)
                nz_in = np.zeros(Tc.shape[0], dtype=np.uint8)
                nz_out = np.zeros(Tc.shape[0], dtype=np.uint8)
                for idx, cv in enumerate(coeff):
                    v = np.zeros(Tc.shape[0], dtype=np.uint8)
                    for j in range(k):
                        if cv[j]:
                            v ^= MN[cv[j]][Tc[:, j]]
                    if idx < a:
                        c_in += W8[v]
                        nz_in += (v != 0)
                    else:
                        c_out += W8[v]
                        nz_out += (v != 0)
                # A,B were only an upper bound on support; enforce the actual
                # byte supports to equal A and B (every coordinate nonzero).
                m = (nz_in == a) & (nz_out == b)
                if m.any():
                    key = c_in[m].astype(np.uint16) * 33 + c_out[m]
                    for z in np.unique(key).tolist():
                        S.add((int(z // 33), int(z % 33)))
    return sorted(S)


def main():
    t0 = time.time()
    pairs, mins = {}, {}
    for a in range(1, 5):
        for b in range(1, 5):
            if a + b < 5 or (a, b) == (4, 4):
                continue
            key = f"{a},{b}"
            S = exact_pair(a, b)
            pairs[key] = S
            mins[key] = min(c + d for c, d in S)
            print(key, "pairs", len(S), "min", mins[key],
                  "P5", EXPECTED_P5_MIN[key], flush=True)
            assert mins[key] == EXPECTED_P5_MIN[key]
    out = {"method": "exhaustive U_{A,B} with exact support filter (all A,B bytes nonzero); (4,4) excluded",
           "m": mins, "pairs": pairs, "elapsed_seconds": time.time() - t0,
           "matches_P5_min_table": True}
    (HERE / "mds_line_types_exact.json").write_text(json.dumps(out), encoding="utf-8")
    print("wrote mds_line_types_exact.json", round(time.time() - t0, 2), "s")


if __name__ == "__main__":
    main()
