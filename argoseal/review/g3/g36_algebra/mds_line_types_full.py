"""Full realized (bitwt input, bitwt output) sets for each line byte-weight type (a,b),
a+b>=5, (a,b)!=(4,4).  Exhaustive: union over all support pairs A,B of the image of
the (a+b-4)-dimensional solution space U_{A,B}; dimensions <=3 so at most 255^3 vectors
per support pair.
"""
import itertools, json, sys
from pathlib import Path
import numpy as np

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from g36_algebra_core import M, MULT
from mds_line_types import solve_nullspace, triples, W8, MN


def full_pair(a, b, chunk=1 << 22):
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
                for idx, cv in enumerate(coeff):
                    v = np.zeros(Tc.shape[0], dtype=np.uint8)
                    for j in range(k):
                        if cv[j]:
                            v ^= MN[cv[j]][Tc[:, j]]
                    if idx < a:
                        c_in += W8[v]
                    else:
                        c_out += W8[v]
                key = c_in.astype(np.uint16) * 33 + c_out
                u = np.unique(key)
                for z in u.tolist():
                    S.add((z // 33, z % 33))
    return sorted(S)


def main():
    out = {}
    for a in range(1, 5):
        for b in range(1, 5):
            if a + b < 5 or (a, b) == (4, 4):
                continue
            S = full_pair(a, b)
            out[f"{a},{b}"] = S
            print(a, b, "pairs", len(S), "min c+d", min(c + d for c, d in S), flush=True)
    (HERE / "mds_line_types_full.json").write_text(json.dumps(out))
    print("written")


if __name__ == "__main__":
    main()
