"""Exact per-line binary-weight profile minima of the [8,4,5] MDS code C_M={(u,Mu)}.

For each (a,b) = (byte weight of u, byte weight of M u), 0<=a,b<=4, a+b>=5, compute
    m(a,b) = min over nonzero (u,Mu) with these byte weights of bitwt(u)+bitwt(Mu).
Also collect the set of realized (bitwt(u),bitwt(Mu)) pairs.

Method: for every pair of supports A,B (|A|=a,|B|=b) the space
U_{A,B}={u: supp u subset A, supp Mu subset B} has dimension a+b-4 (M is MDS).
Enumerate U_{A,B} exactly (a+b<=7 -> dimension <=3, at most 255^3-1 nonzero vectors;
(4,4) is handled separately by enumerating all 4096 weight-1 4-tuples and noting
bitwt>=8 always, so m(4,4)=8 iff such a tuple is found).
"""
import itertools, json, sys
from pathlib import Path
import numpy as np

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from g36_algebra_core import M, MULT

W8 = np.array([i.bit_count() for i in range(256)], dtype=np.uint16)
MN = np.array(MULT, dtype=np.uint8)


def inv_table():
    inv = [0] * 256
    for x in range(1, 256):
        for y in range(1, 256):
            if MULT[x][y] == 1:
                inv[x] = y
                break
    return inv


INV = inv_table()


def solve_nullspace(rows, ncols):
    """rows: list of lists length ncols over GF(256). returns list of basis vectors (length ncols)."""
    rows = [r[:] for r in rows]
    pivots = []
    r = 0
    for c in range(ncols):
        piv = None
        for i in range(r, len(rows)):
            if rows[i][c]:
                piv = i
                break
        if piv is None:
            continue
        rows[r], rows[piv] = rows[piv], rows[r]
        inv = INV[rows[r][c]]
        rows[r] = [MULT[inv][v] for v in rows[r]]
        for i in range(len(rows)):
            if i != r and rows[i][c]:
                f = rows[i][c]
                rows[i] = [rows[i][j] ^ MULT[f][rows[r][j]] for j in range(ncols)]
        pivots.append(c)
        r += 1
        if r == len(rows):
            break
    free = [c for c in range(ncols) if c not in pivots]
    basis = []
    for fc in free:
        v = [0] * ncols
        v[fc] = 1
        for i, pc in enumerate(pivots):
            v[pc] = rows[i][fc]
        basis.append(v)
    return basis


def triples(dim):
    """all nonzero coefficient tuples in GF(256)^dim as numpy arrays (T,dim) uint8."""
    if dim == 1:
        return np.arange(1, 256, dtype=np.uint8).reshape(256 - 1, 1)
    if dim == 2:
        t = np.arange(1, 256 * 256, dtype=np.uint32)
        return np.stack([(t >> 8) & 255, t & 255], axis=1).astype(np.uint8)
    if dim == 3:
        t = np.arange(1, 256 ** 3, dtype=np.uint32)
        return np.stack([(t >> 16) & 255, (t >> 8) & 255, t & 255], axis=1).astype(np.uint8)
    raise ValueError(dim)


def compute_pair(a, b, chunk=1 << 22):
    best = None
    realized = set()
    n_support_pairs = 0
    for A in itertools.combinations(range(4), a):
        for B in itertools.combinations(range(4), b):
            n_support_pairs += 1
            # unknown u_c for c in A; constraints rows r not in B: sum_c M[r][c] u_c = 0
            rows = [[M[r][c] for c in A] for r in range(4) if r not in B]
            basis = solve_nullspace(rows, a)
            k = len(basis)
            assert k == a + b - 4, (A, B, k)
            if k == 0:
                continue
            # coefficient matrices for the 8 measured bytes: first the a input bytes, then b output bytes
            # byte A[t] of u = sum_j t_j basis[j][t]
            coeff = []  # each length k
            for t in range(a):
                coeff.append([basis[j][t] for j in range(k)])
            # output byte r = sum_c M[r][c] u_c (XOR over t in A)
            for r in B:
                cv = []
                for j in range(k):
                    acc = 0
                    for t in range(a):
                        acc ^= MULT[M[r][A[t]]][basis[j][t]]
                    cv.append(acc)
                coeff.append(cv)
            d = k
            T = triples(d)
            n = T.shape[0]
            # process in chunks
            total_c = None
            for st in range(0, n, chunk):
                Tc = T[st:st + chunk]
                # csw = byte weights of the (a input + b output) measured bytes
                csw = []
                for cv in coeff:
                    v = np.zeros(Tc.shape[0], dtype=np.uint8)
                    for j in range(d):
                        if cv[j]:
                            v ^= MN[cv[j]][Tc[:, j]]
                    csw.append(W8[v])
                c = np.zeros(Tc.shape[0], dtype=np.uint16)
                for col in csw:
                    c += col
                # split input/output bit weights
                c_in = sum(csw[:a]) if a else np.zeros(Tc.shape[0], dtype=np.uint16)
                c_out = c - c_in
                mn = int(c.min())
                if best is None or mn < best[0]:
                    best = (mn, A, B)
                # collect all realized (c_in,c_out) for this support pair (coarse: only low values)
                # keep pairs with sum <= mn+4 to limit memory
                mask = c <= mn + 3
                if mask.any():
                    for ci, co in set(zip(c_in[mask].tolist(), c_out[mask].tolist())):
                        realized.add((ci, co))
    return best, realized, n_support_pairs


def main():
    res = {}
    realized = {}
    for a in range(1, 5):
        for b in range(1, 5):
            if a + b < 5:
                continue
            if a == 4 and b == 4:
                # enumerate all weight-1 tuples (8^4)
                vals = [1 << i for i in range(8)]
                best = None
                realset = set()
                for u in itertools.product(vals, repeat=4):
                    if not any(u):
                        continue
                    y = [0] * 4
                    for r in range(4):
                        acc = 0
                        for c in range(4):
                            acc ^= MULT[M[r][c]][u[c]]
                        y[r] = acc
                    if all(v for v in y) and all(v.bit_count() == 1 for v in y):
                        best = (8, tuple(u), tuple(y))
                        break
                # also record achievable low profiles by random? only claim m=8 if found else -> need full check
                res[f"{a},{b}"] = {"m": 8 if best else None, "witness": best and {"u": list(best[1]), "y": list(best[2])},
                                   "note": ("all-8-weight-1 codeword found" if best else "no weight-8 codeword; m(4,4)>8 not fully computed")}
                continue
            best, realset, npairs = compute_pair(a, b)
            res[f"{a},{b}"] = {"m": best[0], "witness_supports": [list(best[1]), list(best[2])], "n_support_pairs": npairs}
            realized[f"{a},{b}"] = sorted(realset)
            print(a, b, best[0], flush=True)
    out = {"m": res, "realized_low_bit_profiles": realized,
           "method": "exhaustive support-pair enumeration of U_{A,B}; m(a,b) minimum over all support pairs"}
    (HERE / "mds_line_types.json").write_text(json.dumps(out, indent=1), encoding="utf-8")
    print(json.dumps(res, indent=1))


if __name__ == "__main__":
    main()
