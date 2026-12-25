"""GF(256) nullspace of (Lambda x)|_{T^c}=0 for x supported in S (P6 support LNS)."""
from __future__ import annotations
import independent_spec as S

# A[l][j] = the GF(256) coefficient with which x-byte j contributes to y-byte l.
_cb_masks = [S.lam_mask(0xFF << (8 * j)) for j in range(64)]
_cb_bytes = [S.mask_to_bytes(z) for z in _cb_masks]
AMAT = [[_cb_bytes[j][l] for j in range(64)] for l in range(64)]
INV = [0] + [S.gf_inv(a) for a in range(1, 256)]
GM = S.GFMUL


def nullspace(Ss, Ts):
    """Return (basis, pivots, rows_after_rref); basis vectors indexed like Ss.

    Enforces x_j=0 outside Ss and (Lambda x)_l=0 outside Ts.  The returned basis
    may produce codewords with smaller actual support, which is harmless.
    """
    cols = list(Ss)
    nc = len(cols)
    mat = [[AMAT[l][j] for j in cols] for l in range(64) if l not in Ts]
    nr = len(mat)
    piv = []
    r = 0
    for c in range(nc):
        p = None
        for i in range(r, nr):
            if mat[i][c]:
                p = i
                break
        if p is None:
            continue
        mat[r], mat[p] = mat[p], mat[r]
        inv = INV[mat[r][c]]
        mat[r] = [GM[inv][v] for v in mat[r]]
        rr = mat[r]
        for i in range(nr):
            if i != r and mat[i][c]:
                f = mat[i][c]
                oi = mat[i]
                mat[i] = [a ^ GM[f][b] for a, b in zip(oi, rr)]
        piv.append(c)
        r += 1
        if r == nr:
            break
    pivset = set(piv)
    basis = []
    for fc in range(nc):
        if fc in pivset:
            continue
        v = [0] * nc
        v[fc] = 1
        for i, pc in enumerate(piv):
            v[pc] = mat[i][fc]  # x_p = mat[i][fc]*x_fc (char 2; minus = plus)
        basis.append(v)
    return basis, piv, mat


def vector_to_mask(Ss, v):
    x = 0
    for j, a in zip(Ss, v):
        if a:
            x |= a << (8 * j)
    return x


def scalar_vectors(v, c):
    return [GM[c][a] for a in v]


def basis_mask_support(b):
    return [i for i, a in enumerate(b) if a]


if __name__ == "__main__":
    import json, time
    from pathlib import Path
    here = Path(__file__).resolve().parent
    d = json.load(open(here.parent / "bit2/cms_k32_byte20_only.json"))
    x = int.from_bytes(bytes.fromhex(d["x_hex"]), "little")
    y = S.lam_mask(x)
    S0 = [j for j in range(64) if x & (255 << (8 * j))]
    T0 = [j for j in range(64) if y & (255 << (8 * j))]
    b, piv, _ = nullspace(S0, T0)
    print("base dim", len(b), "pivots", len(piv))
    print("base basis masks", basis_mask_support(b[0]) if b else None)
