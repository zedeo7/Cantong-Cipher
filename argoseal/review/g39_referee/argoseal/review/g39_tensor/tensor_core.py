#!/usr/bin/env python3
"""G3.9 P1-B: independent GF(256) model of Lambda_tensor (SPEC-A2 section 5).

Rewritten from docs/SPEC-A2.md and argoseal/t64_2.go (t64v2ModeIndex,
t64v2MDSInPlace, t64v2Sigma, t64v2LambdaInPlace).  No production module,
no other analyst's Python file and no solver is imported.

State: 64 bytes, flat index n = 16*i + 4*j + k.
M = [[2,3,1,1],[1,2,3,1],[1,1,2,3],[3,1,1,2]] over GF(2^8) with modulus 0x11B.
mode 0: fix (j,k), vary i; mode 1: fix (i,k), vary j; mode 2: fix (i,j), vary k.
Lambda = sigma o M_mode2 o M_mode1 o M_mode0, sigma(n) = (5n+17) mod 64,
output position sigma(n) receives input position n.
"""
import numpy as np

M = [[2, 3, 1, 1], [1, 2, 3, 1], [1, 1, 2, 3], [3, 1, 1, 2]]
M_INV = [[0x0E, 0x0B, 0x0D, 0x09],
         [0x09, 0x0E, 0x0B, 0x0D],
         [0x0D, 0x09, 0x0E, 0x0B],
         [0x0B, 0x0D, 0x09, 0x0E]]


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


def _build_mul_table():
    t = np.zeros((256, 256), dtype=np.uint8)
    for a in range(256):
        for b in range(256):
            t[a, b] = gf_mul(a, b)
    return t


MUL = _build_mul_table()


def ids(mode, line):
    """Flat indices of line `line` of tensor mode `mode` (same as t64v2ModeIndex)."""
    if mode == 0:
        return [16 * n + 4 * (line >> 2) + (line & 3) for n in range(4)]
    if mode == 1:
        return [16 * (line >> 2) + 4 * n + (line & 3) for n in range(4)]
    return [16 * (line >> 2) + 4 * (line & 3) + n for n in range(4)]


def apply_mode(state, mode, inverse=False):
    s = list(state)
    out = list(state)
    mat = M_INV if inverse else M
    for line in range(16):
        ii = ids(mode, line)
        v = [s[i] for i in ii]
        for r in range(4):
            acc = 0
            for c in range(4):
                acc ^= gf_mul(mat[r][c], v[c])
            out[ii[r]] = acc
    return out


def sigma(state):
    out = [0] * 64
    for n in range(64):
        out[(5 * n + 17) & 63] = state[n]
    return out


def sigma_inv(state):
    return [state[(5 * n + 17) & 63] for n in range(64)]


def lam(state):
    s = list(state)
    for mode in range(3):
        s = apply_mode(s, mode, inverse=False)
    return sigma(s)


def lam_inv(state):
    s = sigma_inv(list(state))
    for mode in (2, 1, 0):
        s = apply_mode(s, mode, inverse=True)
    return s


def wt_byte(v):
    return sum(1 for x in v if x)


def activity(v):
    return [1 if x else 0 for x in v]


def layer_states(x):
    """Pre-sigma layers [S0,S1,S2,S3] = [x, M0 x, M1 M0 x, M2 M1 M0 x].

    The activity model's 3 transitions are S0->S1 (mode0), S1->S2 (mode1),
    S2->S3 (mode2).  Lambda(x) = sigma(S3); sigma is a coordinate permutation
    and does not change byte/bit weight, so wt(S3)=wt(Lambda x).
    """
    s = list(x)
    out = [list(s)]
    for mode in range(3):
        s = apply_mode(s, mode, inverse=False)
        out.append(list(s))
    return out


def profile(x):
    L = layer_states(x)
    y = sigma(L[3])
    return {"layers": [wt_byte(v) for v in L],
            "bit_layers": [sum(bin(b).count("1") for b in v) for v in L],
            "activity_patterns": ["".join(map(str, activity(v))) for v in L],
            "states_hex": [bytes(v).hex() for v in L],
            "lambda_output_hex": bytes(y).hex(),
            "lambda_output_bit_weight": sum(bin(b).count("1") for b in y)}


def check_activity_constraints(x):
    """Check the 48-line MDS activity relaxation on the *pre-sigma* layers S0..S3."""
    L = layer_states(x)
    a = [activity(v) for v in L]
    bad = []
    for l in range(3):
        for q in range(16):
            ii = ids(l, q)
            s = sum(a[l][i] for i in ii)
            t = sum(a[l + 1][i] for i in ii)
            if s == 0 and t != 0:
                bad.append([l, q, "zero_in_nonzero_out"])
            if s > 0 and s + t < 5:
                bad.append([l, q, "s+t<5", s, t])
    return {"ok": not bad, "bad": bad}


# --- bit-level GF(2) matrix of Lambda (used for nullspace / rank checks) ----
def lambda_bit_matrix():
    A = np.zeros((512, 512), dtype=np.uint8)
    for i in range(512):
        x = [0] * 64
        x[i // 8] = 1 << (i % 8)
        y = lam(x)
        for j in range(512):
            if (y[j // 8] >> (j % 8)) & 1:
                A[j, i] = 1
    return A


def rank_gf2(A):
    """Rank over GF(2) of a 0/1 numpy matrix, using integer bitmasks."""
    rows = []
    for r in A:
        m = 0
        for j in range(A.shape[1]):
            if r[j]:
                m |= 1 << j
        rows.append(m)
    piv = {}
    for r in rows:
        while r:
            c = r.bit_length() - 1
            if c in piv:
                r ^= piv[c]
            else:
                piv[c] = r
                break
    return len(piv)


def nullspace_basis_of_zero_constraints(pattern_layers, layer_mats):
    """Basis of x in GF(2)^512 with zero bits at all positions inactive in pattern_layers.

    layer_mats[l]: 512x512 GF(2) matrix mapping x bits to layer l bits.
    Returns list of bitmasks.
    """
    piv = {}
    for l in range(4):
        A = layer_mats[l]
        for i in range(64):
            if pattern_layers[l][i] == 1:
                continue
            for b in range(8):
                j = 8 * i + b
                m = 0
                for k in range(512):
                    if A[j, k]:
                        m |= 1 << k
                r = m
                while r:
                    c = r.bit_length() - 1
                    if c in piv:
                        r ^= piv[c]
                    else:
                        piv[c] = r
                        break
    for c in sorted(piv, reverse=True):
        r = piv[c]
        for d in piv:
            if d != c and ((r >> d) & 1):
                r ^= piv[d]
        piv[c] = r
    free = [i for i in range(512) if i not in piv]
    basis = []
    for f in free:
        v = 1 << f
        for c, r in piv.items():
            if (r >> f) & 1:
                v |= 1 << c
        basis.append(v)
    return basis
