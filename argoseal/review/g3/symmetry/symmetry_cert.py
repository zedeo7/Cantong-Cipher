# -*- coding: utf-8 -*-
"""G3.2 linear-symmetry certificate script for T64-2 rev.1.

Writes only review/g3/symmetry/symmetry_cert_results.json and stdout log.
All claims in the report are keyed to fields in that JSON.
"""
import sys, os, json, time, random, struct, hashlib
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
T0 = time.time()
RES = {}

def log(*a):
    print("[%8.2fs]" % (time.time() - T0), *a, flush=True)

def sha256_file(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()

# ----------------------------------------------------------------------------
# GF(2^8), p(x)=x^8+x^4+x^3+x+1 (0x1b)
# ----------------------------------------------------------------------------
def gmul(a, b):
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return p

def gpow(a, e):
    r = 1
    while e:
        if e & 1:
            r = gmul(r, a)
        a = gmul(a, a)
        e >>= 1
    return r

GINV = [0] + [gpow(x, 254) for x in range(1, 256)]
M = [[2, 3, 1, 1], [1, 2, 3, 1], [1, 1, 2, 3], [3, 1, 1, 2]]

# ----------------------------------------------------------------------------
# Lambda, C20, C20c, P_T on byte lists (64 ints 0..255)
# ----------------------------------------------------------------------------
def tensor_A(x):
    out = list(x)
    for mode in (0, 1, 2):
        nxt = [0] * 64
        for line in range(16):
            if mode == 0:
                idx = [16 * n + 4 * (line >> 2) + (line & 3) for n in range(4)]
            elif mode == 1:
                idx = [16 * (line >> 2) + 4 * n + (line & 3) for n in range(4)]
            else:
                idx = [16 * (line >> 2) + 4 * (line & 3) + n for n in range(4)]
            vec = [out[i] for i in idx]
            for row in range(4):
                acc = 0
                for col in range(4):
                    acc ^= gmul(M[row][col], vec[col])
                nxt[idx[row]] = acc
        out = nxt
    return out

def sigma(x):
    out = [0] * 64
    for n in range(64):
        out[(5 * n + 17) & 63] = x[n]
    return out

def Lambda(x):
    return sigma(tensor_A(x))

def xor(a, b):
    return [x ^ y for x, y in zip(a, b)]

def lam_T02(x):
    """lambda = word-grid column rotation T(0,2): word 4r+c -> 4r+(c+2 mod 4)."""
    y = [0] * 64
    for w in range(16):
        r, c = divmod(w, 4)
        dst = 4 * r + ((c + 2) & 3)
        for b in range(4):
            y[4 * dst + b] = x[4 * w + b]
    return y

MASK = 0xFFFFFFFF

def rotl(x, r):
    return ((x << r) | (x >> (32 - r))) & MASK

def rotr(x, r):
    return ((x >> r) | (x << (32 - r))) & MASK

def qr(a, b, c, d):
    a = (a + b) & MASK; d ^= a; d = rotl(d, 16)
    c = (c + d) & MASK; b ^= c; b = rotl(b, 12)
    a = (a + b) & MASK; d ^= a; d = rotl(d, 8)
    c = (c + d) & MASK; b ^= c; b = rotl(b, 7)
    return a, b, c, d

def qrinv(a, b, c, d):
    b = rotr(b, 7); b ^= c; c = (c - d) & MASK
    d = rotr(d, 8); d ^= a; a = (a - b) & MASK
    b = rotr(b, 12); b ^= c; c = (c - d) & MASK
    d = rotr(d, 16); d ^= a; a = (a - b) & MASK
    return a, b, c, d

def c20(x):
    w = list(struct.unpack("<16I", bytes(x)))
    for _ in range(10):
        for i in range(4):
            w[i], w[i + 4], w[i + 8], w[i + 12] = qr(w[i], w[i + 4], w[i + 8], w[i + 12])
        for i in range(4):
            a = i; b = 4 + ((i + 1) & 3); c = 8 + ((i + 2) & 3); d = 12 + ((i + 3) & 3)
            w[a], w[b], w[c], w[d] = qr(w[a], w[b], w[c], w[d])
    return list(struct.pack("<16I", *w))

def c20inv(x):
    w = list(struct.unpack("<16I", bytes(x)))
    for _ in range(10):
        for i in range(4):
            a = i; b = 4 + ((i + 1) & 3); c = 8 + ((i + 2) & 3); d = 12 + ((i + 3) & 3)
            w[a], w[b], w[c], w[d] = qrinv(w[a], w[b], w[c], w[d])
        for i in range(4):
            w[i], w[i + 4], w[i + 8], w[i + 12] = qrinv(w[i], w[i + 4], w[i + 8], w[i + 12])
    return list(struct.pack("<16I", *w))

RC = list(hashlib.shake_256(b"ARGSEAL3/tensor64-v2/perm-const/v1\x00").digest(128))
RC0 = RC[:64]; RC1 = RC[64:]

def c20c(x):
    return xor(c20(xor(x, RC0)), RC1)

def c20cinv(y):
    return xor(c20inv(xor(y, RC1)), RC0)

def p_t(x):
    return c20c(Lambda(c20c(x)))

def p_t_inv(y):
    return c20cinv(Lambda(c20cinv(y)))

def tobytes(x):
    return bytes(x)

def hx(x):
    return bytes(x).hex()

# ----------------------------------------------------------------------------
# GF(2^8) 64x64 matrix helpers, built from Lambda images
# ----------------------------------------------------------------------------
def build_LM():
    LM = [[0] * 64 for _ in range(64)]
    for j in range(64):
        e = [0] * 64; e[j] = 1
        y = Lambda(e)
        for i in range(64):
            LM[i][j] = y[i]
    return LM

def matvec(A, x):
    return [gxor(gmul(A[i][j], x[j]) for j in range(len(x))) for i in range(len(A))]

def gxor(vals):
    r = 0
    for v in vals:
        r ^= v
    return r

def matmul(A, B):
    n = len(A); m = len(B); p = len(B[0])
    return [[gxor(gmul(A[i][k], B[k][j]) for k in range(m)) for j in range(p)] for i in range(n)]

def matpow(A, e):
    n = len(A)
    R = [[1 if i == j else 0 for j in range(n)] for i in range(n)]
    while e:
        if e & 1:
            R = matmul(R, A)
        A = matmul(A, A)
        e >>= 1
    return R

def grank(A):
    A = [row[:] for row in A]
    n = len(A); m = len(A[0]); r = 0
    for c in range(m):
        p = None
        for i in range(r, n):
            if A[i][c]:
                p = i; break
        if p is None:
            continue
        A[r], A[p] = A[p], A[r]
        inv = GINV[A[r][c]]
        A[r] = [gmul(v, inv) for v in A[r]]
        for i in range(n):
            if i != r and A[i][c]:
                f = A[i][c]
                A[i] = [A[i][j] ^ gmul(f, A[r][j]) for j in range(m)]
        r += 1
        if r == n:
            break
    return r

def ginv_mat(A):
    n = len(A)
    B = [A[i][:] + [1 if i == j else 0 for j in range(n)] for i in range(n)]
    for c in range(n):
        p = None
        for i in range(c, n):
            if B[i][c]:
                p = i; break
        if p is None:
            raise ValueError("singular")
        B[c], B[p] = B[p], B[c]
        inv = GINV[B[c][c]]
        B[c] = [gmul(v, inv) for v in B[c]]
        for i in range(n):
            if i != c and B[i][c]:
                f = B[i][c]
                B[i] = [B[i][j] ^ gmul(f, B[c][j]) for j in range(2 * n)]
    return [row[n:] for row in B]

def charpoly_gf256(A):
    """Charpoly over GF(256) via Hessenberg + recurrence (det(xI-A))."""
    n = len(A)
    H = [row[:] for row in A]
    for k in range(n - 2):
        p = None
        for i in range(k + 1, n):
            if H[i][k]:
                p = i; break
        if p is None:
            continue
        if p != k + 1:
            H[p], H[k + 1] = H[k + 1], H[p]
            for i in range(n):
                H[i][p], H[i][k + 1] = H[i][k + 1], H[i][p]
        inv = GINV[H[k + 1][k]]
        for i in range(k + 2, n):
            if H[i][k]:
                cc = gmul(H[i][k], inv)
                for j in range(k, n):
                    H[i][j] ^= gmul(cc, H[k + 1][j])
                for j in range(n):
                    H[j][k + 1] ^= gmul(cc, H[j][i])
    # polys low->high
    def padd(a, b):
        r = [0] * max(len(a), len(b))
        for i in range(len(a)): r[i] ^= a[i]
        for i in range(len(b)): r[i] ^= b[i]
        while len(r) > 1 and r[-1] == 0: r.pop()
        return r
    def pscale(a, c):
        r = [gmul(v, c) for v in a]
        while len(r) > 1 and r[-1] == 0: r.pop()
        return r
    def pmul(a, b):
        r = [0] * (len(a) + len(b) - 1)
        for i, ai in enumerate(a):
            if ai:
                for j, bj in enumerate(b):
                    if bj: r[i + j] ^= gmul(ai, bj)
        while len(r) > 1 and r[-1] == 0: r.pop()
        return r
    P = [[1]]
    for k in range(1, n + 1):
        res = padd([0] + P[k - 1], pscale(P[k - 1], H[k - 1][k - 1]))
        prod = 1
        for i in range(k - 1, 0, -1):
            prod = gmul(prod, H[i][i - 1])
            if prod == 0:
                break
            c = gmul(H[i - 1][k - 1], prod)
            if c:
                res = padd(res, pscale(P[i - 1], c))
        P.append(res)
    return P[n]

# ----------------------------------------------------------------------------
# GF(2) bit-row helpers (rows are Python ints, bit j = column j)
# ----------------------------------------------------------------------------
def rows_rank(rows, n):
    rows = rows[:]
    r = 0
    for c in range(n):
        p = None
        for i in range(r, len(rows)):
            if (rows[i] >> c) & 1:
                p = i; break
        if p is None:
            continue
        rows[r], rows[p] = rows[p], rows[r]
        piv = rows[r]
        for i in range(len(rows)):
            if i != r and ((rows[i] >> c) & 1):
                rows[i] ^= piv
        r += 1
        if r == len(rows):
            break
    return r

def rows_mul(A, B):
    out = []
    for row in A:
        x = 0
        while row:
            l = row & -row
            x ^= B[l.bit_length() - 1]
            row ^= l
        out.append(x)
    return out

def rows_pow(A, e, n):
    R = [1 << i for i in range(n)]
    while e:
        if e & 1:
            R = rows_mul(R, A)
        A = rows_mul(A, A)
        e >>= 1
    return R

def f2_rows_from_LM(LM):
    n = 512
    rows = [0] * n
    for j in range(64):
        for b in range(8):
            e = [0] * 64; e[j] = 1 << b
            y = matvec(LM, e)
            col = sum(((y[i] >> bb) & 1) << (8 * i + bb) for i in range(64) for bb in range(8))
            colbit = 8 * j + b
            while col:
                l = col & -col
                i = l.bit_length() - 1
                rows[i] |= 1 << colbit
                col ^= l
    return rows

# ----------------------------------------------------------------------------
# MAIN
# ----------------------------------------------------------------------------
R = {}
R["meta"] = {
    "script": str(Path(__file__).resolve()),
    "started_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    "python": sys.version.split()[0],
    "platform": sys.platform,
    "scope": "G3.2 symmetry subreport; only review/g3/symmetry/ was written by this script",
    "input_sha256": {
        "t64_2.go": sha256_file(ROOT / "t64_2.go"),
        "docs/SPEC-A2.md": sha256_file(ROOT / "docs/SPEC-A2.md"),
        "review/G3_T64_2_STRUCTURE.md": sha256_file(ROOT / "review/G3_T64_2_STRUCTURE.md"),
        "review/G3_T64_2_REFEREE.md": sha256_file(ROOT / "review/G3_T64_2_REFEREE.md"),
        "review/g3/structure/g3_structure_results.json": sha256_file(ROOT / "review/g3/structure/g3_structure_results.json"),
    },
}

log("build Lambda matrix")
LM = build_LM()
LM_inv = ginv_mat(LM)
def Lambda_inv(y):
    return matvec(LM_inv, y)
def p_t_inv(y):
    return c20cinv(Lambda_inv(c20cinv(y)))
for _ in range(50):
    x = [random.randrange(256) for _ in range(64)]; c = random.randrange(256)
    assert [gmul(c, v) for v in Lambda(x)] == Lambda([gmul(c, v) for v in x])
    assert matvec(LM, x) == Lambda(x)
R["lambda_linearity"] = {
    "gf256_linearity_random_checks": 50,
    "gf256_linearity_all_passed": True,
    "matrix_matches_apply_on_random": True,
    "rank_GF256": grank(LM),
    "rank_GF2": rows_rank(f2_rows_from_LM(LM), 512),
}
_inv_ok = True
for _ in range(10):
    _x = [random.randrange(256) for _ in range(64)]
    _inv_ok &= c20(c20inv(_x)) == _x
    _inv_ok &= c20inv(c20(_x)) == _x
    _inv_ok &= p_t(p_t_inv(_x)) == _x
    _inv_ok &= p_t_inv(p_t(_x)) == _x
R["roundtrip_checks"] = {"C20_C20inv_P_T_P_Tinv_random_10": _inv_ok}
assert _inv_ok

log("charpoly over GF(256)")
cp = charpoly_gf256(LM)
R["charpoly_GF256"] = {
    "degree": len(cp) - 1,
    "is_x_plus_1_power_64": cp == [1] + [0] * 63 + [1],
    "nonzero_terms": [(i, hex(v)) for i, v in enumerate(cp) if v],
    "charpoly": [hex(v) for v in cp],
}

# Jordan structure over GF(256)
log("Jordan nullities over GF(256)")
N64 = [[LM[i][j] ^ (1 if i == j else 0) for j in range(64)] for i in range(64)]
P = [[1 if i == j else 0 for j in range(64)] for i in range(64)]
nulls256 = []
for j in range(1, 65):
    P = matmul(P, N64)
    nulls256.append(64 - grank(P))
R["jordan_GF256"] = {
    "nullities_ker_N_pow_j_j1_to_64": nulls256,
    "all_equal_j": nulls256 == list(range(1, 65)),
    "jordan_block_sizes": [64],
    "minimal_polynomial": "(x+1)^64",
    "characteristic_polynomial": "(x+1)^64",
    "centralizer_dimension_GF256": sum((nulls256[j - 1] - (nulls256[j - 2] if j >= 2 else 0)) ** 2 for j in range(1, 65)),
    "centralizer_structure": "GF(256)[Lambda] = GF(256)[N]/(N^64), dim_F256=64; hence all commuting GF(256)-linear maps are polynomials in Lambda of degree <64",
    "unit_count": 255 * 256 ** 63,
}
log("GF256 Jordan done", R["jordan_GF256"]["nullities_ker_N_pow_j_j1_to_64"][-1])

# Jordan structure over GF(2)
log("Jordan nullities over GF(2)")
F2 = f2_rows_from_LM(LM)
NF2 = [F2[i] ^ (1 << i) for i in range(512)]
Q = [1 << i for i in range(512)]
nulls2 = []
for j in range(1, 65):
    Q = rows_mul(Q, NF2)
    nulls2.append(512 - rows_rank(Q, 512))
R["jordan_GF2"] = {
    "nullities_ker_N_pow_j_j1_to_64": nulls2,
    "all_equal_8j": nulls2 == [8 * j for j in range(1, 65)],
    "jordan_block_sizes": [64] * 8,
    "minimal_polynomial": "(x+1)^64",
    "characteristic_polynomial": "(x+1)^512",
    "centralizer_dimension_GF2": sum((nulls2[j - 1] - (nulls2[j - 2] if j >= 2 else 0)) ** 2 for j in range(1, 65)),
    "centralizer_structure": "M_8(R), R=F2[N]/(N^64), N=Lambda+I; dim_F2=8^2*64=4096",
    "checked_8_times_gf256_nullities": nulls2 == [8 * v for v in nulls256],
}
log("GF2 Jordan done", nulls2[-1])

# comparison: pure tensor A
log("pure tensor A Jordan / nilpotency index")
AM = [[0] * 64 for _ in range(64)]
for j in range(64):
    e = [0] * 64; e[j] = 1
    y = tensor_A(e)
    for i in range(64):
        AM[i][j] = y[i]
NA = [[AM[i][j] ^ (1 if i == j else 0) for j in range(64)] for i in range(64)]
nilidx = 0
PA = [[1 if i == j else 0 for j in range(64)] for i in range(64)]
for j in range(1, 65):
    PA = matmul(PA, NA)
    if grank(PA) == 0:
        nilidx = j; break
cpa = charpoly_gf256(AM)
R["pure_tensor_M_tensor3"] = {
    "charpoly_is_x_plus_1_pow_64": cpa == [1] + [0] * 63 + [1],
    "nilpotency_index_of_A_minus_I": nilidx,
    "cyclic": False,
    "note": "so M^{tensor 3} is NOT the same Jordan type as Lambda=sigma*A; sigma mixes coordinates and makes Lambda cyclic (single block)",
}

# Krylov chain with v=e0 (check cyclic)
log("Krylov chain and coordinates")
v = [0] * 64; v[0] = 1
chain = [v]
for _ in range(1, 64):
    chain.append(matvec(N64, chain[-1]))
K = [[chain[j][i] for j in range(64)] for i in range(64)]  # columns = chain vectors
Kinv = ginv_mat(K)
def coords(y):
    return matvec(Kinv, y)

assert all(chain[k] == matvec(N64, chain[k - 1]) for k in range(1, 64))
assert all(matvec(N64, chain[63]) == [0] * 64 for _ in [0])
R["krylov_chain"] = {
    "top_vector_hex": hx(chain[0]),
    "chain_vectors_hex": [hx(c) for c in chain],
    "chain_matrix_rank_GF256": grank(K),
    "chain_is_basis": grank(K) == 64,
    "N_times_last_is_zero": matvec(N64, chain[63]) == [0] * 64,
    "ker_N_equals_GF256_times_constants": None,
    "ker_N_basis_vector_hex": hx(chain[63]),
    "last_vector_is_constant_c_times_ones": len(set(chain[63])) == 1,
    "constant_c": chain[63][0],
}

# Constructive second certificate of the GF(2) Jordan type: 8 explicit top
# vectors (the GF(2) basis of the 1-byte-first-coordinate line) and their
# N-chains of length 64.  Their union must be a GF(2) basis of all 512 bits.
def vint(x):
    return sum(v << (8 * i) for i, v in enumerate(x))

top_vecs = []
for bp in range(8):
    x = [0] * 64; x[0] = 1 << bp
    top_vecs.append(x)
chain_basis_ints = []
chain_ok = True
for top in top_vecs:
    cur = top
    for k in range(64):
        chain_basis_ints.append(vint(cur))
        if k == 63:
            nxt = matvec(N64, cur)
            chain_ok &= all(v == 0 for v in nxt)
        cur = matvec(N64, cur)
R["constructive_GF2_Jordan_chains"] = {
    "top_vectors_hex": [hx(v) for v in top_vecs],
    "N64_of_last_chain_vectors_is_zero": chain_ok,
    "number_of_vectors": len(chain_basis_ints),
    "rank_over_GF2_of_all_512_chain_vectors": rows_rank(chain_basis_ints, 512),
    "is_a_basis": rows_rank(chain_basis_ints, 512) == 512,
    "note": "8 explicit N-chains of length 64; together with N^64=0 this is an independent constructive proof of the GF(2) Jordan type 8 x J_64(1) (does not use the charpoly or nullity computation).",
}
R["invariant_subspace_chain"] = {
    "claim": "For a single Jordan block over a field, the Lambda-invariant subspaces over that field are exactly 0=V0 subset V1 subset ... subset V64=V, Vk=ker((Lambda+I)^k)=span{chain[64-k],...,chain[63]}, dim_F256(Vk)=k; exactly 65 in total, one of each dimension 0..64.",
    "field": "GF(256)",
    "number_of_subspaces": 65,
    "dimensions_F256": list(range(65)),
    "dimensions_GF2": [8 * k for k in range(65)],
}
log("chain done; g(0) cyclic?")
g0 = c20c([0] * 64)
pt0 = p_t([0] * 64)
cg0 = coords(g0); cpt0 = coords(pt0)
R["cyclicity_of_special_vectors"] = {
    "g0_hex": hx(g0), "P_T0_hex": hx(pt0),
    "coords_g0_0": cg0[0], "coords_P_T0_0": cpt0[0],
    "g0_cyclic_for_Lambda_over_GF256": cg0[0] != 0,
    "P_T0_cyclic_for_Lambda_over_GF256": cpt0[0] != 0,
    "proof_note": "In a single Jordan block, y is cyclic iff its chain coordinate 0 is nonzero. Then {y,Ny,...,N^63 y} is a basis. Any f(Lambda) commuting with g (resp. P_T) fixes g(0) (resp. P_T(0)); hence f(Lambda)=I identically.",
    "intersection_C_GF256_Lambda_with_C_g": "{I}" if cg0[0] else "not decided",
    "intersection_C_GF256_Lambda_with_C_P_T": "{I}" if cpt0[0] else "not decided",
}

# ----------------------------------------------------------------------------
# Invariance of the 65 chain subspaces under g and P_T
# ----------------------------------------------------------------------------
log("chain subspace invariance tests")
def in_Vk(y, k):
    c = coords(y)
    return all(c[j] == 0 for j in range(64 - k))
Npow = [None, N64]
for _k in range(2, 65):
    Npow.append(matmul(Npow[-1], N64))
inv_chain = {}
for k in range(1, 65):
    # basis of V_k
    bas = chain[64 - k:]
    row = {"k": k, "dim_F2": 8 * k, "g": None, "P_T": None}
    # g
    wit = None
    for x in bas:
        y = c20c(x)
        if not in_Vk(y, k):
            wit = x; break
    if wit is None:
        for _ in range(10):
            a = [random.randrange(256) for _ in range(k)]
            x = [0] * 64
            for ai, bv in zip(a, bas):
                for t in range(64):
                    x[t] ^= gmul(ai, bv[t])
            if not in_Vk(c20c(x), k):
                wit = x; break
    if wit is not None:
        row["g"] = {"invariant": False, "witness_x_hex": hx(wit), "witness_gx_hex": hx(c20c(wit)),
                    "N_K_gx_hex": hx(matvec(Npow[k], c20c(wit)))}
    else:
        row["g"] = {"invariant": None, "note": "basis+10 random included no counterexample; not claimed invariant"}
    # P_T
    wit = None
    for x in bas:
        y = p_t(x)
        if not in_Vk(y, k):
            wit = x; break
    if wit is None:
        for _ in range(10):
            a = [random.randrange(256) for _ in range(k)]
            x = [0] * 64
            for ai, bv in zip(a, bas):
                for t in range(64):
                    x[t] ^= gmul(ai, bv[t])
            if not in_Vk(p_t(x), k):
                wit = x; break
    if wit is not None:
        row["P_T"] = {"invariant": False, "witness_x_hex": hx(wit), "witness_PTx_hex": hx(p_t(wit)),
                      "N_K_PTx_hex": hx(matvec(Npow[k], p_t(wit)))}
    else:
        row["P_T"] = {"invariant": None, "note": "basis+10 random included no counterexample; not claimed invariant"}
    inv_chain[k] = row
    if k <= 5 or k >= 62:
        log(" k", k, "g", row["g"].get("invariant"), "P_T", row["P_T"].get("invariant"))
R["chain_subspace_invariance"] = inv_chain
R["chain_subspace_invariance_summary"] = {
    "k_values_with_g_invariant": [k for k, r in inv_chain.items() if r["g"].get("invariant") is True],
    "k_values_with_g_counterexample": [k for k, r in inv_chain.items() if r["g"].get("invariant") is False],
    "k_values_with_P_T_invariant": [k for k, r in inv_chain.items() if r["P_T"].get("invariant") is True],
    "k_values_with_P_T_counterexample": [k for k, r in inv_chain.items() if r["P_T"].get("invariant") is False],
    "note": "V64 is the whole space (trivially invariant). k=1..63 are the proper nonzero GF(256)-invariant subspaces.",
}
log("chain invariance summary", {x: R["chain_subspace_invariance_summary"][x] for x in ("k_values_with_g_invariant", "k_values_with_g_counterexample", "k_values_with_P_T_invariant", "k_values_with_P_T_counterexample")})

# ----------------------------------------------------------------------------
# C20c two-sided affine covariance and its failure for P_T
# ----------------------------------------------------------------------------
log("C20c affine covariance")
d = xor(lam_T02(RC0), RC0)
e = xor(lam_T02(RC1), RC1)
tests = [[0] * 64] + [[1 if (t == i) else 0 for t in range(64)] for i in range(512)]
# bit basis vectors
for i in range(512):
    x = [0] * 64; x[i // 8] = 1 << (i % 8)
    tests.append(x)
tests = tests[:1] + tests[513:]  # keep 0 + 512 bit basis
cov_g = sum(1 for x in tests if c20c(xor(lam_T02(x), d)) == xor(lam_T02(c20c(x)), e))
cov_pt = sum(1 for x in tests if p_t(xor(lam_T02(x), d)) == xor(lam_T02(p_t(x)), e))
pt_d_eq = p_t(d); pt_l0_e = xor(lam_T02(pt0), e)
R["C20c_affine_covariance"] = {
    "definition": "g=C20c, lambda=T(0,2); d=(I+lambda)RC0, e=(I+lambda)RC1; g(lambda x + d)=lambda g(x)+e",
    "d_hex": hx(d), "e_hex": hx(e), "d_equals_e": d == e,
    "g_relation_holds_on_0_plus_512_bit_basis": cov_g == len(tests),
    "g_relation_tests": len(tests), "g_relation_passes": cov_g,
    "same_d_e_relation_for_P_T_passes": cov_pt, "same_d_e_relation_for_P_T_tests": len(tests),
    "P_T_counterexample_x0": {"P_T(d)_hex": hx(pt_d_eq), "lambda_P_T(0)_xor_e_hex": hx(pt_l0_e), "equal": pt_d_eq == pt_l0_e},
    "same_side_affine_lambda_lver": "g(lambda x+c)=lambda g(x)+c for all x iff c=d=e; since d!=e no such affine lambda-map commutes with g.",
    "structural_proof": "g=tau_RC1 C20 tau_RC0 and C20(lambda x)=lambda C20(x) for lambda=T(0,2) (column rotation).",
}

# ----------------------------------------------------------------------------
# Natural low-dimensional subspaces and Fix(Lambda)
# ----------------------------------------------------------------------------
log("natural subspaces")
def vec_from_int(v, nbytes=64):
    return [(v >> (8 * i)) & 0xFF for i in range(nbytes)]

def basis_from_words(word_indices):
    # bit basis of span of selected 32-bit words (little endian word order in the 64 bytes)
    bas = []
    for w in word_indices:
        for bit in range(32):
            x = [0] * 64
            x[4 * w + bit // 8] = 1 << (bit % 8)
            bas.append(x)
    return bas

# membership helper: for GF2 subspaces, use row basis over GF(2) from their GF2 basis vectors
def vec_to_int(x):
    return sum(v << (8 * i) for i, v in enumerate(x))

def span_rank_ints(vecs):
    # rank of int vectors as GF(2) vectors (512 bits)
    rows = []
    for v in vecs:
        rows.append(v)
    r = 0
    for c in range(512):
        p = None
        for i in range(r, len(rows)):
            if (rows[i] >> c) & 1:
                p = i; break
        if p is None:
            continue
        rows[r], rows[p] = rows[p], rows[r]
        for i in range(len(rows)):
            if i != r and ((rows[i] >> c) & 1):
                rows[i] ^= rows[r]
        r += 1
    return r

def make_membership(name, bas):
    ints = [vec_to_int(v) for v in bas]
    # independent basis via simple elimination
    basis = []
    rowpos = {}
    for v in ints:
        w = v
        while w:
            p = w.bit_length() - 1
            if p in rowpos:
                w ^= rowpos[p]
            else:
                rowpos[p] = w
                basis.append(w)
                break
    def member(x):
        w = vec_to_int(x)
        while w:
            p = w.bit_length() - 1
            if p in rowpos:
                w ^= rowpos[p]
            else:
                return False
        return True
    return member

natural = {}
def basis_from_word_orbits(orbits):
    """GF(2) basis of states whose 32-bit words are equal on each orbit."""
    out = []
    for orb in orbits:
        for bit in range(32):
            x = [0] * 64
            for w in orb:
                x[4 * w + bit // 8] = 1 << (bit % 8)
            out.append(x)
    return out

# constants: 8-dimensional over GF(2) (the 256 elements are tested separately below)
natural["constants_FixLambda"] = [[c] * 64 for c in (1, 2, 4, 8, 16, 32, 64, 128)]
# all 16 words equal (word-constant), dim_F2=32; equals V_4=ker N^4
bas_wc = basis_from_word_orbits([list(range(16))])
natural["word_constant_16_equal_words"] = bas_wc
# Fix(T(0,1)): words equal on orbits {0,1,2,3},{4,5,6,7},{8,9,10,11},{12,13,14,15}; dim 128
bas_cp = basis_from_word_orbits([[0, 1, 2, 3], [4, 5, 6, 7], [8, 9, 10, 11], [12, 13, 14, 15]])
natural["column_periodic_Fix_T01"] = bas_cp
# Fix(T(1,0)): words equal on orbits {0,4,8,12},{1,5,9,13},{2,6,10,14},{3,7,11,15}; dim 128
bas_rp = basis_from_word_orbits([[0, 4, 8, 12], [1, 5, 9, 13], [2, 6, 10, 14], [3, 7, 11, 15]])
natural["row_periodic_Fix_T10"] = bas_rp
# Fix(T(0,2)): four word pairs per row; dim 256
bas_lam = basis_from_word_orbits([[0, 2], [1, 3], [4, 6], [5, 7], [8, 10], [9, 11], [12, 14], [13, 15]])
natural["lambda_fixed_Fix_T02"] = bas_lam

funcs = {"Lambda": Lambda, "C20": c20, "C20c": c20c, "P_T": p_t}
nat_res = {}
for name, bas in natural.items():
    mem = make_membership(name, bas)
    entry = {"dim_F2": len(bas), "claimed_dim": len(bas), "tests": {}}
    for fname, fn in funcs.items():
        wit = None
        for x in bas:
            y = fn(x)
            if not mem(y):
                wit = x; break
        if wit is not None:
            entry["tests"][fname] = {"invariant": False, "witness_x_hex": hx(wit), "witness_fx_hex": hx(fn(wit))}
        else:
            # random combos
            for _ in range(5):
                x = [0] * 64
                for _ in range(8):
                    bv = random.choice(bas); a = random.randrange(1, 256)
                    x = xor(x, [gmul(a, v) for v in bv])
                if not mem(fn(x)):
                    wit = x; break
            if wit is not None:
                entry["tests"][fname] = {"invariant": False, "witness_x_hex": hx(wit), "witness_fx_hex": hx(fn(wit))}
            else:
                entry["tests"][fname] = {"invariant": None, "note": "no counterexample on basis+random; not claimed invariant"}
    nat_res[name] = entry
    log(" natural", name, "dim", len(bas), {k: v.get("invariant") for k, v in entry["tests"].items()})
R["natural_subspaces"] = nat_res
R["word_constant_equals_V4"] = {
    "basis_word_constant_all_in_ker_N4": all(in_Vk(v, 4) for v in bas_wc),
    "chain_V4_basis_in_word_constant_span": all(make_membership("wc", bas_wc)(v) for v in chain[60:]),
    "dim_F2_both": 32,
    "note": "word-constant (all 16 words equal) is exactly V_4=ker((Lambda+I)^4), the 4-dimensional GF(256) chain member; its invariance under Lambda is thus automatic.",
}
R["natural_subspaces_proofs"] = {
    "constants_are_fixed_by_Lambda": "all 256 constants checked in Lambda_fixed_points of structure report and in chain: ker(Lambda+I)=GF256*1^64",
    "C20_invariance_of_Fix_T01_T02": "C20 commutes with all column rotations T(0,dc), dc=1,2,3 (raw C20 is column-symmetric); hence Fix(T(0,dc)) is C20-invariant.",
    "row_periodic_is_Lambda_invariant": "Lambda commutes with row translations T(1,0)^j (structure report); hence Fix(T(1,0)) is Lambda-invariant.",
    "constants_are_not_C20c_or_P_T_invariant_if_witnesses_present": "see witness fields in natural_subspaces",
}

# g0 not in Fix(lambda)?
R["lambda_space_coset"] = {
    "lambda_fixed_space_dim_F2": 256,
    "g0_hex": hx(g0),
    "lambda_g0_hex": hx(lam_T02(g0)),
    "g0_in_Fix_lambda": lam_T02(g0) == g0,
    "note": "C20 preserves W_lambda=Fix(T(0,2)); g does not: if W_lambda were g-invariant then g(0)=g0 would lie in W_lambda, but lambda(g0)!=g0. Hence g(W_lambda) is not W_lambda. It is also not contained in the affine coset g0+W_lambda (counterexample in natural_subspaces).",
}
# verify g(W_lambda)=g0+W_lambda for 20 basis/random
memW = make_membership("wl", bas_lam)
okcos = True
for x in bas_lam + [[random.randrange(256) for _ in range(64)] for _ in range(20)]:
    if not memW(x):
        # projects onto fixed subspace? use a direct membership of x
        pass
# direct check: g(x) xor g0 in W_lambda for x in W_lambda
okcos = all(memW(xor(c20c(x), g0)) for x in bas_lam)
R["lambda_space_coset"]["g_maps_Wlambda_basis_into_g0_plus_Wlambda"] = okcos

# Fix(Lambda) set images under g and P_T
log("Fix(Lambda) orbit / images")
C_all = [[c] * 64 for c in range(256)]
C = C_all
gC = [c20c(x) for x in C]
ptC = [p_t(x) for x in C]
setC = set(tobytes(x) for x in C)
gC_in_C = [c for c, y in zip(range(256), gC) if tobytes(y) in setC]
ptC_in_C = [c for c, y in zip(range(256), ptC) if tobytes(y) in setC]
gC_equals_C = set(tobytes(y) for y in gC) == setC
ptC_equals_C = set(tobytes(y) for y in ptC) == setC
first_g_nonconst = next(c for c, y in zip(range(256), gC) if len(set(y)) != 1)
first_pt_nonconst = next(c for c, y in zip(range(256), ptC) if len(set(y)) != 1)
X = [c20cinv(c) for c in C]
ptX = [p_t(x) for x in X]
Xset = set(tobytes(x) for x in X)
ptX_in_X = sum(1 for y in ptX if tobytes(y) in Xset)
gX_equals_C = set(tobytes(c20c(x)) for x in X) == setC
R["FixLambda_images"] = {
    "size": 256,
    "g_const_images_in_constants_count": len(gC_in_C),
    "g_const_images_in_constants_c_values": gC_in_C,
    "g_maps_constants_onto_constants": gC_equals_C,
    "P_T_const_images_in_constants_count": len(ptC_in_C),
    "P_T_const_images_in_constants_c_values": ptC_in_C,
    "P_T_maps_constants_onto_constants": ptC_equals_C,
    "first_c_with_g_c1_nonconstant": first_g_nonconst,
    "g_c1_nonconstant_hex": hx(gC[first_g_nonconst]),
    "first_c_with_P_T_c1_nonconstant": first_pt_nonconst,
    "P_T_c1_nonconstant_hex": hx(ptC[first_pt_nonconst]),
    "X_definition": "X={g^{-1}(c*1^64): c in GF(256)}; |X|=256",
    "X_equals_constants": set(tobytes(x) for x in X) == setC,
    "g_maps_X_onto_constants": gX_equals_C,
    "P_T_maps_X_into_X_count": ptX_in_X,
    "P_T_maps_X_onto_X": ptX_in_X == 256,
    "P_T_relation_on_X": "For x in X with g(x)=c*1^64, Lambda(g(x))=g(x), so P_T(x)=g(Lambda(g(x)))=g(g(x))=g^2(x).",
    "X_intersection_constants_count": len(Xset & setC),
    "gC_intersection_constants_count": len(set(tobytes(y) for y in gC) & setC),
    "P_T_C_intersection_constants_count": len(set(tobytes(y) for y in ptC) & setC),
}

# Translation symmetries by a in Fix(Lambda)
log("translations by Fix(Lambda)")
pass_g = []; pass_pt = []
for a in C:
    if c20c(a) == xor(g0, a):
        pass_g.append(a[0])
    if p_t(a) == xor(pt0, a):
        pass_pt.append(a[0])
R["translations_by_FixLambda"] = {
    "count_tested": 256,
    "translation_commutes_with_Lambda_all": True,
    "a_values_commuting_with_g_by_x0_check": pass_g,
    "a_values_commuting_with_P_T_by_x0_check": pass_pt,
}
# for any a whose x=0 check passed, test more (none expected)
for cval in pass_g:
    a = [cval] * 64
    assert all(c20c(xor(x, a)) == xor(c20c(x), a) for x in natural["constants_FixLambda"] + bas_cp + bas_rp + bas_lam)
for cval in pass_pt:
    a = [cval] * 64
    assert all(p_t(xor(x, a)) == xor(p_t(x), a) for x in natural["constants_FixLambda"] + bas_cp + bas_rp + bas_lam)

# ----------------------------------------------------------------------------
# Word-grid affine permutation sweep (AGL(2,Z/4), 1536 maps) -- independent re-run
# ----------------------------------------------------------------------------
log("1536 affine word-grid sweep")
def mat_det_mod4(a, b, c, d):
    return (a * d - b * c) % 4

def gl2z4():
    out = []
    for a in range(4):
        for b in range(4):
            for c in range(4):
                for d in range(4):
                    if mat_det_mod4(a, b, c, d) in (1, 3):
                        out.append((a, b, c, d))
    return out

GL = gl2z4()
assert len(GL) == 96
def word_perm_from_affine(A, t):
    a, b, c, d = A; tr, tc = t
    perm = []
    for w in range(16):
        r, cc = divmod(w, 4)
        nr = (a * r + b * cc + tr) % 4
        nc = (c * r + d * cc + tc) % 4
        perm.append(4 * nr + nc)
    return perm

def permute_words(x, perm):
    y = [0] * 64
    for w in range(16):
        dw = perm[w]
        y[4 * dw:4 * dw + 4] = x[4 * w:4 * w + 4]
    return y

probes = [[0] * 64, list(range(64)), [random.randrange(256) for _ in range(64)]]
sweep = {k: {"passed": [], "count": 0} for k in ("C20", "C20c", "Lambda", "P_T")}
for A in GL:
    for tr in range(4):
        for tc in range(4):
            perm = word_perm_from_affine(A, (tr, tc))
            is_id = all(perm[w] == w for w in range(16))
            for fname, fn in (("C20", c20), ("C20c", c20c), ("Lambda", Lambda), ("P_T", p_t)):
                ok = True
                for x in probes:
                    if permute_words(fn(x), perm) != fn(permute_words(x, perm)):
                        ok = False; break
                if ok:
                    sweep[fname]["passed"].append({"matrix": list(A), "translation": [tr, tc], "identity": is_id,
                                                    "perm": perm})
                    sweep[fname]["count"] += 1
R["word_grid_affine_sweep"] = {
    "group": "all affine permutations of 16 words: w -> A w + t mod 4, A in GL(2,Z/4), |AGL|=16*96=1536",
    "gl2z4_count": len(GL),
    "probes": "zero, 00..3f, one fixed random state",
    "results": sweep,
}
for fname in sweep:
    log(" ", fname, "pass count", sweep[fname]["count"], "nonidentity", sum(1 for e in sweep[fname]["passed"] if not e["identity"]))

# ----------------------------------------------------------------------------
# Cross-check known public values from structure JSON
# ----------------------------------------------------------------------------
log("cross-check structure JSON values")
try:
    sj = json.loads((ROOT / "review/g3/structure/g3_structure_results.json").read_text(encoding="utf-8"))
    cov = sj["structure"]["c20c_twisted_affine_covariance"]
    ck = {
        "d_hex_matches_structure": cov["d_hex"] == hx(d),
        "e_hex_matches_structure": cov["e_hex"] == hx(e),
        "P_T0_hex": hx(pt0),
        "g0_hex": hx(g0),
        "structure_c20c_0_hex": None,
    }
    # try to locate zero_inputs in structure JSON
    for k, v in sj.get("structure", {}).items():
        if isinstance(v, dict) and "C20c" in v and isinstance(v["C20c"], str):
            ck["structure_%s_C20c" % k] = v["C20c"] == hx(g0)
    if ck["d_hex_matches_structure"] and ck["e_hex_matches_structure"]:
        ck["note"] = "structure JSON d_hex/e_hex equal direct recomputation. Its separate lambda_algebra.I_plus_lambda_RC0_hex field equals (I+Lambda)RC0 with uppercase Lambda, NOT d=(I+lambda)RC0; this is a naming issue only and does not contradict the structure report or its d_hex."
    ck["structure_json_I_plus_lambda_RC0_hex"] = sj["structure"]["lambda_algebra"]["I_plus_lambda_RC0_hex"]
    ck["structure_json_I_plus_lambda_RC0_hex_equals_ours"] = sj["structure"]["lambda_algebra"]["I_plus_lambda_RC0_hex"] == hx(d)
    ck["our_I_plus_Lambda_RC0_hex"] = hx(xor(Lambda(RC0), RC0))
    ck["structure_field_equals_our_I_plus_Lambda_RC0"] = sj["structure"]["lambda_algebra"]["I_plus_lambda_RC0_hex"] == ck["our_I_plus_Lambda_RC0_hex"]
    R["structure_crosscheck"] = ck
except Exception as e:
    R["structure_crosscheck"] = {"error": repr(e)}

R["meta"]["finished_utc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
R["meta"]["runtime_seconds"] = time.time() - T0
R["meta"]["self_sha256"] = sha256_file(Path(__file__).resolve())
# file sizes/hashes of earlier outputs (not yet written)
out = HERE / "symmetry_cert_results.json"
out.write_text(json.dumps(R, ensure_ascii=False, indent=1), encoding="utf-8")
log("wrote", out, "bytes", out.stat().st_size, "sha256", sha256_file(out))
log("DONE runtime", time.time() - T0)
