"""Small independent check of the algebraic identity B_lin = B_byte used by G3.2/G3.3.

B_lin(Lambda) = min_{x!=0} wt_byte(x) + wt_byte(Lambda^T x).
Writes 64x64 matrices over GF(256) as columns, built from the SPEC definition.
"""
import json, sys
from pathlib import Path
HERE = Path(__file__).resolve().parent
G3 = HERE.parent
sys.path.insert(0, str(HERE))
# reuse only my own referee3 module (not a branch module)
import referee3_verify as R

M = R.M
def transpose(m):
    return [[m[j][i] for j in range(4)] for i in range(4)]

J = [[1 if j == 3 - i else 0 for j in range(4)] for i in range(4)]
def matmul(a, b):
    n = len(a); p = len(b[0]); q = len(b)
    out = [[0] * p for _ in range(n)]
    for i in range(n):
        for k in range(q):
            if a[i][k]:
                for j in range(p):
                    out[i][j] ^= R.gmul(a[i][k], b[k][j])
    return out

def perm_matrix(perm):
    return [[1 if perm[j] == i else 0 for j in range(64)] for i in range(64)]

def cols_matrix(fn):
    cols = []
    for p in range(64):
        e = [0] * 64
        e[p] = 1
        cols.append(fn(e))
    return [[cols[j][i] for j in range(64)] for i in range(64)]

def transpose64(a):
    return [[a[j][i] for j in range(64)] for i in range(64)]

A = cols_matrix(R.pure_tensor)
Lam = cols_matrix(R.lam)
sigma = [(5 * n + 17) % 64 for n in range(64)]
Sig = perm_matrix(sigma)
# J3 = reversal on all three base-4 digits: n -> 63-n
J3 = perm_matrix([63 - n for n in range(64)])

out = {}
out["M_transpose_eq_J_M_J"] = transpose(M) == matmul(matmul(J, M), J)
out["A_transpose_eq_J3_A_J3"] = transpose64(A) == matmul(matmul(J3, A), J3)
out["Lambda_eq_Sigma_A"] = Lam == matmul(Sig, A)
out["Lambda_transpose_eq_transposeA_transposeSigma"] = transpose64(Lam) == matmul(transpose64(A), transpose64(Sig))
# The identity used: Lambda^T = J3 A J3 Sigma^T.
# So wt(Lambda^T x) = wt(A y) with y = J3 Sigma^T x, a permutation of x.
out["identity_LambdaT_eq_J3_A_J3_SigmaT"] = transpose64(Lam) == matmul(matmul(matmul(J3, A), J3), transpose64(Sig))

# sanity: with y = J3 Sigma^T x, byte weights of Lambda^T x and A y agree
import random
rng = random.Random(20261225)
def mv(mat, v):
    outv = [0] * 64
    for i in range(64):
        acc = 0
        for j in range(64):
            if mat[i][j] and v[j]:
                acc ^= R.gmul(mat[i][j], v[j])
        outv[i] = acc
    return outv
def apply_perm(perm, v):
    outv = [0] * 64
    for j in range(64):
        outv[perm[j]] = v[j]
    return outv
J3p = [63 - n for n in range(64)]
invsigma = [0] * 64
for n in range(64):
    invsigma[sigma[n]] = n  # sigma^T = permutation matrix of sigma^{-1}
ok = True
for _ in range(200):
    x = [rng.randrange(256) for _ in range(64)]
    y = apply_perm(J3p, apply_perm(invsigma, x))
    if R.bytewt(mv(transpose64(Lam), x)) != R.bytewt(mv(A, y)) or R.bytewt(y) != R.bytewt(x):
        ok = False
out["random_200_weight_identity_checks"] = ok
out["conclusion"] = "B_lin = min_x wt(x)+wt(Lambda^T x) = min_y wt(y)+wt(A y) = B_byte (algebraic identity verified)."
(HERE / "referee3_transpose_check.json").write_text(json.dumps(out, indent=2))
print(json.dumps(out, indent=2))
