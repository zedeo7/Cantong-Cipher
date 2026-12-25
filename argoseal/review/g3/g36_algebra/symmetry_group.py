"""Monomial automorphism group of the [8,4,5] MDS code C_M={(u,Mu)}, and Frobenius equivalence.

A monomial automorphism is a pair (P,Q) of monomial 4x4 matrices (over GF(256)) with Q M P = M
(equivalently (P u, Q M u) is again a codeword of C_M for all u).  For fixed coordinate
permutations (pi,tau) we normalize d_0=1 (one input scalar) and the equations determine all
other scalars uniquely, so a 24x24 loop is exhaustive.

Lift: for each axis r in {0,1,2} choose an element (P_r,Q_r) of Aut_mon(C_M); the tensor
map (P_0 x P_1 x P_2, Q_0 A x Q_1 x Q_2) is an automorphism of C'={(x,Ax)} preserving byte
weight of x and Ax; permuting the three tensor axes (S3) gives more.  This is a subgroup,
not claimed to be the full monomial automorphism group of C'.
"""
import itertools, json, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from g36_algebra_core import M, MULT, MINV, gf_inv

FROB = {}


def frob_mat(mat, k):
    return tuple(tuple((lambda a: a ** 0)(0) or 0 for _ in row) for row in mat)


def gf_pow2(a, k):
    for _ in range(k):
        a = MULT[a][a]
    return a


def normalized_solutions(N):
    """N: 4x4 matrix. return number of normalized monomial (P,Q) with Q N P = N, d0=1."""
    cnt = 0
    sols = []
    perms = list(itertools.permutations(range(4)))
    for pi in perms:  # input: u'_c = d_c u_{pi(c)}
        for tau in perms:  # output: (N u)'_r = e_r (N u)_{tau(r)}
            # e_r = N[r][0] / (N[tau(r)][pi(0)] * d_0) with d_0 = 1
            den = N[tau[0]][pi[0]]
            if den == 0 or N[0][0] == 0:
                continue
            e0 = MULT[N[0][0]][gf_inv(den)]
            e = [0] * 4
            d = [0] * 4
            d[0] = 1
            ok = True
            for r in range(4):
                denr = N[tau[r]][pi[0]]
                if denr == 0:
                    ok = False
                    break
                e[r] = MULT[N[r][0]][gf_inv(denr)]
            if not ok:
                continue
            # row 0: e0 * N[tau[0]][pi[c]] * d_c = N[0][c] -> d_c
            for c in range(4):
                a = MULT[e[0]][N[tau[0]][pi[c]]]
                if a == 0:
                    ok = False
                    break
                d[c] = MULT[N[0][c]][gf_inv(a)]
            if not ok:
                continue
            for r in range(4):
                for c in range(4):
                    if MULT[MULT[e[r]][N[tau[r]][pi[c]]]][d[c]] != N[r][c]:
                        ok = False
                        break
                if not ok:
                    break
            if ok:
                cnt += 1
                sols.append({"perm_in": pi, "perm_out": tau, "d": d, "e": e})
    return cnt, sols


def equivalent_to_M(N):
    """Number of normalized monomial (P,Q) with Q N P = M (d0=1)."""
    cnt = 0
    perms = list(itertools.permutations(range(4)))
    Mx = [list(r) for r in M]
    for pi in perms:
        for tau in perms:
            if N[tau[0]][pi[0]] == 0:
                continue
            e = [0] * 4
            d = [0] * 4
            d[0] = 1
            ok = True
            for r in range(4):
                den = N[tau[r]][pi[0]]
                if den == 0:
                    ok = False
                    break
                e[r] = MULT[Mx[r][0]][gf_inv(den)]
            if not ok:
                continue
            for c in range(4):
                a = MULT[e[0]][N[tau[0]][pi[c]]]
                if a == 0:
                    ok = False
                    break
                d[c] = MULT[Mx[0][c]][gf_inv(a)]
            if not ok:
                continue
            if all(MULT[MULT[e[r]][N[tau[r]][pi[c]]]][d[c]] == Mx[r][c]
                   for r in range(4) for c in range(4)):
                cnt += 1
    return cnt


def main():
    cnt, sols = normalized_solutions([list(r) for r in M])
    perms_info = {}
    # structural summary: how many perms, scalar patterns
    from collections import Counter
    cperms = Counter((tuple(s["perm_in"]), tuple(s["perm_out"])) for s in sols)
    out = {"normalized_count": cnt, "group_order": cnt * 255,
           "normalized_solutions": sols,
           "distinct_perm_pairs": len(cperms)}
    # Frobenius: is M^{(2^k)} monomial equivalent to M?  (use entrywise Frobenius)
    frob = {}
    for k in range(1, 8):
        N = [[gf_pow2(M[r][c], k) for c in range(4)] for r in range(4)]
        cn = equivalent_to_M(N)
        frob[str(k)] = {"normalized_count": cn, "equivalent": cn > 0}
    out["frobenius_equivalence"] = frob
    print(json.dumps({k: v for k, v in out.items() if k != "normalized_solutions"}, indent=1))
    (HERE / "symmetry_group.json").write_text(json.dumps(out, indent=1))
    # summary of scalar action: fixed d0=1
    print("normalized count", cnt)


if __name__ == "__main__":
    main()
