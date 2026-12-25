# -*- coding: utf-8 -*-
"""Exact count of GF(2)-linear Lambda-invariant subspaces.

G3.2 proved that the GF(256)-linear invariant subspaces are exactly the 65 V_k.
The full GF(2) lattice is different: V ~= R^8, R=F2[eps]/(eps^64), and invariant
F2-subspaces are exactly the R-submodules of R^8.  Their number is given by the
Birkhoff/Hall polynomial formula (the same formula also counts subgroups of
(Z/2^64)^8; this is a known equinumerosity, not an isomorphism of modules):

  alpha_lambda(mu;p) = prod_i p^{mu'_{i+1} (lambda'_i - mu'_i)}
                          * [lambda'_i - mu'_{i+1} choose mu'_i - mu'_{i+1}]_p

For lambda=(64^8), lambda'_i=8 for i=1..64.  The sum over all mu is evaluated by
DP over the non-increasing sequence mu'_1>=...>=mu'_64>=0 (mu'_{65}=0).
The formula was checked against direct RREF enumeration for (m,r)=(3,2)
(37 submodules) and (1,n) for n<=4.

Only writes lambda_invariant_subspace_count_results.json.
"""
import json, time
from pathlib import Path

HERE = Path(__file__).resolve().parent


def gaussian(n, k, q=2):
    if k < 0 or k > n:
        return 0
    num = 1
    den = 1
    for i in range(k):
        num *= q ** (n - i) - 1
        den *= q ** (k - i) - 1
    return num // den


def count_subgroups(m, r, q=2):
    """Number of subgroups of (Z/p^m)^r; invariant F2-subspaces of R^r."""
    # F(i, c) for columns i..m, with mu'_i=c; F(m+1,0)=1.
    nxt = {0: 1}
    for i in range(m, 0, -1):
        cur = {}
        for c in range(r + 1):
            tot = 0
            for d in range(c + 1):            # d = mu'_{i+1}
                if d not in nxt:
                    continue
                tot += (q ** (d * (r - c))) * gaussian(r - d, c - d, q) * nxt[d]
            if tot:
                cur[c] = tot
        nxt = cur
    return sum(nxt.values())


def brute_span_count(n):
    """Naive count of F2-subspaces of F2^n (sanity check for m=1,r=n)."""
    # enumerate reduced row-echelon bases
    from itertools import combinations
    cnt = 1  # zero
    # every k-dim subspace has a unique RREF k x n matrix
    for k in range(1, n + 1):
        # pivot columns
        for piv in combinations(range(n), k):
            # free entries: for each row i, columns > piv[i] that are not pivots
            slots = []
            for i, p in enumerate(piv):
                for col in range(p + 1, n):
                    if col not in piv:
                        slots.append((i, col))
            for mask in range(1 << len(slots)):
                cnt += 1
    return cnt


def brute_submodule_count(m, r):
    """Direct count: all F2-subspaces of F2^(mr) stable under the Jordan nilpotent."""
    from itertools import combinations, product
    n = m * r

    def Nop(x):
        y = 0
        for a in range(r):
            for j in range(m):
                if (x >> (a * m + j)) & 1 and j + 1 < m:
                    y ^= 1 << (a * m + j + 1)
        return y

    ss = []
    for k in range(n + 1):
        for piv in combinations(range(n), k):
            slots = []
            for i, p in enumerate(piv):
                for col in range(p + 1, n):
                    if col not in piv:
                        slots.append((i, col))
            for bits in product([0, 1], repeat=len(slots)):
                rows = [1 << p for p in piv]
                for b, (i, col) in zip(bits, slots):
                    rows[i] |= b << col
                els = {0}
                for rvec in rows:
                    els |= {e ^ rvec for e in list(els)}
                ss.append(els)
    return sum(1 for s in ss if all(Nop(x) in s for x in s))


def main():
    t0 = time.time()
    out = {}
    # sanity: for m=1, r=n the formula must equal the number of subspaces of F2^n
    out["sanity_m1"] = {}
    for n in range(1, 5):
        out["sanity_m1"][str(n)] = {"formula": count_subgroups(1, n),
                                     "brute": brute_span_count(n),
                                     "match": count_subgroups(1, n) == brute_span_count(n)}
    out["sanity_m2_r1"] = {"formula": count_subgroups(2, 1), "expected": 3}
    out["sanity_m3_r2"] = {"formula": count_subgroups(3, 2),
                           "brute_RREF_submodules": brute_submodule_count(3, 2),
                           "match": count_subgroups(3, 2) == brute_submodule_count(3, 2)}

    # number of subspaces of Fix(Lambda): sum_k [8 choose k]_2
    fix_count = sum(gaussian(8, k) for k in range(9))
    out["subspaces_of_FixLambda"] = fix_count

    out["lambda_GF2_invariant_subspace_count"] = count_subgroups(64, 8)
    out["digits"] = len(str(out["lambda_GF2_invariant_subspace_count"]))
    out["comment"] = ("exact number of R-submodules of R^8 (R=F2[eps]/eps^64); "
                      "Birkhoff/Hall formula + DP; equals the number of subgroups of "
                      "(Z/2^64)^8 by the standard equinumerosity; formula checked against "
                      "direct RREF enumeration for small m,r")
    out["runtime_seconds"] = time.time() - t0
    p = HERE / "lambda_invariant_subspace_count_results.json"
    p.write_text(json.dumps(out, ensure_ascii=False, indent=1), encoding="utf-8")
    print(json.dumps({k: (v if k != "lambda_GF2_invariant_subspace_count"
                          else str(v)[:80] + "..." + str(v)[-80:]) for k, v in out.items()},
                     ensure_ascii=False, indent=1))
    print("digits:", out["digits"])
    print("wrote", p)


if __name__ == "__main__":
    main()
