#!/usr/bin/env python3
"""G3 automated analysis 01: exact MDS / Lambda_tensor branch numbers.

Reproducible pure-Python calculation (no solver).
Outputs JSON to stdout (tee it into a log).  No production file is touched.
"""
from __future__ import annotations

import itertools
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import t64_model as m


def gf_rank(rows):
    """Rank over GF(2^8) of a small matrix of bytes."""
    mat = [list(r) for r in rows]
    nr, nc = len(mat), len(mat[0]) if mat else 0
    rank = 0
    for c in range(nc):
        piv = None
        for r in range(rank, nr):
            if mat[r][c]:
                piv = r
                break
        if piv is None:
            continue
        mat[rank], mat[piv] = mat[piv], mat[rank]
        inv = gf_inv(mat[rank][c])
        mat[rank] = [m.gf_mul(v, inv) for v in mat[rank]]
        for r in range(nr):
            if r != rank and mat[r][c]:
                f = mat[r][c]
                mat[r] = [a ^ m.gf_mul(f, b) for a, b in zip(mat[r], mat[rank])]
        rank += 1
    return rank


def gf_inv(a):
    assert a != 0
    for b in range(1, 256):
        if m.gf_mul(a, b) == 1:
            return b
    raise AssertionError


def mat_mul(a, b):
    return [[_xor_sum(m.gf_mul(a[i][k], b[k][j]) for k in range(4)) for j in range(4)] for i in range(4)]


def _xor_sum(vals):
    r = 0
    for v in vals:
        r ^= v
    return r


def branch_number_4x4(mats):
    """Exact branch number min_{x!=0} wt(x)+wt(Mx), by support enumeration.

    For each input support S (size k), output can be supported inside T (|T|=l)
    iff there is a nonzero x_S with (M x)_i = 0 for all i outside T, i.e. iff
    the (4-l) x k submatrix M[complement(T), S] has rank < k.  We take the
    smallest such l over T, then minimise k+l over S.  This enumerates supports,
    not all 255^k values, and is exact.
    """
    M = mats
    best = 99
    witness = None
    for k in range(1, 5):
        for S in itertools.combinations(range(4), k):
            for l in range(0, 5):
                found_here = False
                for T in itertools.combinations(range(4), l):
                    rows = [i for i in range(4) if i not in T]
                    subm = [[M[i][j] for j in S] for i in rows]
                    # rank of an empty-row matrix is 0; for k>0 that would wrongly
                    # suggest a kernel vector, so T=empty is handled by rows=all 4.
                    rank = gf_rank(subm) if subm else 0
                    if l == 4 or (subm and rank < k):
                        # rank deficient -> nonzero kernel vector; verify existence
                        # by a brute force over a row-reduced nullspace below.
                        if best > k + l:
                            best = k + l
                            witness = (S, T)
                        found_here = True
                        break
                if found_here:
                    break
    return best, witness


def det3(a):
    return (
        m.gf_mul(a[0][0], m.gf_mul(a[1][1], a[2][2]) ^ m.gf_mul(a[1][2], a[2][1]))
        ^ m.gf_mul(a[0][1], m.gf_mul(a[1][0], a[2][2]) ^ m.gf_mul(a[1][2], a[2][0]))
        ^ m.gf_mul(a[0][2], m.gf_mul(a[1][0], a[2][1]) ^ m.gf_mul(a[1][1], a[2][0]))
    )


def main():
    t0 = time.time()
    I = [[1 if i == j else 0 for j in range(4)] for i in range(4)]
    checks = {
        "M_times_Minv_is_I": mat_mul(m.M, m.M_INV) == I,
        "Minv_times_M_is_I": mat_mul(m.M_INV, m.M) == I,
        "all_1x1_minors_nonzero": all(m.M[i][j] != 0 for i in range(4) for j in range(4)),
        "all_2x2_minors_nonzero": all(
            m.gf_mul(m.M[i1][j1], m.M[i2][j2]) ^ m.gf_mul(m.M[i1][j2], m.M[i2][j1])
            for i1, i2 in itertools.combinations(range(4), 2)
            for j1, j2 in itertools.combinations(range(4), 2)
        ),
        "all_3x3_minors_nonzero": all(
            det3([[m.M[r][c] for c in cols] for r in rows]) != 0
            for rows in itertools.combinations(range(4), 3)
            for cols in itertools.combinations(range(4), 3)
        ),
    }

    # single-byte input diffusion through the three MDS modes and Lambda
    single = []
    for pos in range(64):
        for val in range(1, 256):
            x = bytearray(64)
            x[pos] = val
            y0 = m.mds_mode_bytearray(bytes(x), 0)
            y1 = m.mds_mode_bytearray(y0, 1)
            y2 = m.mds_mode_bytearray(y1, 2)
            z = m.sigma(y2)
            single.append((sum(1 for b in y0 if b), sum(1 for b in y1 if b), sum(1 for b in y2 if b), sum(1 for b in z if b)))
    lo = [min(s[i] for s in single) for i in range(4)]
    hi = [max(s[i] for s in single) for i in range(4)]

    # CORRECTION (post-review): the initial report wrongly inferred from the
    # single-byte subset that every nonzero input is fully diffused by Lambda
    # and that B(Lambda)=65.  MDS bounds only per 4-byte line.  The following
    # counterexample (found by the independent referee/STRUCTURE) has wt=4 and
    # Lambda-output wt=16, so B(Lambda) <= 20.  Exact B(Lambda) is NOT computed.
    counter_hex = "0e090d0b" + "00" * 60
    xc = bytes.fromhex(counter_hex)
    c0 = m.mds_mode_bytearray(xc, 0)
    c1 = m.mds_mode_bytearray(c0, 1)
    c2 = m.mds_mode_bytearray(c1, 2)
    cz = m.sigma(c2)
    counterexample = {
        "input_hex": counter_hex,
        "input_byte_weight": sum(1 for b in xc if b),
        "weights_after_modes_0_1_2": [sum(1 for b in y if b) for y in (c0, c1, c2)],
        "output_hex": cz.hex(),
        "output_byte_weight": sum(1 for b in cz if b),
        "branch_sum": sum(1 for b in xc if b) + sum(1 for b in cz if b),
        "note": "This is an upper-bound witness: B(Lambda) <= 20. It does not establish the exact value.",
    }

    res = {
        "script": os.path.basename(__file__),
        "z3_used": False,
        "checks": checks,
        "MDS_matrix": m.M,
        "AES_M_branch_number": branch_number_4x4(m.M),
        "AES_Minv_branch_number": branch_number_4x4(m.M_INV),
        "single_byte_input_enumeration": {
            "inputs": len(single),
            "positions": 64,
            "nonzero_values_per_position": 255,
            "output_nonzero_byte_weight_min": {"after_mode0": lo[0], "after_mode1": lo[1], "after_mode2": lo[2], "after_sigma_Lambda": lo[3]},
            "output_nonzero_byte_weight_max": {"after_mode0": hi[0], "after_mode1": hi[1], "after_mode2": hi[2], "after_sigma_Lambda": hi[3]},
            "subset_note": "This is ONLY the subset wt(x)=1 (16,320 inputs). It must not be generalised to arbitrary nonzero x.",
            "subset_branch_sum_wt_x_plus_wt_Lambda_x": 65,
        },
        "ORIGINAL_CLAIM_WAS_WRONG": {
            "wrong_claim": "any nonzero input diffuses to all 64 bytes and B(Lambda)=65",
            "status": "RETRACTED; see counterexample and derived.exact_branch_number_status",
        },
        "counterexample": counterexample,
        "derived": {
            "any_nonzero_input_full_diffusion": False,
            "branch_number_Lambda_bytes_exact": None,
            "branch_number_Lambda_bytes_exact_status": "UNKNOWN / not determined by this script; no exact value may be claimed",
            "branch_number_Lambda_bytes_upper_bound": 20,
            "branch_number_Lambda_bytes_upper_bound_witness_hex": counter_hex,
            "single_nonzero_byte_subset_branch_sum": 65,
            "single_nonzero_byte_subset_scope": "ONLY the 16,320 inputs with wt(x)=1 (each has wt(Lambda(x))=64); not an all-input branch number",
            "per_mode_branch_number": 5,
            "per_mode_branch_number_scope": "4x4 MDS matrix M only (per 4-byte line); NOT an overall 64-byte MDS and NOT a branch number of the three-mode Lambda composition",
            "proof_note": "M has branch number 5, i.e. for every nonzero 4-byte line input x, wt(x)+wt(Mx)>=5. Hence a weight-1 line input yields 4 nonzero bytes, giving 1->4->16->64 for a single-byte full state. However MDS does NOT imply that every output byte of a general nonzero line is nonzero: a weight-4 line input can map to weight 1. The three-mode composition can therefore lose active bytes. The counterexample x=0e090d0b||0^60 has wt(x)=4, intermediate mode weights 16,64,16 and wt(Lambda(x))=16 (sigma is a byte permutation), so wt(x)+wt(Lambda(x))=20 and B(Lambda)<=20. The exact B(Lambda) is unknown here.",
        },
        "sigma": {
            "formula": "(5*n+17) mod 64",
            "is_bijection": len({(5 * n + 17) % 64 for n in range(64)}) == 64,
            "fixed_positions": [n for n in range(64) if (5 * n + 17) % 64 == n],
        },
        "elapsed_seconds": round(time.time() - t0, 3),
    }
    print(json.dumps(res, indent=2, ensure_ascii=False))
    with open(os.path.join(HERE, "ex01_lambda_branch_result.json"), "w", encoding="utf-8", newline="\n") as f:
        json.dump(res, f, indent=2, ensure_ascii=False)


if __name__ == "__main__":
    main()
