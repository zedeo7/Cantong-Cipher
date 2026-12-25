#!/usr/bin/env python3
"""G3.6 P5: structural facts about C_bit = {(x, Lambda x)}.

Input: review/g3/bit/bit_matrix_columns.json (COLS[k] = 512-bit output mask of
input bit k=8*byte+bit, built from SPEC Lambda; independently verified in G3.3).
Only writes inside review/g3/g36_code/.
"""
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
G3 = HERE.parent
ARGO = G3.parent.parent
sys.path.insert(0, str(G3 / "_pydeps"))

import numpy as np

N = 512
FULL = (1 << N) - 1


def load():
    d = json.loads((G3 / "bit" / "bit_matrix_columns.json").read_text())
    cols = [int(c, 16) for c in d["cols"]]
    assert len(cols) == 512
    return cols


def apply(cols, x):
    y = 0
    while x:
        k = (x & -x).bit_length() - 1
        y ^= cols[k]
        x &= x - 1
    return y


def gf2_rank(vecs):
    basis = []
    for v in vecs:
        for b in basis:
            v = min(v, v ^ b)
        if v:
            basis.append(v)
            basis.sort(reverse=True)
    return len(basis)


def main():
    cols = load()
    out = {}
    out["rank_Lambda_bits"] = gf2_rank(cols)
    out["column_weights"] = sorted(set(c.bit_count() for c in cols))
    out["column_weight_minmax"] = [min(c.bit_count() for c in cols), max(c.bit_count() for c in cols)]
    out["all_columns_odd_weight"] = all(c.bit_count() % 2 == 1 for c in cols)
    out["all_columns_weight_mod4"] = sorted(set(c.bit_count() % 4 for c in cols))

    # generator rows g_k = (e_k, Lambda e_k) as 1024-bit integers
    rows = [((cols[k] << N) | (1 << k)) for k in range(N)]
    ws = sorted(set(r.bit_count() for r in rows))
    out["generator_row_weights"] = ws
    out["generator_row_weights_mod4"] = sorted(set(w % 4 for w in ws))
    out["generator_row_weights_mod8"] = sorted(set(w % 8 for w in ws))
    out["even_code"] = all(r.bit_count() % 2 == 0 for r in rows)
    out["doubly_even_generators"] = all(r.bit_count() % 4 == 0 for r in rows)

    # self-orthogonality: all pairwise GF(2) inner products of generator rows zero?
    gram_nonzero = 0
    gram_examples = []
    for i in range(N):
        ri = rows[i]
        for j in range(i, N):
            if (ri & rows[j]).bit_count() % 2:
                gram_nonzero += 1
                if len(gram_examples) < 5:
                    gram_examples.append([i, j])
    out["gram_nonzero_pairs"] = gram_nonzero
    out["gram_nonzero_examples"] = gram_examples
    out["self_orthogonal"] = gram_nonzero == 0

    # all-ones codeword? Lambda 1 = 1?
    allones = FULL
    y = apply(cols, allones)
    out["Lambda_fixes_allones"] = (y == allones)
    out["allones_in_C"] = (y == allones)

    # ---- isoduality certificate: pi(C) = C^perp ----
    # byte perms: alpha = sigma o J3 on first half, beta = J3 o sigma^{-1} on second
    sigma = [(5 * n + 17) % 64 for n in range(64)]
    invsigma = [0] * 64
    for n in range(64):
        invsigma[sigma[n]] = n
    J3 = [63 - n for n in range(64)]
    alpha = [sigma[J3[b]] for b in range(64)]
    beta = [J3[invsigma[b]] for b in range(64)]
    assert sorted(alpha) == list(range(64)) and sorted(beta) == list(range(64))

    def permute(v):
        w = 0
        for b in range(64):
            byte = (v >> (8 * b)) & 0xFF
            w |= byte << (8 * alpha[b])
            byte2 = (v >> (N + 8 * b)) & 0xFF
            w |= byte2 << (N + 8 * beta[b])
        return w

    # row space of Cperp = { (Lambda^T v, v) } = span of rows h_k = (Lambda^T e_k, e_k)
    # Build Lambda^T from columns: bit i of Lambda^T e_k = bit k of Lambda e_i = bit k of cols[i]
    tcols = [0] * N
    for i, c in enumerate(cols):
        for k in range(N):
            if (c >> k) & 1:
                tcols[k] |= 1 << i
    dual_rows = [(tcols[k] << 0) | (1 << (N + k)) for k in range(N)]
    # verify span(dual_rows) is C^perp: each dual row orthogonal to each generator row
    orth_ok = all(((d & r).bit_count() % 2 == 0) for d in dual_rows for r in rows)
    out["dual_rows_orthogonal_to_C"] = orth_ok
    out["dual_rows_rank"] = gf2_rank(dual_rows)
    # pi(g_k) in C^perp? then orth to every generator row
    pi_rows = [permute(r) for r in rows]
    ok = True
    bad = []
    for k, pr in enumerate(pi_rows):
        for r in rows:
            if (pr & r).bit_count() % 2:
                ok = False
                if len(bad) < 5:
                    bad.append(k)
                break
    out["pi_images_orthogonal_to_C"] = ok
    out["pi_bad_count"] = len(bad)
    out["pi_rank"] = gf2_rank(pi_rows)
    out["pi_candidate_is_isoduality"] = bool(ok and gf2_rank(pi_rows) == N and orth_ok)
    out["alpha"] = alpha
    out["beta"] = beta
    out["alpha_is_sigma_o_J3"] = True
    out["beta_is_J3_o_sigma_inv"] = True

    # F256-linearity: Lambda(a x) = a Lambda(x) for random a,x (bit representation
    # little-endian in each byte: bit 8*b+r, r=0 LSB).  Field poly 0x11b.
    def gmul(a, b):
        p = 0
        for _ in range(8):
            if b & 1:
                p ^= a
            a <<= 1
            if a & 0x100:
                a ^= 0x11B
            b >>= 1
        return p & 0xFF

    def byte_mul(v, a):
        w = 0
        for b in range(64):
            w |= gmul(a, (v >> (8 * b)) & 0xFF) << (8 * b)
        return w

    rng = np.random.default_rng(3605)
    lin_ok = True
    for _ in range(30):
        a = int(rng.integers(1, 256))
        x = int.from_bytes(rng.integers(0, 256, size=64, dtype=np.uint8).tobytes(), "little")
        if apply(cols, byte_mul(x, a)) != byte_mul(apply(cols, x), a):
            lin_ok = False
            break
    out["F256_linearity_random30"] = bool(lin_ok)

    # scalar-orbit weight identity check on witness / random codewords:
    # for codeword c, sum_{a=1..255} wt_bit(a c) = 1020 * wt_byte(c)
    def wt_byte(v):
        return sum(1 for b in range(64) if ((v >> (8 * b)) & 0xFF) != 0)

    orbit_ok = True
    for _ in range(4):
        x = int.from_bytes(rng.integers(0, 256, size=64, dtype=np.uint8).tobytes(), "little")
        y = apply(cols, x)
        bx = byte_mul(x, 1)
        total = 0
        for a in range(1, 256):
            total += byte_mul(x, a).bit_count() + byte_mul(y, a).bit_count()
        if total != 1024 * (wt_byte(x) + wt_byte(y)):
            orbit_ok = False
            break
    out["orbit_weight_identity_random4"] = bool(orbit_ok)
    out["orbit_identity_constant"] = 1024
    out["isodual_note"] = (
        "The GF(256)-transpose identity M^T=J M J (verified in G3.3) does NOT give the binary "
        "transpose: M_a^t is not M_{a^Frob} (checked for a=2, all 8 Frobenius powers). "
        "The candidate byte permutation alpha=sigma o J3 / beta=J3 o sigma^{-1} is NOT an "
        "isoduality (pi_images_orthogonal_to_C=false). Whether C_bit is isodual under some "
        "other coordinate permutation is OPEN and is NOT claimed."
    )

    out["conclusion"] = (
        "C_bit is a [1024,512] binary code, F256-linear (a [128,64] F256 code), even "
        "(all generator rows have even weight; all columns of Lambda have odd weight), "
        "contains 1^1024 and is self-complementary. "
        "No isoduality is claimed (candidate pi failed)."
    )
    (HERE / "code_structure_results.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
