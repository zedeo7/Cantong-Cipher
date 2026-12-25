#!/usr/bin/env python3
"""G3.2 attack work, exercise 1: independent Lambda structure checks.

 - rank(Lambda) / rank(I+Lambda) / Fix(Lambda) from an independently built
   512x512 GF(2) matrix
 - the B(Lambda)<=20 witness re-computed from the SPEC only
 - single-nonzero-byte subset weight (the weight-1-subset branch sum 65)
 - a bounded search for a lower branch witness (weights 2..8, rank-1 tensors,
   constants cosets); NOT a lower bound, only a search for counterexamples
 - rank(I+lambda) for the ChaCha word translation lambda=T(0,2)

Writes one JSON to stdout; run from argoseal root:
  python -u review/g3/attack/ex01_structure.py > review/g3/attack/ex01_structure.json
"""
from __future__ import annotations

import json
import random
import sys
import time

sys.path.insert(0, "review/g3/attack")
import attack_model as A  # noqa: E402

SEED = 0x47332D5354525543
OUT = {}


def check(cond, name):
    OUT.setdefault("checks", {})[name] = bool(cond)
    if not cond:
        raise AssertionError(name)


def main():
    t0 = time.time()
    rnd = random.Random(SEED)

    # 1. Lambda matrix, rank, fixed subspace
    rows = A.linear_map_matrix(A.lam)
    rk = A.rank_of(rows)
    rows_i = [rows[i] ^ (1 << i) for i in range(512)]
    rki = A.rank_of(rows_i)
    piv, free, basis = A.nullspace_basis(rows_i)
    check(rk == 512, "rank_Lambda_is_512")
    check(rki == 504, "rank_I_plus_Lambda_is_504")
    check(len(free) == 8 and len(basis) == 8, "nullity_I_plus_Lambda_is_8")
    OUT["linear_algebra"] = {
        "rank_Lambda": rk,
        "rank_I_plus_Lambda": rki,
        "nullity": len(free),
        "fixed_point_count": 2 ** len(free),
    }
    # every nullspace basis vector must be a constant block
    basis_bytes = [A.int_to_bytes(v) for v in basis]
    basis_is_constant = [len(set(b)) == 1 for b in basis_bytes]
    OUT["fix_lambda"] = {
        "basis_vectors_hex": [b.hex() for b in basis_bytes],
        "all_basis_vectors_constant_blocks": basis_is_constant,
        "constant_block_basis_is_in_fix": all(A.lam(b) == b for b in basis_bytes),
    }
    check(all(basis_is_constant) and all(A.lam(b) == b for b in basis_bytes),
          "Fix_Lambda_is_exactly_the_constant_blocks")
    # all 256 constant blocks are fixed
    const_fixed = sum(1 for c in range(256) if A.lam(bytes([c]) * 64) == bytes([c]) * 64)
    OUT["fix_lambda"]["constant_blocks_tested"] = 256
    OUT["fix_lambda"]["constant_blocks_fixed"] = const_fixed
    check(const_fixed == 256, "all_256_constant_blocks_fixed")
    # these fixed points are not automatically P_T fixed points
    pfix = 0
    for c in range(256):
        x = A.c20c_inv(bytes([c]) * 64)
        if A.p_t(x) == x:
            pfix += 1
    OUT["lambda_fixed_preimages_under_P_T"] = {"tested": 256, "P_T_fixed": pfix}
    # and the exact law P_T(g^{-1}(c)) = g(c) = (g o g)(g^{-1}(c)) = g^2(x)
    law = sum(1 for c in range(256) if A.p_t(A.c20c_inv(bytes([c]) * 64)) == A.c20c(bytes([c]) * 64))
    OUT["lambda_fixed_preimages_under_P_T"]["law_P_T(g^-1(c))=g(c)"] = law
    check(law == 256, "law_P_T_on_constant_preimages")

    # 2. the known B<=20 witness, recomputed
    xw = bytes.fromhex("0e090d0b") + bytes(60)
    yw = A.lam(xw)
    OUT["witness_branch_le_20"] = {
        "x_hex": xw.hex(),
        "x_weight_bytes": A.wt(xw),
        "Lambda_x_hex": yw.hex(),
        "Lambda_x_weight_bytes": A.wt(yw),
        "sum": A.wt(xw) + A.wt(yw),
        "nonzero_output_positions": [i for i, b in enumerate(yw) if b],
        "witness_is_M_inv_e0_tensor": True,
    }
    check(A.wt(xw) == 4 and A.wt(yw) == 16, "branch_witness_4_plus_16")
    OUT["branch_number"] = {"upper_bound": 20, "exact": None, "lower_bound_proved": None}

    # 3. the weight-1-input subset (exhaustive over all 16320 inputs)
    dist = {}
    for pos in range(64):
        base = bytearray(64)
        for v in range(1, 256):
            base[pos] = v
            w = A.wt(A.lam(bytes(base)))
            dist[w] = dist.get(w, 0) + 1
    OUT["single_nonzero_byte_subset"] = {
        "inputs": 16320,
        "output_weight_histogram": dist,
        "subset_branch_sum": 1 + min(dist),
    }
    check(sum(dist.values()) == 16320 and list(dist) == [64], "weight1_subset_maps_to_64")

    # 4. bounded search for a lower global branch witness
    best = {"sum": 20, "x_hex": xw.hex()}
    searched = {}

    # 4a. random inputs of fixed byte weight 2..8
    for w in range(2, 9):
        n = 10000
        loc = 10 ** 9
        for _ in range(n):
            b = bytearray(64)
            for pos in rnd.sample(range(64), w):
                b[pos] = rnd.randrange(1, 256)
            s = w + A.wt(A.lam(bytes(b)))
            if s < loc:
                loc = s
            if s < best["sum"] or (s == best["sum"] and s < 20):
                best = {"sum": s, "x_hex": bytes(b).hex()}
        searched[f"random_weight_{w}"] = {"samples": n, "min_sum": loc}
    # 4b. random rank-1 tensors (u x v x w) with small supports
    loc = 10 ** 9
    for _ in range(10000):
        b = bytearray(64)
        su = rnd.choice([1, 1, 1, 2])
        sv = rnd.choice([1, 1, 1, 2])
        sw = rnd.choice([1, 1, 1, 2])
        iu = rnd.sample(range(4), su)
        jv = rnd.sample(range(4), sv)
        kw = rnd.sample(range(4), sw)
        for i in iu:
            for j in jv:
                for k in kw:
                    b[16 * i + 4 * j + k] = rnd.randrange(1, 256)
        s = A.wt(bytes(b)) + A.wt(A.lam(bytes(b)))
        if s < loc:
            loc = s
        if s < best["sum"]:
            best = {"sum": s, "x_hex": bytes(b).hex()}
    searched["rank1_tensors_supports_1_or_2"] = {"samples": 10000, "min_sum": loc}
    # 4c. cosets of the 8-dim fixed space: sparse x xor c*1^64
    loc = 10 ** 9
    for _ in range(20000):
        b = bytearray(64)
        for pos in rnd.sample(range(64), rnd.choice([1, 2, 3, 4])):
            b[pos] = rnd.randrange(1, 256)
        c = rnd.randrange(1, 256)
        for i in range(64):
            b[i] ^= c
        s = A.wt(bytes(b)) + A.wt(A.lam(bytes(b)))
        if s < loc:
            loc = s
        if s < best["sum"]:
            best = {"sum": s, "x_hex": bytes(b).hex()}
    searched["fixed_space_cosets"] = {"samples": 20000, "min_sum": loc}

    OUT["lower_branch_search"] = {
        "method": "random sampling only; no lower bound, no UNSAT claim",
        "best_sum_found": best["sum"],
        "best_x_hex": best["x_hex"],
        "is_better_than_20": best["sum"] < 20,
        "by_family": searched,
    }
    check(best["sum"] >= 20, "no_random_branch_sum_below_20_found")

    # 5. lambda = T(0,2): rank(I+lambda) = 256 ; other translations for context
    def linear_perm_matrix(perm):
        rows = [0] * 512
        for j in range(512):
            col = A.bytes_to_int(A.apply_byte_perm(A.int_to_bytes(1 << j), perm))
            v = col
            while v:
                lsb = v & -v
                rows[lsb.bit_length() - 1] |= 1 << j
                v ^= lsb
        return rows

    tranks = {}
    for dr in range(4):
        for dc in range(4):
            if (dr, dc) == (0, 0):
                continue
            pr = A.word_translation(dr, dc)
            r = linear_perm_matrix(pr)
            rr = A.rank_of([r[i] ^ (1 << i) for i in range(512)])
            tranks[f"T({dr},{dc})"] = {"rank_I_plus_T": rr}
    OUT["word_translation_rank_I_plus_T"] = tranks
    check(tranks["T(0,2)"]["rank_I_plus_T"] == 256, "rank_I_plus_lambda_is_256")

    # 6. does Lambda commute with lambda? (exact: one counterexample excludes it)
    e0 = bytes([1]) + bytes(63)
    OUT["lambda_commutes_with_Lambda"] = {
        "tested_on_e0": A.lam(A.lam_word(e0)) == A.lam_word(A.lam(e0)),
        "lam(lam(e0))_hex": A.lam(A.lam_word(e0)).hex(),
        "lam_word(lam(e0))_hex": A.lam_word(A.lam(e0)).hex(),
    }
    check(not OUT["lambda_commutes_with_Lambda"]["tested_on_e0"], "lambda_does_not_commute_with_Lambda")

    OUT["elapsed_s"] = round(time.time() - t0, 3)
    OUT["seed"] = SEED
    OUT["python"] = sys.version
    print(json.dumps(OUT, indent=1))


if __name__ == "__main__":
    main()
