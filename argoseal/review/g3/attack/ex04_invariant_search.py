#!/usr/bin/env python3
"""G3.2 attack work, exercise 4: which natural GF(2)-linear permutations pi
commute with P_T (the precondition of the Mennink-Neves/ChaCha invariant-
permutation distinguisher is an invariant pi with low rank(I+pi))?

For every candidate pi we test P_T(pi(x)) == pi(P_T(x)) on random x.  Only for
candidates that pass (plus a small reference set) do we pay for the exact
512x512 rank(I+pi).  A candidate that passes on random x is NOT yet proven
invariant; a candidate that fails on one x is strictly excluded.

Also tests conjugation: is pi_1 = g^-1 pi g, Lambda^-1 pi Lambda etc. an
invariant of P_T?  (covered in ex02 for lambda, here for general candidates)

This is a finite natural-family search, not a classification.
"""
from __future__ import annotations

import json
import random
import struct
import sys
import time

sys.path.insert(0, "review/g3/attack")
import attack_model as A  # noqa: E402

SEED = 0x47332D5354525543
OUT = {}
M = A.MUL


def bmap(table):
    return lambda x: bytes(table[b] for b in x)


def wrot(x, r):
    w = struct.unpack("<16I", x)
    w2 = [((v << r) | (v >> (32 - r))) & 0xFFFFFFFF for v in w]
    return struct.pack("<16I", *w2)


def main():
    t0 = time.time()
    rnd = random.Random(SEED)
    P = A.p_t
    g = A.c20c
    probes = [rnd.randbytes(64) for _ in range(3)]

    cands = []  # (name, fn, is_linear)

    def add(name, fn, lin=True):
        cands.append((name, fn, lin))

    add("Lambda", A.lam)
    add("Lambda^-1", A.lam_inv)
    perm_sig = [(5 * n + 17) % 64 for n in range(64)]
    inv_sig = [0] * 64
    for n in range(64):
        inv_sig[perm_sig[n]] = n
    add("sigma", lambda x: A.apply_byte_perm(x, bytes(perm_sig)))
    add("sigma^-1", lambda x: A.apply_byte_perm(x, bytes(inv_sig)))
    for dr in range(4):
        for dc in range(4):
            if (dr, dc) == (0, 0):
                continue
            perm = A.word_translation(dr, dc)
            add(f"T({dr},{dc})", lambda x, p=perm: A.apply_byte_perm(x, p))
    for c in range(2, 256):
        tab = bytes(M[c][b] for b in range(256))
        add(f"bytescalar*{c}", bmap(tab))
    # Frobenius x -> x^(2^k) on every byte
    for k in range(1, 8):
        tab = []
        for b in range(256):
            v = b
            for _ in range(k):
                v = M[v][v]
            tab.append(v)
        add(f"byteFrobenius^{k}", bmap(bytes(tab)))
    # rotate the bits of each byte
    for r in range(1, 8):
        tab = bytes((((b << r) | (b >> (8 - r))) & 0xFF) for b in range(256))
        add(f"bytebitrot{r}", bmap(tab))
    # rotate bits of each 32-bit word
    for r in range(1, 32):
        add(f"wordrot{r}", lambda x, r=r: wrot(x, r))
    # composites involving Lambda/sigma and word translations
    for dr in range(4):
        for dc in range(4):
            if (dr, dc) == (0, 0):
                continue
            perm = A.word_translation(dr, dc)
            T = lambda x, p=perm: A.apply_byte_perm(x, p)
            add(f"Lambda o T({dr},{dc})", lambda x, T=T: A.lam(T(x)))
            add(f"T({dr},{dc}) o Lambda", lambda x, T=T: T(A.lam(x)))
            add(f"T({dr},{dc}) o sigma", lambda x, T=T: T(A.apply_byte_perm(x, bytes(perm_sig))))
    for k, nm in ((0, "Lambda"), (1, "Lambda^-1")):
        L = A.lam if k == 0 else A.lam_inv
        add(f"sigma o {nm}", lambda x, L=L: A.apply_byte_perm(L(x), bytes(perm_sig)))
        add(f"{nm} o sigma", lambda x, L=L: L(A.apply_byte_perm(x, bytes(perm_sig))))

    # running test: P(L x) == L(P x) on probes
    hits, tested = [], 0
    for name, L, lin in cands:
        tested += 1
        ok = sum(1 for x in probes if P(L(x)) == L(P(x)))
        if ok == len(probes):
            hits.append({"name": name, "linear": lin, "passes": ok, "probes": len(probes)})
    OUT["P_T_commuting_candidates"] = {"tested": tested, "hits": hits}

    # rank(I + L) for the reference linear maps and any hit
    refs = [("Lambda", A.lam), ("Lambda^-1", A.lam_inv), ("sigma", cands[2][1]),
            ("T(0,2)", A.lam_word), ("bytescalar*2", bmap(bytes(M[2][b] for b in range(256))))]
    ranks = {}
    for name, L in refs:
        rows = A.linear_map_matrix(L)
        ranks[name] = A.rank_of([rows[i] ^ (1 << i) for i in range(512)])
    OUT["rank_I_plus_L_reference"] = ranks
    # rank for a hit (if it is linear and not the identity)
    for h in hits:
        if h["linear"] and h["name"] not in ("Lambda", "Lambda^-1", "sigma", "T(0,2)"):
            for name, L, lin in cands:
                if name == h["name"] and lin:
                    rows = A.linear_map_matrix(L)
                    h["rank_I_plus_L"] = A.rank_of([rows[i] ^ (1 << i) for i in range(512)])
                    break

    # conjugates of Lambda / sigma / T by g: could an invariant appear there?
    conj_hits = []
    for name, L in [("Lambda", A.lam), ("sigma", cands[2][1]), ("T(0,2)", A.lam_word)]:
        Lc = lambda x, L=L: g(L(A.c20c_inv(x)))
        ok = sum(1 for x in probes if P(Lc(x)) == Lc(P(x)))
        if ok == len(probes):
            conj_hits.append({"name": f"g {name} g^-1", "passes": ok})
    OUT["g_conjugated_commuting_candidates"] = conj_hits

    # sanity: raw C20 commutes with T(0,2) and not with Lambda
    OUT["sanity_C20"] = {
        "C20_commutes_T02": all(A.c20(A.lam_word(x)) == A.lam_word(A.c20(x)) for x in probes),
        "C20_commutes_Lambda": all(A.c20(A.lam(x)) == A.lam(A.c20(x)) for x in probes),
    }

    OUT["elapsed_s"] = round(time.time() - t0, 3)
    print(json.dumps(OUT, indent=1))


if __name__ == "__main__":
    main()
