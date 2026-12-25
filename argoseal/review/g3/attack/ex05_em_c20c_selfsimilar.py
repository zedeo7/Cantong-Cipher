#!/usr/bin/env python3
"""G3.2 attack work, exercise 5: what the C20c two-sided affine covariance does
to EM *if the inner permutation were C20c* (the public g), and why this does not
transfer to P_T = g Lambda g.

For E_K(x) = g(x xor K1) xor K2, with g(lambda x xor d)=lambda g(x) xor e,
set delta = lambda K1 xor K1 xor d and eps = e xor K2 xor lambda K2.  Then
E_K(lambda x xor delta) = lambda E_K(x) xor eps  for every x.

This is an exact identity (verified numerically here) with delta depending on
the secret K1.  It is a self-similarity / related-key style relation, NOT a
completed distinguishing attack: finding delta without K1 is not solved here.
P_T does not have the covariance (ex02), so the identity does not apply to
T64-2.  We record this to avoid claiming that two-sided covariance is benign.

JSON to stdout.
"""
from __future__ import annotations

import json
import random
import sys
import time

sys.path.insert(0, "review/g3/attack")
import attack_model as A  # noqa: E402

SEED = 0x47332D5354525543


def main():
    rnd = random.Random(SEED)
    d = A.bxor(A.RC0, A.lam_word(A.RC0))
    e = A.bxor(A.RC1, A.lam_word(A.RC1))
    nkeys = 10
    nprobe = 8
    ok = 0
    total = 0
    for _ in range(nkeys):
        k1, k2 = rnd.randbytes(64), rnd.randbytes(64)
        delta = A.bxor(A.bxor(A.lam_word(k1), k1), d)
        eps = A.bxor(A.bxor(e, k2), A.lam_word(k2))
        for _ in range(nprobe):
            x = rnd.randbytes(64)
            ek = lambda z: A.bxor(A.c20c(A.bxor(z, k1)), k2)
            total += 1
            if ek(A.bxor(A.lam_word(x), delta)) == A.bxor(A.lam_word(ek(x)), eps):
                ok += 1
    out = {
        "identity": "E_K(lambda x xor delta) = lambda E_K(x) xor eps",
        "delta": "lambda(K1) xor K1 xor d",
        "eps": "e xor K2 xor lambda(K2)",
        "keys": nkeys, "probes": total, "passes": ok,
        "all_pass": ok == total,
        "scope": "EM with inner g=C20c only; NOT P_T; no attack claimed",
        "d_hex": d.hex(), "e_hex": e.hex(),
    }
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
