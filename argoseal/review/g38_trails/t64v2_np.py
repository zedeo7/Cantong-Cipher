#!/usr/bin/env python3
"""G3.8 vectorised numpy model of T64-2 / TEM-512 rev.1 (EXPERIMENTAL).

Independent-of-Go, but NOT independent of the already-reviewed Python
reference: the GF(2^8) multiplication table is built with
review/t64lab/t64v2_ref.gf_mul, and the RC constants come from the same
SHAKE256 label.  The model is validated against docs/vectors-a2-t64.json
in selftest() below.

State layout: N inputs at once.  x is uint8 (N, 64) in SPEC byte order
(bit position 8*p + b, little-endian bits inside the byte, i.e. the same bit
numbering as int.from_bytes(..., 'little')).  Internally C20 words are
little-endian uint32 (N, 16).

Not constant-time; research code only.
"""
import hashlib
import json
import os
import sys

import numpy as np

HERE = os.path.dirname(os.path.abspath(__file__))
ARGOSEAL = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(ARGOSEAL, "review", "t64lab"))
import t64v2_ref as ref  # noqa: E402

M = [[2, 3, 1, 1], [1, 2, 3, 1], [1, 1, 2, 3], [3, 1, 1, 2]]
RC = hashlib.shake_256(b"ARGSEAL3/tensor64-v2/perm-const/v1\x00").digest(128)
RC0 = np.frombuffer(RC[:64], dtype=np.uint8).copy()
RC1 = np.frombuffer(RC[64:], dtype=np.uint8).copy()

# GF(2^8) multiplication table built from the reviewed reference.
_MUL = np.zeros((256, 256), dtype=np.uint8)
for _a in range(256):
    for _b in range(256):
        _MUL[_a, _b] = ref.gf_mul(_a, _b)

# index of the 4 bytes of each of the 16 lines for each tensor mode
MODE_IDX = []
for _mode in range(3):
    lines = []
    for _line in range(16):
        if _mode == 0:
            col = [16 * n + 4 * (_line >> 2) + (_line & 3) for n in range(4)]
        elif _mode == 1:
            col = [16 * (_line >> 2) + 4 * n + (_line & 3) for n in range(4)]
        else:
            col = [16 * (_line >> 2) + 4 * (_line & 3) + n for n in range(4)]
        lines.append(col)
    MODE_IDX.append(np.array(lines, dtype=np.int64))


def lambda_np(x):
    """x uint8 (N,64) -> Lambda_tensor(x) uint8 (N,64)."""
    out = np.asarray(x, dtype=np.uint8)
    for mode in range(3):
        vals = out[:, MODE_IDX[mode]]  # (N,16,4)
        y = np.zeros(vals.shape[:2] + (4,), dtype=np.uint8)
        for col in range(4):
            v = vals[:, :, col]
            for row in range(4):
                y[:, :, row] ^= _MUL[M[row][col], v]
        nxt = np.empty_like(out)
        nxt[:, MODE_IDX[mode]] = y
        out = nxt
    # sigma: out[..., sigma(n)] = in[..., n], sigma(n) = (5n+17) mod 64
    inv = (13 * (np.arange(64) - 17)) % 64
    return out[:, inv].copy()


def rotl(x, n):
    return ((x << np.uint32(n)) | (x >> np.uint32(32 - n))).astype(np.uint32)


def qr(a, b, c, d):
    a = (a + b).astype(np.uint32)
    d = rotl(d ^ a, 16)
    c = (c + d).astype(np.uint32)
    b = rotl(b ^ c, 12)
    a = (a + b).astype(np.uint32)
    d = rotl(d ^ a, 8)
    c = (c + d).astype(np.uint32)
    b = rotl(b ^ c, 7)
    return a, b, c, d


def c20_words(w, rounds=20):
    """w: (N,16) uint32; rounds = number of ChaCha rounds (even)."""
    w = np.array(w, dtype=np.uint32, copy=True)
    for _ in range(rounds // 2):
        for i in range(4):
            w[:, i], w[:, i + 4], w[:, i + 8], w[:, i + 12] = qr(
                w[:, i], w[:, i + 4], w[:, i + 8], w[:, i + 12])
        for i in range(4):
            a = i
            b = 4 + ((i + 1) & 3)
            c = 8 + ((i + 2) & 3)
            d = 12 + ((i + 3) & 3)
            w[:, a], w[:, b], w[:, c], w[:, d] = qr(w[:, a], w[:, b], w[:, c], w[:, d])
    return w


def bytes_to_words(x):
    return np.ascontiguousarray(x, dtype=np.uint8).view("<u4").astype(np.uint32)


def words_to_bytes(w):
    return np.ascontiguousarray(w, dtype="<u4").view(np.uint8)


def c20c_np(x, rounds=20):
    y = np.asarray(x, dtype=np.uint8) ^ RC0
    w = c20_words(bytes_to_words(y), rounds)
    return words_to_bytes(w) ^ RC1


def p_t_np(x, rounds=20):
    """P_T = C20c o Lambda o C20c.  rounds applies to both C20c calls."""
    return c20c_np(lambda_np(c20c_np(x, rounds)), rounds)


def selftest(path=None, verbose=True):
    """Validate against the frozen vectors; returns dict of checks."""
    path = path or os.path.join(ARGOSEAL, "docs", "vectors-a2-t64.json")
    doc = json.load(open(path, encoding="utf-8"))
    checks = {}
    names = []
    xs = []
    exp_pt = []
    exp_c20 = []
    exp_c20c = []
    for v in doc["public_permutation_vectors"]:
        xs.append(np.frombuffer(bytes.fromhex(v["input_hex"]), dtype=np.uint8))
        exp_c20.append(np.frombuffer(bytes.fromhex(v["c20_raw_output_hex"]), dtype=np.uint8))
        exp_c20c.append(np.frombuffer(bytes.fromhex(v["c20c_output_hex"]), dtype=np.uint8))
        exp_pt.append(np.frombuffer(bytes.fromhex(v["p_t_output_hex"]), dtype=np.uint8))
        names.append(v["name"])
    X = np.stack(xs)
    got_c20 = words_to_bytes(c20_words(bytes_to_words(X)))
    got_c20c = c20c_np(X)
    got_pt = p_t_np(X)
    for nm, a, b in (("c20", got_c20, np.stack(exp_c20)),
                     ("c20c", got_c20c, np.stack(exp_c20c)),
                     ("p_t", got_pt, np.stack(exp_pt))):
        checks[nm + "_vectors"] = bool(np.array_equal(a, b))
    # RC constants against reference
    checks["rc0_matches_ref"] = bytes(RC0.tobytes()) == ref.RC0
    checks["rc1_matches_ref"] = bytes(RC1.tobytes()) == ref.RC1
    # lambda on random inputs against pure-python reference
    rng = np.random.default_rng(20261226)
    Xr = rng.integers(0, 256, size=(64, 64), dtype=np.uint8)
    lr = lambda_np(Xr)
    ok = True
    for i in range(64):
        if lr[i].tobytes() != ref.lam(bytes(Xr[i].tobytes())):
            ok = False
            break
    checks["lambda_64_random_matches_ref"] = ok
    # inverse sanity via decrypt direction: C20c_inv(P_T(x)) then lambda_inv ...
    # (we only need forward; check that lambda_np is bijective on 3 random vectors
    # by comparing with reference inverse, not implemented here.)
    if verbose:
        print(json.dumps(checks, indent=2))
        for n, c in checks.items():
            print(("PASS " if c else "FAIL ") + n)
    return checks


if __name__ == "__main__":
    selftest()
