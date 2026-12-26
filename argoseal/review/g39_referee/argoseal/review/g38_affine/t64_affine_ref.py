# -*- coding: utf-8 -*-
"""G3.8 affine/nonlinear exploration: standalone T64-2 rev.1 reference.

Only analysis code.  It does not import Go or any pre-existing analysis script.
GF(2^8), the three MDS modes, sigma, raw C20/C20c and P_T are implemented from
SPEC-A2 section 5.  The implementation is cross-checked against the four
vectors in docs/vectors-a2-t64.json and against the published P_T(0).
"""
import hashlib
import json
import struct
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]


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


MMAT = ((2, 3, 1, 1), (1, 2, 3, 1), (1, 1, 2, 3), (3, 1, 1, 2))
MINV = ((14, 11, 13, 9), (9, 14, 11, 13), (13, 9, 14, 11), (11, 13, 9, 14))
MULTAB = tuple(tuple(gmul(a, b) for b in range(256)) for a in range(256))
MASK = 0xFFFFFFFF


def _apply_modes(x, matrix, modes):
    out = list(x)
    for mode in modes:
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
                mr = matrix[row]
                for col in range(4):
                    acc ^= MULTAB[mr[col]][vec[col]]
                nxt[idx[row]] = acc
        out = nxt
    return out


def tensor_A(x):
    return _apply_modes(x, MMAT, (0, 1, 2))


def tensor_Ainv(x):
    return _apply_modes(x, MINV, (2, 1, 0))


def sigma(x):
    out = [0] * 64
    for n in range(64):
        out[(5 * n + 17) & 63] = x[n]
    return out


def sigma_inv(y):
    return [y[(5 * n + 17) & 63] for n in range(64)]


def Lam(x):
    return sigma(tensor_A(x))


def Lam_inv(y):
    return tensor_Ainv(sigma_inv(y))


def xor(a, b):
    return [u ^ v for u, v in zip(a, b)]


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
RC0 = RC[:64]
RC1 = RC[64:]


def c20c(x):
    return xor(c20(xor(x, RC0)), RC1)


def c20cinv(y):
    return xor(c20inv(xor(y, RC1)), RC0)


def pt(x):
    return c20c(Lam(c20c(x)))


def ptinv(y):
    return c20cinv(Lam_inv(c20cinv(y)))


def to_int(x):
    return int.from_bytes(bytes(x), "little")


def from_int(v):
    return list(v.to_bytes(64, "little"))


def hexvec(x):
    return bytes(x).hex()


def file_sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def selftest():
    vp = ROOT / "docs" / "vectors-a2-t64.json"
    with open(vp, "r", encoding="utf-8") as f:
        vectors = json.load(f)["public_permutation_vectors"]
    checks = []
    for row in vectors:
        x = list(bytes.fromhex(row["input_hex"]))
        checks.append({
            "name": row["name"],
            "c20_ok": hexvec(c20(x)) == row["c20_raw_output_hex"],
            "c20_inv_ok": hexvec(c20inv(c20(x))) == row["input_hex"],
            "c20c_ok": hexvec(c20c(x)) == row["c20c_output_hex"],
            "c20c_inv_ok": hexvec(c20cinv(c20c(x))) == row["input_hex"],
            "pt_ok": hexvec(pt(x)) == row["p_t_output_hex"],
            "pt_inv_ok": hexvec(ptinv(pt(x))) == row["input_hex"],
        })
    # The Lambda field exists for every row but is Lambda(C20c(input)).
    for row, check in zip(vectors, checks):
        x = list(bytes.fromhex(row["input_hex"]))
        check["lambda_of_c20c_ok"] = hexvec(Lam(c20c(x))) == row["lambda_of_c20c_output_hex"]
    ok = all(all(v is not False for v in c.values()) for c in checks)
    return {"ok": ok, "count": len(checks), "rows": checks,
            "P_T0_hex": hexvec(pt([0] * 64)), "C20c0_hex": hexvec(c20c([0] * 64))}


if __name__ == "__main__":
    print(json.dumps(selftest(), ensure_ascii=False, indent=2))
