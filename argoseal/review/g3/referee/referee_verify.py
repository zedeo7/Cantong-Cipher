#!/usr/bin/env python3
"""G3 independent referee re-computation (does not import any G3 author script).

Implements C20/C20c/Lambda/P_T from docs/SPEC-A2.md section 5 only, in a
different style from the authors' scripts (GF(2^8) via discrete-log tables,
state as 4x4x4 nested lists for the MDS, words as ints for ChaCha).
Writes JSON to stdout (stdout is redirected to referee_verify_result.json).
"""
from __future__ import annotations

import hashlib
import hmac
import json
import struct
import sys
import time

# ---------------- GF(2^8), AES polynomial 0x11B, log/exp tables ----------------
def gf_mul_slow(a: int, b: int) -> int:
    p = 0
    while b:
        if b & 1:
            p ^= a
        a <<= 1
        if a & 0x100:
            a ^= 0x11B
        b >>= 1
    return p & 0xFF

EXP = [0] * 512
LOG = [0] * 256
v = 1
for i in range(255):
    EXP[i] = v
    LOG[v] = i
    v = gf_mul_slow(v, 3)
for i in range(255, 512):
    EXP[i] = EXP[i - 255]
assert v == 1 and len(set(EXP[:255])) == 255


def gmul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return EXP[LOG[a] + LOG[b]]


M = [[2, 3, 1, 1], [1, 2, 3, 1], [1, 1, 2, 3], [3, 1, 1, 2]]
MINV = [[14, 11, 13, 9], [9, 14, 11, 13], [13, 9, 14, 11], [11, 13, 9, 14]]
I4 = [[1 if i == j else 0 for j in range(4)] for i in range(4)]
# XOR sum over GF(2^8), via gmul
def gmatmul(A, B):
    return [[_xor(gmul(A[i][k], B[k][j]) for k in range(4)) for j in range(4)] for i in range(4)]
def _xor(it):
    r = 0
    for x in it:
        r ^= x
    return r
assert gmatmul(M, MINV) == I4 and gmatmul(MINV, M) == I4

# ---------------- Lambda via 4x4x4 nested-list tensor ----------------
def to_tensor(x: bytes):
    assert len(x) == 64
    return [[[x[16 * i + 4 * j + k] for k in range(4)] for j in range(4)] for i in range(4)]


def from_tensor(t) -> bytes:
    return bytes(t[i][j][k] for i in range(4) for j in range(4) for k in range(4))


def mds_axis(t, axis: int, inv: bool = False):
    mat = MINV if inv else M
    if axis == 0:   # vary i, fix j,k
        return [[[_xor(gmul(mat[r][c], t[c][j][k]) for c in range(4)) for k in range(4)]
                 for j in range(4)] for r in range(4)]
    if axis == 1:   # vary j, fix i,k
        return [[[_xor(gmul(mat[r][c], t[i][c][k]) for c in range(4)) for k in range(4)]
                 for r in range(4)] for i in range(4)]
    # axis 2: vary k, fix i,j
    return [[[_xor(gmul(mat[r][c], t[i][j][c]) for c in range(4)) for r in range(4)]
             for j in range(4)] for i in range(4)]


def sigma(x: bytes) -> bytes:
    out = bytearray(64)
    for n in range(64):
        out[(5 * n + 17) % 64] = x[n]
    return bytes(out)


def sigma_inv(y: bytes) -> bytes:
    out = bytearray(64)
    for n in range(64):
        out[n] = y[(5 * n + 17) % 64]
    return bytes(out)


def lam(x: bytes) -> bytes:
    t = to_tensor(x)
    for axis in (0, 1, 2):
        t = mds_axis(t, axis)
    return sigma(from_tensor(t))


def lam_inv(y: bytes) -> bytes:
    t = to_tensor(sigma_inv(y))
    for axis in (2, 1, 0):
        t = mds_axis(t, axis, inv=True)
    return from_tensor(t)


# ---------------- ChaCha C20, independent word-level code ----------------
RC = hashlib.shake_256(b"ARGSEAL3/tensor64-v2/perm-const/v1\x00").digest(128)
RC0, RC1 = RC[:64], RC[64:]
M32 = 0xFFFFFFFF


def rotl(x, n):
    return ((x << n) | (x >> (32 - n))) & M32


def rotr(x, n):
    return ((x >> n) | (x << (32 - n))) & M32


def qr(a, b, c, d):
    a = (a + b) & M32; d ^= a; d = rotl(d, 16)
    c = (c + d) & M32; b ^= c; b = rotl(b, 12)
    a = (a + b) & M32; d ^= a; d = rotl(d, 8)
    c = (c + d) & M32; b ^= c; b = rotl(b, 7)
    return a, b, c, d


def qr_inv(a, b, c, d):
    b = rotr(b, 7); b ^= c; c = (c - d) & M32
    d = rotr(d, 8); d ^= a; a = (a - b) & M32
    b = rotr(b, 12); b ^= c; c = (c - d) & M32
    d = rotr(d, 16); d ^= a; a = (a - b) & M32
    return a, b, c, d


COL = [(0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15)]
DIA = [(0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14)]


def c20(x: bytes) -> bytes:
    w = list(struct.unpack("<16I", x))
    for _ in range(10):
        for t in COL:
            w[t[0]], w[t[1]], w[t[2]], w[t[3]] = qr(w[t[0]], w[t[1]], w[t[2]], w[t[3]])
        for t in DIA:
            w[t[0]], w[t[1]], w[t[2]], w[t[3]] = qr(w[t[0]], w[t[1]], w[t[2]], w[t[3]])
    return struct.pack("<16I", *w)


def c20_inv(y: bytes) -> bytes:
    w = list(struct.unpack("<16I", y))
    for _ in range(10):
        for t in reversed(DIA):
            w[t[0]], w[t[1]], w[t[2]], w[t[3]] = qr_inv(w[t[0]], w[t[1]], w[t[2]], w[t[3]])
        for t in reversed(COL):
            w[t[0]], w[t[1]], w[t[2]], w[t[3]] = qr_inv(w[t[0]], w[t[1]], w[t[2]], w[t[3]])
    return struct.pack("<16I", *w)


def bxor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def c20c(x: bytes) -> bytes:
    return bxor(c20(bxor(x, RC0)), RC1)


def c20c_inv(y: bytes) -> bytes:
    return bxor(c20_inv(bxor(y, RC1)), RC0)


def p_t(x: bytes) -> bytes:
    return c20c(lam(c20c(x)))


def p_t_inv(y: bytes) -> bytes:
    return c20c_inv(lam_inv(c20c_inv(y)))


def wt(x: bytes) -> int:
    return sum(1 for b in x if b)


def bitwt(x: bytes) -> int:
    return sum(bin(b).count("1") for b in x)


def to_int(x: bytes) -> int:
    return int.from_bytes(x, "little")


def from_int(v: int) -> bytes:
    return v.to_bytes(64, "little")


def gf2_rank(vectors) -> int:
    piv = {}
    for v in vectors:
        while v:
            b = v.bit_length() - 1
            if b in piv:
                v ^= piv[b]
            else:
                piv[b] = v
                break
    return len(piv)


def translation(dr: int, dc: int):
    """word(r,c) -> word(r+dr,c+dc); returns mapping of byte positions."""
    perm = [0] * 64
    for r in range(4):
        for c in range(4):
            src = 4 * r + c
            dst = 4 * ((r + dr) % 4) + ((c + dc) % 4)
            for b in range(4):
                perm[4 * src + b] = 4 * dst + b
    return perm


def apply_byte_perm(x: bytes, perm) -> bytes:
    out = bytearray(64)
    for src, dst in enumerate(perm):
        out[dst] = x[src]
    return bytes(out)


def main():
    t0 = time.time()
    out = {}
    out["implementation"] = {
        "independent_of_author_scripts": True,
        "gf_arithmetic": "log/exp tables, AES poly 0x11B",
        "lambda": "4x4x4 nested lists, axes 0,1,2 then sigma",
        "rc0_hex": RC0.hex(),
        "rc1_hex": RC1.hex(),
    }
    checks = {}
    # ---- basic reference consistency with A2 report values ----
    a2 = {
        "c20c_00to3f_hex": "717d5cab7bda438d667ef5cf314864393573d897f5ca796282ca210bf29173ffb70600bbd21b462e170543a7d27852312be7c76426414d45f95112ac5cd41724",
        "lambda_c20c_hex": "493ec38d59db9a56e5c5fe366c20bedac3e01b03ed89e639876e1c72f2c1010bdf79a73bc4dd160606ad26b7a6ae7977d3be9e8bf1a05f68b0e58ae1bcc55682",
        "p_t_00to3f_hex": "51d05962a5c3d638f3a9a8ace6daa8acba2b195c4c6575452ee0845b57a793715bddae133c410062be0ff630506a748da64d224fc3d142e53b8edf9624b68b17",
        "p_t_zero_hex": "696e15b8b41d8ca93948d13fac9c0b3a927ca99c70c600fa71d8e48524200297140b59535dcb1996c65f5637b8ed7b94cac516894cc0735de0ca06df95afd45c",
    }
    xasc = bytes(range(64))
    checks["a2_c20c_asc"] = c20c(xasc).hex() == a2["c20c_00to3f_hex"]
    checks["a2_lambda_c20c_asc"] = lam(c20c(xasc)).hex() == a2["lambda_c20c_hex"]
    checks["a2_p_t_asc"] = p_t(xasc).hex() == a2["p_t_00to3f_hex"]
    checks["a2_p_t_zero"] = p_t(bytes(64)).hex() == a2["p_t_zero_hex"]
    checks["inverse_roundtrip_asc"] = (p_t_inv(p_t(xasc)) == xasc and lam_inv(lam(xasc)) == xasc
                                        and c20_inv(c20(xasc)) == xasc)
    # ---- KAT / HKDF recomputation from RFC 5869 by hand ----
    ak = bytes(range(32))
    hfull = hashlib.sha256(b"ArgoSeal A2 T64-2 KAT header").digest()
    P = bytes.fromhex("0005000200010001")

    def hkdf(ikm, salt, info, L=64):
        prk = hmac.new(salt, ikm, hashlib.sha512).digest()
        okm, t = b"", b""
        i = 1
        while len(okm) < L:
            t = hmac.new(prk, t + info + bytes([i]), hashlib.sha512).digest()
            okm += t
            i += 1
        return okm[:L]

    kin = hkdf(ak, hfull, b"ARGSEAL3/tensor64-v2/key-in/v1\x00" + P)
    kout = hkdf(ak, hfull, b"ARGSEAL3/tensor64-v2/key-out/v1\x00" + P)
    checks["kat_kin_matches_a2"] = kin.hex() == "96d3084729de90d539573aa13cb86c5abe1f1ff20b7f1cafdd9faa4d8df98ff493130f2483d804b8a630cddc6139d1c4ea4b1c6eb473fd998b510c6b90aae456"
    checks["kat_kout_matches_a2"] = kout.hex() == "be4062d3508e7fb5a81527c076c5c8334ceca4a98d1f84ab59ce009441d1e44e584c90dcd52ab90c4913c0c16ba5ccadb6e315804ba432cb2e572445e43d5c45"
    out["kat_independent"] = {"h_full_hex": hfull.hex(), "k_in_hex": kin.hex(), "k_out_hex": kout.hex(),
                              "em_output_asc_hex": bxor(lam(0) if False else p_t(bxor(xasc, kin)), kout).hex()}
    checks["kat_em_output_matches_a2"] = out["kat_independent"]["em_output_asc_hex"] == "6d057983023a2bd04a086942fedfff04ea4ae244da1a2758dc9ab4a7073cf0639f5767dbc52f3a6cdfcef3b2a62d6439d0477e0f65e0c351068b58acfd295a8d"

    # ---- Lambda: single-byte exhaustive and the claimed low-branch witness ----
    weights_seen = set()
    for pos in range(64):
        for val in range(1, 256):
            x = bytearray(64); x[pos] = val
            weights_seen.add(wt(lam(bytes(x))))
    out["lambda_single_byte"] = {"weights_seen": sorted(weights_seen), "min": min(weights_seen),
                                  "branch_sum_single_byte": 1 + min(weights_seen)}
    w = [MINV[r][0] for r in range(4)]  # column 0 of M^{-1} = (14,9,13,11)
    witness = bytes(w) + bytes(60)
    y = lam(witness)
    out["lambda_low_branch_witness"] = {
        "input_hex": witness.hex(), "output_hex": y.hex(),
        "input_weight": wt(witness), "output_weight": wt(y), "branch_sum": wt(witness) + wt(y),
        "reported_input_matches": witness.hex().startswith("0e090d0b"),
        "reported_output_weight_16": wt(y) == 16,
        "witness_is_low_branch_lt_65": wt(witness) + wt(y) < 65,
        "output_nonzero_positions": [i for i, b in enumerate(y) if b],
    }
    # what does the weight distribution look like for a few structured inputs?
    out["lambda_weight_examples"] = {
        "00..3f": wt(lam(bytes(range(64)))),
        "ff*64": wt(lam(b"\xff" * 64)),
        "single_byte": wt(lam(bytes([1]) + bytes(63))),
    }
    # sample low-byte-weight inputs for anything below 20
    import random
    rng = random.Random(0x47332D524546)
    best = (wt(witness) + wt(y), witness.hex())
    for k in (2, 3, 4, 5, 6, 8):
        for _ in range(30000):
            pos = rng.sample(range(64), k)
            x = bytearray(64)
            for p in pos:
                x[p] = rng.randrange(1, 256)
            s = k + wt(lam(bytes(x)))
            if s < best[0]:
                best = (s, bytes(x).hex())
    out["lambda_random_low_weight_sampling"] = {
        "note": "not exhaustive; only a sanity probe for branch sums below the witness",
        "min_branch_sum_seen": best[0], "input_hex": best[1],
    }
    # linearity is over GF(2), check on 512 bit basis and rank
    lam_basis = [to_int(lam(from_int(1 << i))) for i in range(512)]
    out["lambda_rank"] = gf2_rank(lam_basis)
    plus_basis = [(1 << i) ^ v for i, v in enumerate(lam_basis)]
    rank_i_plus = gf2_rank(plus_basis)
    out["rank_I_plus_Lambda"] = rank_i_plus
    out["nullity_I_plus_Lambda"] = 512 - rank_i_plus
    out["fixed_points_count_from_rank"] = 1 << (512 - rank_i_plus)
    all_const_fixed = all(lam(bytes([c]) * 64) == bytes([c]) * 64 for c in range(256))
    # every scalar block c*1^64 is in fix space; there are 256 of them; fix space has 256 elements
    out["all_256_constant_blocks_fixed"] = all_const_fixed
    out["fix_space_equals_constant_blocks"] = all_const_fixed and (512 - rank_i_plus) == 8
    # sigma
    sig = [(5 * n + 17) % 64 for n in range(64)]
    out["sigma"] = {"bijection": len(set(sig)) == 64, "fixed_positions": [n for n in range(64) if sig[n] == n]}
    # ---- lambda (word-column rotation T(0,2)), lambda algebra ----
    lam_perm = translation(0, 2)
    lam_basis = [to_int(apply_byte_perm(from_int(1 << i), lam_perm)) for i in range(512)]
    out["word_lambda_rank"] = gf2_rank(lam_basis)
    out["word_lambda_fixed_points"] = 1 << (512 - gf2_rank([(1 << i) ^ v for i, v in enumerate(lam_basis)]))
    # C20 commutes with lambda on the full bit basis -> for linear lambda and nonlinear C20 this is
    # NOT a proof of full-space commutation, but a counterexample would refute; record.
    c20_lambda_ok = sum(1 for i in range(512)
                        if apply_byte_perm(c20(from_int(1 << i)), lam_perm) == c20(apply_byte_perm(from_int(1 << i), lam_perm)))
    c20c_lambda_ok = sum(1 for i in range(512)
                         if apply_byte_perm(c20c(from_int(1 << i)), lam_perm) == c20c(apply_byte_perm(from_int(1 << i), lam_perm)))
    pt_lambda_ok = sum(1 for i in range(512)
                       if apply_byte_perm(p_t(from_int(1 << i)), lam_perm) == p_t(apply_byte_perm(from_int(1 << i), lam_perm)))
    out["word_lambda_commutation_on_bit_basis"] = {"C20": c20_lambda_ok, "C20c": c20c_lambda_ok, "P_T": pt_lambda_ok}
    # Random samples (independent) for lambda commutation
    rnd_counts = {"C20": 0, "C20c": 0, "P_T": 0, "Lambda": 0}
    for _ in range(1000):
        x = rng.randbytes(64)
        lx = apply_byte_perm(x, lam_perm)
        rnd_counts["C20"] += apply_byte_perm(c20(x), lam_perm) == c20(lx)
        rnd_counts["C20c"] += apply_byte_perm(c20c(x), lam_perm) == c20c(lx)
        rnd_counts["P_T"] += apply_byte_perm(p_t(x), lam_perm) == p_t(lx)
        rnd_counts["Lambda"] += apply_byte_perm(lam(x), lam_perm) == lam(lx)
    out["word_lambda_commutation_random_1000"] = rnd_counts
    # twisted covariance d=(I+lambda)RC0, e=(I+lambda)RC1
    d = bxor(RC0, apply_byte_perm(RC0, lam_perm))
    e = bxor(RC1, apply_byte_perm(RC1, lam_perm))
    out["twisted_covariance"] = {"d_hex": d.hex(), "e_hex": e.hex(), "d_eq_e": d == e,
                                 "d_nonzero": any(d), "e_nonzero": any(e)}
    cov_ok = {"C20c": 0, "P_T": 0}
    for i in range(513):
        x = bytes(64) if i == 0 else from_int(1 << (i - 1))
        lhs = c20c(bxor(apply_byte_perm(x, lam_perm), d))
        rhs = bxor(apply_byte_perm(c20c(x), lam_perm), e)
        cov_ok["C20c"] += lhs == rhs
        lhs2 = p_t(bxor(apply_byte_perm(x, lam_perm), d))
        rhs2 = bxor(apply_byte_perm(p_t(x), lam_perm), e)
        cov_ok["P_T"] += lhs2 == rhs2
    out["twisted_covariance_checks_over_513_probes"] = cov_ok
    # check no affine-lambda symmetry exists for C20c: (I+lambda)RC0 != (I+lambda)RC1
    out["no_affine_lambda_symmetry_for_C20c"] = d != e
    # direct check: for c=0..3 predefined? cannot test all 2^512; structural d!=e is the argument.
    # fixed points/zero
    out["zero_behavior"] = {"C20_0_zero": c20(bytes(64)) == bytes(64), "Lambda_0_zero": lam(bytes(64)) == bytes(64),
                            "C20c_0_nonzero": any(c20c(bytes(64))), "P_T_0_nonzero": any(p_t(bytes(64))),
                            "P_T_0_is_fixed": p_t(bytes(64)) == bytes(64)}
    # the 256 P_T points whose Lambda input is constant: g^{-1}(c) for c constant block
    out["P_T_constant_lambda_input_points"] = {
        "all_256_checked": all(p_t(c20c_inv(bytes([c]) * 64)) == c20c(bytes([c]) * 64) for c in range(256)),
        "count": 256,
    }
    out["checks"] = checks
    out["elapsed_seconds"] = round(time.time() - t0, 2)
    print(json.dumps(out, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
