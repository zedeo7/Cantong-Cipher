#!/usr/bin/env python3
"""G3 structural/statistical analysis for T64-2/TEM-512 rev.1.

This is a read-only analysis script.  Its only writes are the JSON report and
log requested under review/g3/structure/.  It does not call Go, import the Go
implementation, or import review/t64lab/t64v2_ref.py.  The primitive below is
implemented directly from docs/SPEC-A2.md section 5.

The 64 "byte basis" probes are e_(8*i), i=0..63.  They are NOT a GF(2) basis of
the 512-bit space.  A GF(2) basis has 512 one-bit vectors.  Moreover, probing a
nonlinear F on basis vectors does not prove F o L = L o F over all inputs.
The script therefore also uses 512 bit-basis probes and random probes for
candidates which survive the first stage, and labels finite probes as such.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import math
import random
import struct
import sys
import time
from collections import defaultdict
from pathlib import Path

import numpy as np


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SEED = 0x47332D5354525543  # "G3-STRUC"
N_BYTE_BASIS = 64
N_BIT_BASIS = 512
N_RANDOM_PROBES = 32
N_EXCHANGE = 4096
N_BIAS = 8192
N_AVALANCHE_PER_WEIGHT = 2048
N_AVALANCHE_DELTAS = 32
N_AVALANCHE_X_PER_DELTA = 64
N_SINGLE_BIT_PER_POS = 4
N_CYCLE_STEPS = 256
N_FIXED_RANDOM = 256

MASK32 = 0xFFFFFFFF
RC_DOMAIN = b"ARGSEAL3/tensor64-v2/perm-const/v1\x00"
LABEL_IN = b"ARGSEAL3/tensor64-v2/key-in/v1\x00"
LABEL_OUT = b"ARGSEAL3/tensor64-v2/key-out/v1\x00"
P_BYTES = bytes.fromhex("0005000200010001")
M = [
    [2, 3, 1, 1],
    [1, 2, 3, 1],
    [1, 1, 2, 3],
    [3, 1, 1, 2],
]
M_INV = [
    [14, 11, 13, 9],
    [9, 14, 11, 13],
    [13, 9, 14, 11],
    [11, 13, 9, 14],
]
COLUMNS = [(0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15)]
DIAGONALS = [(0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14)]


def gf_mul(a: int, b: int) -> int:
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        carry = a & 0x80
        a = (a << 1) & 0xFF
        if carry:
            a ^= 0x1B
        b >>= 1
    return p


GF_MUL = [[gf_mul(a, b) for b in range(256)] for a in range(256)]
RC = hashlib.shake_256(RC_DOMAIN).digest(128)
RC0, RC1 = RC[:64], RC[64:128]
RC0_INT = int.from_bytes(RC0, "little")
RC1_INT = int.from_bytes(RC1, "little")
RC01_INT = RC0_INT ^ RC1_INT
FF_INT = (1 << 512) - 1


def rotl32(x: int, n: int) -> int:
    return ((x << n) | (x >> (32 - n))) & MASK32


def rotr32(x: int, n: int) -> int:
    return ((x >> n) | (x << (32 - n))) & MASK32


def qr(w, a, b, c, d):
    w[a] = (w[a] + w[b]) & MASK32
    w[d] ^= w[a]
    w[d] = rotl32(w[d], 16)
    w[c] = (w[c] + w[d]) & MASK32
    w[b] ^= w[c]
    w[b] = rotl32(w[b], 12)
    w[a] = (w[a] + w[b]) & MASK32
    w[d] ^= w[a]
    w[d] = rotl32(w[d], 8)
    w[c] = (w[c] + w[d]) & MASK32
    w[b] ^= w[c]
    w[b] = rotl32(w[b], 7)


def qr_inv(w, a, b, c, d):
    w[b] = rotr32(w[b], 7)
    w[b] ^= w[c]
    w[c] = (w[c] - w[d]) & MASK32
    w[d] = rotr32(w[d], 8)
    w[d] ^= w[a]
    w[a] = (w[a] - w[b]) & MASK32
    w[b] = rotr32(w[b], 12)
    w[b] ^= w[c]
    w[c] = (w[c] - w[d]) & MASK32
    w[d] = rotr32(w[d], 16)
    w[d] ^= w[a]
    w[a] = (w[a] - w[b]) & MASK32


def _words(x: bytes):
    return list(struct.unpack("<16I", x))


def _unwords(w) -> bytes:
    return struct.pack("<16I", *w)


def c20(x: bytes) -> bytes:
    assert len(x) == 64
    w = _words(x)
    for _ in range(10):
        for q in COLUMNS:
            qr(w, *q)
        for q in DIAGONALS:
            qr(w, *q)
    return _unwords(w)


def c20_inv(x: bytes) -> bytes:
    assert len(x) == 64
    w = _words(x)
    for _ in range(10):
        for q in reversed(DIAGONALS):
            qr_inv(w, *q)
        for q in reversed(COLUMNS):
            qr_inv(w, *q)
    return _unwords(w)


def _mode_index(mode: int, line: int, n: int) -> int:
    if mode == 0:
        return 16 * n + 4 * (line >> 2) + (line & 3)
    if mode == 1:
        return 16 * (line >> 2) + 4 * n + (line & 3)
    return 16 * (line >> 2) + 4 * (line & 3) + n


def _mds_bytes(x: bytes, inverse: bool = False) -> bytes:
    out = bytearray(x)
    modes = (2, 1, 0) if inverse else (0, 1, 2)
    mat = M_INV if inverse else M
    for mode in modes:
        for line in range(16):
            idx = [_mode_index(mode, line, n) for n in range(4)]
            v = [out[i] for i in idx]
            for row in range(4):
                acc = 0
                for col in range(4):
                    acc ^= GF_MUL[mat[row][col]][v[col]]
                out[idx[row]] = acc
    return bytes(out)


def _sigma(x: bytes) -> bytes:
    out = bytearray(64)
    for n in range(64):
        out[(5 * n + 17) & 63] = x[n]
    return bytes(out)


def _sigma_inv(y: bytes) -> bytes:
    return bytes(y[(5 * n + 17) & 63] for n in range(64))


def lam(x: bytes) -> bytes:
    return _sigma(_mds_bytes(x, False))


def lam_inv(y: bytes) -> bytes:
    return _mds_bytes(_sigma_inv(y), True)


def c20c(x: bytes) -> bytes:
    return bytes(a ^ b for a, b in zip(c20(bytes(a ^ b for a, b in zip(x, RC0))), RC1))


def c20c_inv(y: bytes) -> bytes:
    return bytes(a ^ b for a, b in zip(c20_inv(bytes(a ^ b for a, b in zip(y, RC1))), RC0))


def p_t(x: bytes) -> bytes:
    return c20c(lam(c20c(x)))


def p_t_inv(y: bytes) -> bytes:
    return c20c_inv(lam_inv(c20c_inv(y)))


def hkdf_sha512(ikm: bytes, salt: bytes, info: bytes, length: int = 64) -> bytes:
    prk = hmac.new(salt, ikm, hashlib.sha512).digest()
    okm = b""
    t = b""
    for counter in range(1, 256):
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha512).digest()
        okm += t
        if len(okm) >= length:
            return okm[:length]
    raise ValueError("HKDF output too long")


def derive_keys(ak: bytes, h_full: bytes):
    return (
        hkdf_sha512(ak, h_full, LABEL_IN + P_BYTES, 64),
        hkdf_sha512(ak, h_full, LABEL_OUT + P_BYTES, 64),
    )


def b2i(x: bytes) -> int:
    return int.from_bytes(x, "little")


def i2b(x: int) -> bytes:
    return x.to_bytes(64, "little")


def gf2_rank_of_images(images) -> int:
    piv = {}
    for value in images:
        v = int(value)
        while v:
            bit = v.bit_length() - 1
            if bit in piv:
                v ^= piv[bit]
            else:
                piv[bit] = v
                break
    return len(piv)


def image_hex(images):
    return "".join(i2b(v).hex() for v in images)


def first_mismatch(fn, cand, probes):
    for idx, x in enumerate(probes):
        fx = fn(i2b(x))
        cfx = cand.apply_int(b2i(fx))
        c_lhs = fn(i2b(cand.apply_int(x)))
        if b2i(c_lhs) != cfx:
            return {
                "passed": False,
                "failed_at_zero_based_index": idx,
                "witness_x_hex": i2b(x).hex(),
                "f_of_candidate_x_hex": c_lhs.hex(),
                "candidate_of_f_x_hex": i2b(cfx).hex(),
            }
    return {"passed": True, "tested": len(probes)}


class Candidate:
    def __init__(self, name, family, apply_bytes, is_linear=True, offset=0, note=None):
        self.name = name
        self.family = family
        self.apply_bytes = apply_bytes
        self.is_linear = is_linear
        self.offset = offset
        self.note = note

    def apply_int(self, x: int) -> int:
        return b2i(self.apply_bytes(i2b(x)))


def make_affine(name, family, linear_bytes, offset: bytes = bytes(64), note=None):
    off = b2i(offset)

    def apply(x: bytes) -> bytes:
        y = linear_bytes(x)
        return bytes(a ^ b for a, b in zip(y, offset))

    return Candidate(name, family, apply, True, off, note=note)


def word_perm_candidate(name, family, dest_of_src, note=None):
    """dest_of_src[src] = destination 32-bit word index."""
    def apply(x: bytes) -> bytes:
        w = _words(x)
        out = [0] * 16
        for src, dst in enumerate(dest_of_src):
            out[dst] = w[src]
        return _unwords(out)
    return Candidate(name, family, apply, True, 0, note=note)


def grid_translation_candidate(dr: int, dc: int, name=None, family="grid_translation"):
    dest = [0] * 16
    for r in range(4):
        for c in range(4):
            dest[4 * r + c] = 4 * ((r + dr) & 3) + ((c + dc) & 3)
    return word_perm_candidate(name or f"T_dr{dr}_dc{dc}", family, dest)


def column_perm_candidate(p, name=None):
    dest = [0] * 16
    for r in range(4):
        for c in range(4):
            dest[4 * r + c] = 4 * r + p[c]
    return word_perm_candidate(name or "colperm_" + "".join(map(str, p)), "column_perm", dest)


def row_perm_candidate(p, name=None):
    dest = [0] * 16
    for r in range(4):
        for c in range(4):
            dest[4 * r + c] = 4 * p[r] + c
    return word_perm_candidate(name or "rowperm_" + "".join(map(str, p)), "row_perm", dest)


def byte_rotate_candidate(k: int, name=None):
    def apply(x: bytes) -> bytes:
        return x[-k:] + x[:-k] if k else x
    return Candidate(name or f"byte_rotate_{k}", "byte_rotation", apply)


def word_bit_rotate_candidate(k: int, name=None):
    def apply(x: bytes) -> bytes:
        return _unwords([rotl32(v, k) for v in _words(x)])
    return Candidate(name or f"word_bitrot_{k}", "word_bit_rotation", apply)


def byte_bit_rotate_candidate(k: int, name=None):
    def apply(x: bytes) -> bytes:
        return bytes(rotl32(v, k) if False else ((v << k) | (v >> (8 - k))) & 0xFF for v in x)
    return Candidate(name or f"byte_bitrot_{k}", "byte_bit_rotation", apply)


IB = bytes([1] + [0] * 63)
IB_INT = b2i(IB)


def make_lambda_conj(t, direction: str):
    if direction == "lam_inv_L_lam":
        def apply(x: bytes) -> bytes:
            return lam_inv(t.apply_bytes(lam(x)))
    elif direction == "lam_L_lam_inv":
        def apply(x: bytes) -> bytes:
            return lam(t.apply_bytes(lam_inv(x)))
    else:
        raise ValueError(direction)
    return Candidate(f"lamconj_{direction}_{t.name}", "lambda_conjugate", apply)


def make_rc_affine(t, d: bytes, e: bytes, dlabel: str, elabel: str):
    off = bytes(a ^ b for a, b in zip(d, t.apply_bytes(e)))

    def lin(x: bytes) -> bytes:
        return t.apply_bytes(x)

    return make_affine(
        f"rcaff_{t.name}_{dlabel}_{elabel}",
        "rc_affine_conjugate",
        lin,
        off,
        note="tau_d o T o tau_e; d/e are 0, RC0, RC1, RC0^RC1, or FF",
    )


def make_c20c_conj(t, direction: str):
    if direction == "g_inv_L_g":
        def apply(x: bytes) -> bytes:
            return c20c_inv(t.apply_bytes(c20c(x)))
    else:
        def apply(x: bytes) -> bytes:
            return c20c(t.apply_bytes(c20c_inv(x)))
    return Candidate(f"c20cconj_{direction}_{t.name}", "c20c_conjugate", apply)


def main_candidates():
    out = []
    for dr in range(4):
        for dc in range(4):
            if dr or dc:
                out.append(grid_translation_candidate(dr, dc))
    from itertools import permutations
    for p in permutations(range(4)):
        if p != (0, 1, 2, 3):
            out.append(column_perm_candidate(p))
            out.append(row_perm_candidate(p))
    for k in range(1, 64):
        out.append(byte_rotate_candidate(k))
    for k in range(1, 32):
        out.append(word_bit_rotate_candidate(k))
    for k in range(1, 8):
        out.append(byte_bit_rotate_candidate(k))
    trans = [grid_translation_candidate(dr, dc) for dr in range(4) for dc in range(4) if dr or dc]
    for t in trans:
        out.append(make_lambda_conj(t, "lam_inv_L_lam"))
        out.append(make_lambda_conj(t, "lam_L_lam_inv"))
    for t in [
        grid_translation_candidate(0, 1),
        grid_translation_candidate(0, 2),
        grid_translation_candidate(0, 3),
    ]:
        for dl, d in [("0", bytes(64)), ("RC0", RC0), ("RC1", RC1), ("RC01", bytes(a ^ b for a, b in zip(RC0, RC1))), ("FF", bytes([255]) * 64)]:
            for el, e in [("0", bytes(64)), ("RC0", RC0), ("RC1", RC1), ("RC01", bytes(a ^ b for a, b in zip(RC0, RC1))), ("FF", bytes([255]) * 64)]:
                if dl == "0" and el == "0":
                    continue
                out.append(make_rc_affine(t, d, e, dl, el))
        out.append(make_c20c_conj(t, "g_inv_L_g"))
        out.append(make_c20c_conj(t, "g_L_g_inv"))
        for cl, c in [("RC0", RC0), ("RC1", RC1)]:
            # lam^{-1} (tau_c o t o tau_c) o lam, an affine conjugate
            a = make_rc_affine(t, c, c, cl, cl)
            off = lam_inv(a.apply_bytes(bytes(64)))
            lin = lambda x, a=a: lam_inv(a.apply_bytes(lam(x)))
            out.append(make_affine(f"lamrc_{t.name}_{cl}", "lambda_rc_combined", lin, off))
    for cl, c in [("RC0", RC0), ("RC1", RC1), ("RC01", bytes(a ^ b for a, b in zip(RC0, RC1))), ("FF", bytes([255]) * 64)]:
        out.append(make_affine(f"translation_{cl}", "affine_translation", lambda x: x, c))
    return out


def grid_affine_group():
    """All affine maps of the 4x4 word grid over Z/4 (1536 maps)."""
    out = []
    for a in range(4):
        for b in range(4):
            for c in range(4):
                for d in range(4):
                    if (a * d - b * c) % 2 == 0:
                        continue
                    for e in range(4):
                        for f in range(4):
                            dest = [0] * 16
                            for r in range(4):
                                for cc in range(4):
                                    rr = (a * r + b * cc + e) & 3
                                    ccc = (c * r + d * cc + f) & 3
                                    dest[4 * r + cc] = 4 * rr + ccc
                            out.append(
                                word_perm_candidate(
                                    f"AGL_{a}{b}{c}{d}_{e}{f}", "word_grid_affine_group", dest
                                )
                            )
    return out


def bytes_basis():
    return [1 << (8 * i) for i in range(64)]


def bit_basis():
    return [1 << i for i in range(512)]


BYTE_BASIS = bytes_basis()
BIT_BASIS = bit_basis()


def run_candidate_tests(cands, funcs):
    results = []
    for conno, cand in enumerate(cands):
        row = {"name": cand.name, "family": cand.family, "linear": cand.is_linear, "offset_hex": i2b(cand.offset).hex(), "tests": {}}
        for fname, fn in funcs.items():
            probe0 = [0] + BYTE_BASIS
            r = first_mismatch(fn, cand, probe0)
            t = {"byte_basis_plus_zero": r}
            if r["passed"]:
                r2 = first_mismatch(fn, cand, BIT_BASIS)
                t["bit_basis_512"] = r2
                if r2["passed"]:
                    rp = random.Random(SEED ^ 0xA5A5A5A5 ^ (conno * 0x9E3779B1)).randrange(1 << 63)
                    rr = random.Random(rp)
                    probes = [rr.getrandbits(512) for _ in range(N_RANDOM_PROBES)]
                    r3 = first_mismatch(fn, cand, probes)
                    t["random_probes"] = r3
            row["tests"][fname] = t
        results.append(row)
    return results


def task_structure(struct_log):
    st = {}
    st["parameters"] = {
        "seed": SEED,
        "n_byte_basis": N_BYTE_BASIS,
        "n_bit_basis": N_BIT_BASIS,
        "n_random_probes": N_RANDOM_PROBES,
        "basis_note": "64 byte-coordinate probes are only a span basis over GF(2^8); a GF(2) basis of 512-bit states has 512 one-bit vectors; 64/512 probes do not prove equality for nonlinear F.",
    }
    funcs = {"C20": c20, "C20c": c20c, "Lambda": lam, "P_T": p_t}

    # Exact linear-algebra facts for lambda and Lambda.
    lam_images = [cand.apply_int(1 << i) for cand in [grid_translation_candidate(0, 2, name="lambda")] for i in range(512)]
    lam_plus_i_images = [(1 << i) ^ v for i, v in enumerate(lam_images)]
    st["lambda_algebra"] = {
        "rank_GF2": gf2_rank_of_images(lam_images),
        "rank_I_plus_lambda_GF2": gf2_rank_of_images(lam_plus_i_images),
        "nullity_I_plus_lambda": 512 - gf2_rank_of_images(lam_plus_i_images),
        "fixed_points_exact_count": 1 << (512 - gf2_rank_of_images(lam_plus_i_images)),
        "fixed_point_characterization": "c0=c2 and c1=c3 in every 32-bit word row",
        "lambda_RC0_equals_RC0": b2i(lam(RC0)) == RC0_INT,
        "lambda_RC1_equals_RC1": b2i(lam(RC1)) == RC1_INT,
        "I_plus_lambda_RC0_equals_I_plus_lambda_RC1": (RC0_INT ^ b2i(lam(RC0))) == (RC1_INT ^ b2i(lam(RC1))),
        "I_plus_lambda_RC0_hex": i2b(RC0_INT ^ b2i(lam(RC0))).hex(),
        "I_plus_lambda_RC1_hex": i2b(RC1_INT ^ b2i(lam(RC1))).hex(),
    }
    st["lambda_algebra"]["condition_for_C20c_to_commute_with_any_affine_lambda_plus_c"] = (
        "(I+lambda)RC0 == (I+lambda)RC1 == c; equivalent to an affine lambda+constant symmetry. "
        "If false, no map x -> lambda(x)+c commutes with C20c."
    )

    lam_basis_images = [b2i(lam(i2b(1 << i))) for i in range(512)]
    fixed_basis_mismatch = first_mismatch(lam, grid_translation_candidate(0, 2, name="lambda"), BIT_BASIS)
    st["lambda_linearity"] = {
        "rank_Lambda": gf2_rank_of_images(lam_basis_images),
        "inverse_roundtrip_on_bit_basis": all(lam_inv(lam(i2b(1 << i))) == i2b(1 << i) for i in range(512)),
        "lambda_commutes_with_Lambda_on_512_bit_basis": fixed_basis_mismatch,
    }
    st["Lambda_fixed_points"] = {
        "rank_I_plus_Lambda": gf2_rank_of_images([(1 << i) ^ v for i, v in enumerate(lam_basis_images)]),
        "nullity_I_plus_Lambda": 512 - gf2_rank_of_images([(1 << i) ^ v for i, v in enumerate(lam_basis_images)]),
        "nullity_note": "rank computed over GF(2) from the 512 bit-basis images of (I+Lambda)",
        "all_256_constant_blocks_fixed": all(lam(bytes([c]) * 64) == bytes([c]) * 64 for c in range(256)),
        "fixed_subspace_statement": "Because the nullity is 8 and all 256 constant blocks are fixed, the fixed subspace is exactly {c*1^64 : c in GF(2^8)}.",
    }
    st["Lambda_fixed_points"]["nullity_exact_count"] = 1 << st["Lambda_fixed_points"]["nullity_I_plus_Lambda"]
    st["Lambda_fixed_points"]["P_T_consequence"] = {
        "description": "For each constant block c, let x=g^{-1}(c), where g=C20c. Since Lambda(c)=c, P_T(x)=g(c)=g^2(x).",
        "all_256_checked": all(
            p_t(c20c_inv(bytes([c]) * 64)) == c20c(bytes([c]) * 64)
            for c in range(256)
        ),
        "count": 256,
    }

    # Single-byte exhaustive diffusion check and a constructive low-branch input.
    single_weights = set()
    for pos in range(64):
        for val in range(1, 256):
            x = bytearray(64)
            x[pos] = val
            single_weights.add(sum(v != 0 for v in lam(bytes(x))))
    best = None
    w = [M_INV[i][0] for i in range(4)]
    bx = bytes(w + [0] * 60)
    by = lam(bx)
    best = {
        "input_hex": bx.hex(),
        "output_hex": by.hex(),
        "input_weight": sum(v != 0 for v in bx),
        "output_weight": sum(v != 0 for v in by),
        "branch_sum": sum(v != 0 for v in bx) + sum(v != 0 for v in by),
        "construction": "tensor rank-one with u=e0, v=e0, w=M^{-1}e0; after the three modes weights are 4 -> 16",
    }
    st["Lambda_branch"] = {
        "single_nonzero_byte": {
            "enumeration": "all 64 positions x all 255 nonzero byte values = 16320 inputs",
            "output_weight_values": sorted(single_weights),
            "input_weight": 1,
            "branch_sum": 1 + min(single_weights),
            "note": "For a single active byte the three modes give weights 1 -> 4 -> 16 -> 64; sigma preserves weight.",
        },
        "MDS_per_mode": {
            "matrix": M,
            "branch_number_each_4_byte_mode": 5,
            "why": "AES M has all square minors nonzero (MDS); for a nonzero 4-byte line wt(in)+wt(M in)>=5. Single-byte inputs attain 1+4=5.",
        },
        "upper_bound_witness": best,
        "branch_number_upper_bound": best["branch_sum"],
        "exact_branch_number": "not established by this run; upper bound 20 is constructive",
    }

    # Main finite candidate sweep.
    cands = main_candidates()
    st["main_candidate_sweep_scope"] = {
        "candidate_count": len(cands),
        "families": [{ "family": k, "count": v } for k, v in sorted(_count_by_family(cands).items())],
        "probe_order": "0 plus 64 byte-coordinate single-byte probes; if all pass, all 512 one-bit probes; if all pass, 32 seeded random inputs",
        "results_file": "g3_structure_results.json",
    }
    main_results = run_candidate_tests(cands, funcs)
    st["main_candidates"] = main_results
    agg = {}
    for fname in funcs:
        passed = []
        for row in main_results:
            t = row["tests"][fname]
            ok = t["byte_basis_plus_zero"]["passed"] and t["bit_basis_512"]["passed"] and t["random_probes"]["passed"]
            if ok:
                passed.append(row["name"])
        agg[fname] = {"passed_all_stages": passed, "count_passed": len(passed), "count_tested": len(main_results)}
        famcounts = defaultdict(lambda: [0, 0])
        for row in main_results:
            t = row["tests"][fname]
            ok = t["byte_basis_plus_zero"]["passed"] and t.get("bit_basis_512", {}).get("passed", False) and t.get("random_probes", {}).get("passed", False)
            famcounts[row["family"]][1] += 1
            if ok:
                famcounts[row["family"]][0] += 1
        agg[fname]["by_family"] = {k: {"passed": v[0], "tested": v[1]} for k, v in sorted(famcounts.items())}
    st["main_candidate_summary"] = agg

    # Exhaustive over the 1536 affine word-grid maps, but checked on two generic inputs.
    agl = grid_affine_group()
    rng = random.Random(SEED ^ 0x5EED1234)
    probes = [b2i(bytes(range(64))), rng.getrandbits(512)]
    agl_summary = {}
    survivors_all = {}
    for fname, fn in funcs.items():
        survivors = []
        for cand in agl:
            ok = True
            for x in probes:
                fx = b2i(fn(i2b(x)))
                if b2i(fn(i2b(cand.apply_int(x)))) != cand.apply_int(fx):
                    ok = False
                    break
            if ok:
                survivors.append(cand.name)
        survivors_all[fname] = survivors
        agl_summary[fname] = {
            "survivors_on_two_generic_inputs": survivors,
            "count": len(survivors),
            "group_order": len(agl),
            "method": "tested all affine (Z/4)^2 word-grid maps on x=00..3f and one seeded random 512-bit input; not a proof for nonlinear functions",
        }
    st["word_grid_affine_group_sweep"] = agl_summary

    # Direct explicit witness for the known lambda.
    x = bytes(range(64))
    st["named_lambda_witness_ascending"] = {
        "x_hex": x.hex(),
        "c20_commutes": c20(i2b(grid_translation_candidate(0, 2).apply_int(b2i(x)))) == i2b(grid_translation_candidate(0, 2).apply_int(b2i(c20(x)))),
        "c20c_commutes": c20c(i2b(grid_translation_candidate(0, 2).apply_int(b2i(x)))) == i2b(grid_translation_candidate(0, 2).apply_int(b2i(c20c(x)))),
        "lambda_commutes": lam(i2b(grid_translation_candidate(0, 2).apply_int(b2i(x)))) == i2b(grid_translation_candidate(0, 2).apply_int(b2i(lam(x)))),
        "p_t_commutes": p_t(i2b(grid_translation_candidate(0, 2).apply_int(b2i(x)))) == i2b(grid_translation_candidate(0, 2).apply_int(b2i(p_t(x)))),
        "p_t_of_lambda_x": p_t(i2b(grid_translation_candidate(0, 2).apply_int(b2i(x)))).hex(),
        "lambda_of_p_t_x": i2b(grid_translation_candidate(0, 2).apply_int(b2i(p_t(x)))).hex(),
    }
    lam_only = grid_translation_candidate(0, 2)
    d_twist = RC0_INT ^ lam_only.apply_int(RC0_INT)
    e_twist = RC1_INT ^ lam_only.apply_int(RC1_INT)

    def twisted_covariance(fn):
        for xb in [0] + BIT_BASIS:
            lhs = b2i(fn(i2b(lam_only.apply_int(xb) ^ d_twist)))
            rhs = lam_only.apply_int(b2i(fn(i2b(xb)))) ^ e_twist
            if lhs != rhs:
                return {"holds_on_513_probes": False, "first_failed_x_hex": i2b(xb).hex()}
        return {"holds_on_513_probes": True}

    st["c20c_twisted_affine_covariance"] = {
        "relation": "g(lambda(x) XOR d) = lambda(g(x)) XOR e, where g=C20c",
        "d_hex": i2b(d_twist).hex(),
        "e_hex": i2b(e_twist).hex(),
        "d_equals_I_plus_lambda_RC0": d_twist == (RC0_INT ^ lam_only.apply_int(RC0_INT)),
        "e_equals_I_plus_lambda_RC1": e_twist == (RC1_INT ^ lam_only.apply_int(RC1_INT)),
        "C20c": twisted_covariance(c20c),
        "P_T_with_same_d_e": twisted_covariance(p_t),
        "note": "This is a two-sided affine covariance, not g o A = A o g for one map A. It follows algebraically from g=tau_RC1 C20 tau_RC0 and C20 o lambda = lambda o C20. It is recorded as residual structure; no exploitability or EM distinguisher is claimed.",
    }
    struct_log("structure: main candidates=%d, AGL=%d" % (len(cands), len(agl)))
    return st


def _count_by_family(cands):
    d = defaultdict(int)
    for c in cands:
        d[c.family] += 1
    return d


def stats_mean_std(vals):
    a = np.asarray(vals, dtype=np.float64)
    return {"n": int(a.size), "mean": float(a.mean()), "std_pop": float(a.std()), "min": int(a.min()), "max": int(a.max()) if a.size else None}


def norm_cdf(z: float) -> float:
    return 0.5 * (1.0 + math.erf(z / math.sqrt(2.0)))


def chi2_sf(x: float, df: int) -> float:
    """Survival function of chi-square, using regularized upper incomplete gamma."""
    if x <= 0:
        return 1.0
    a = df / 2.0
    xx = x / 2.0
    if xx < a + 1.0:
        # lower series, then subtract from one
        ap = a
        term = 1.0 / a
        total = term
        for _ in range(100000):
            ap += 1.0
            term *= xx / ap
            total += term
            if abs(term) < abs(total) * 1e-15:
                break
        p = total * math.exp(-xx + a * math.log(xx) - math.lgamma(a))
        return 1.0 - p
    # Lentz continued fraction for Q(a,x)
    tiny = 1e-300
    b = xx + 1.0 - a
    c = 1.0 / tiny
    d = 1.0 / b
    h = d
    for i in range(1, 100000):
        an = -i * (i - a)
        b += 2.0
        d = an * d + b
        if abs(d) < tiny:
            d = tiny
        c = b + an / c
        if abs(c) < tiny:
            c = tiny
        d = 1.0 / d
        delta = d * c
        h *= delta
        if abs(delta - 1.0) < 1e-15:
            break
    q = math.exp(-xx + a * math.log(xx) - math.lgamma(a)) * h
    return min(1.0, max(0.0, q))


def exchange_experiment(funcs, rng, n):
    out = {}
    draws = {}
    lam_c = grid_translation_candidate(0, 2)
    for name in ["C20", "C20c", "P_T"]:
        fn = funcs[name]
        vals = []
        for i in range(n):
            x = rng.integers(0, 1 << 64, size=8, dtype=np.uint64)
            xb = b"".join(int(v).to_bytes(8, "little") for v in x)
            lxb = lam_c.apply_bytes(xb)
            fx = fn(xb)
            flx = fn(lxb)
            lfx = lam_c.apply_bytes(fx)
            vals.append(sum((a ^ b).bit_count() for a, b in zip(flx, lfx)))
        draws[name] = vals
        s = stats_mean_std(vals)
        s["input_distribution"] = "uniform 512-bit x sampled by 8 x uint64 from numpy PCG64"
        s["distance_definition"] = f"Hamming({name}(lambda(x)) XOR lambda({name}(x)))"
        out[name] = s
    # fixed binomial reference and goodness of fit for P_T
    pmf = [math.comb(512, k) / (1 << 512) for k in range(513)]
    ref_mean = 256.0
    ref_std = math.sqrt(128.0)
    vals = draws["P_T"]
    bins = []
    lo = 0
    cur_obs = 0
    cur_exp = 0.0
    for hi in range(32, 513, 16):
        for k in range(lo, hi):
            cur_obs += vals.count(k)
            cur_exp += n * pmf[k]
        if cur_exp >= 5 or hi == 512:
            if cur_exp > 0:
                bins.append((lo, hi - 1, cur_obs, cur_exp))
            lo, cur_obs, cur_exp = hi, 0, 0.0
    chi2 = sum((obs - exp) ** 2 / exp for _, _, obs, exp in bins)
    out["P_T"]["binomial_reference"] = {
        "mean": ref_mean,
        "std": ref_std,
        "mean_z": (out["P_T"]["mean"] - ref_mean) / (ref_std / math.sqrt(n)),
        "note": "For a random permutation and lambda(x)!=x, pi(lambda(x)) XOR lambda(pi(x)) is uniform over nonzero 512-bit differences up to O(1/2^512); binomial approximation error negligible.",
    }
    out["P_T"]["goodness_of_fit_binned"] = {
        "bins": [{"lo": lo, "hi": hi, "observed": obs, "expected": exp} for lo, hi, obs, exp in bins],
        "chi2": chi2,
        "df": len(bins) - 1,
        "p_value": chi2_sf(chi2, len(bins) - 1),
        "note": "same P_T sample as above; bins pooled to expected >=5; p-value is descriptive.",
    }
    return out


def stats_experiment(rng):
    out = {}
    funcs = {"C20": c20, "C20c": c20c, "P_T": p_t}
    out["lambda_exchange"] = exchange_experiment(funcs, rng, N_EXCHANGE)
    out["lambda_exchange"]["parameters"] = {"seed": SEED, "n_per_function": N_EXCHANGE, "lambda": "T_dr0_dc2"}

    # Unconditional output-bit bias of P_T on uniformly sampled inputs.
    counts = np.zeros(512, dtype=np.int64)
    ones_total = 0
    for _ in range(N_BIAS):
        x = rng.integers(0, 256, size=64, dtype=np.uint8).tobytes()
        y = p_t(x)
        bits = np.unpackbits(np.frombuffer(y, dtype=np.uint8), bitorder="little")
        counts += bits
        ones_total += int(bits.sum())
    probs = counts / N_BIAS
    chi2 = float(np.sum((counts - N_BIAS / 2.0) ** 2 / (N_BIAS / 4.0)))
    out["bit_bias"] = {
        "function": "P_T",
        "samples": N_BIAS,
        "overall_one_probability": ones_total / (N_BIAS * 512),
        "min_bit_probability": float(probs.min()),
        "max_bit_probability": float(probs.max()),
        "max_abs_deviation_from_half": float(np.max(np.abs(probs - 0.5))),
        "argmax_abs_deviation_bit_index": int(np.argmax(np.abs(probs - 0.5))),
        "chi_square": chi2,
        "df": 511,
        "chi_square_p_value": chi2_sf(chi2, 511),
        "note": "Uniform x through any fixed permutation is exactly uniform; therefore bit marginals have structural bias zero. This is a finite-sample sanity check, not a distinguisher search.",
    }

    # Random low-Hamming-weight input differences: fixed deltas, random x.
    low = {}
    for w in (1, 2, 3, 4):
        deltas = []
        for _ in range(N_AVALANCHE_DELTAS):
            pos = rng.choice(512, size=w, replace=False)
            v = 0
            for p in pos:
                v |= 1 << int(p)
            deltas.append(v)
        vals = []
        per_delta = []
        for dv in deltas:
            local = []
            for _ in range(N_AVALANCHE_X_PER_DELTA):
                x = int.from_bytes(rng.integers(0, 256, size=64, dtype=np.uint8).tobytes(), "little")
                a = b2i(p_t(i2b(x)))
                b = b2i(p_t(i2b(x ^ dv)))
                wt = (a ^ b).bit_count()
                vals.append(wt)
                local.append(wt)
            per_delta.append(sum(local) / len(local))
        s = stats_mean_std(vals)
        s["delta_hamming_weight"] = w
        s["n_deltas"] = N_AVALANCHE_DELTAS
        s["x_per_delta"] = N_AVALANCHE_X_PER_DELTA
        s["mean_z_vs_256"] = (s["mean"] - 256.0) / (math.sqrt(128.0) / math.sqrt(len(vals)))
        s["per_delta_mean_min"] = min(per_delta)
        s["per_delta_mean_max"] = max(per_delta)
        low[str(w)] = s
    out["low_weight_input_differences"] = low

    # All 512 single-bit positions, four random x each.
    per_pos = []
    vals_all = []
    for pos in range(512):
        dv = 1 << pos
        vals = []
        for _ in range(N_SINGLE_BIT_PER_POS):
            x = int.from_bytes(rng.integers(0, 256, size=64, dtype=np.uint8).tobytes(), "little")
            vals.append((b2i(p_t(i2b(x))) ^ b2i(p_t(i2b(x ^ dv)))).bit_count())
        vals_all += vals
        per_pos.append(sum(vals) / len(vals))
    out["all_single_bit_deltas"] = {
        "positions": 512,
        "x_per_position": N_SINGLE_BIT_PER_POS,
        "total_pairs": len(vals_all),
        "mean": float(np.mean(vals_all)),
        "std_pop": float(np.std(vals_all)),
        "min_position_mean": min(per_pos),
        "max_position_mean": max(per_pos),
        "position_mean_std": float(np.std(per_pos)),
        "note": "Very small per-position sample; exploratory, no multiple-comparison-adjusted claim.",
    }

    # Fixed points and short cycles: structured and seeded random starts.
    inputs = [
        ("zero", bytes(64)),
        ("all_ff", bytes([255]) * 64),
        ("ascending", bytes(range(64))),
        ("a5", bytes([0xA5]) * 64),
        ("RC0", RC0),
        ("RC1", RC1),
        ("RC0_xor_RC1", bytes(a ^ b for a, b in zip(RC0, RC1))),
        ("all_01", bytes([1]) * 64),
    ]
    for i in range(8):
        inputs.append((f"seeded_random_{i}", bytes(rng.integers(0, 256, size=64, dtype=np.uint8).tobytes())))
    fp = {"structured_and_random_inputs": [{"name": n, "hex": x.hex()} for n, x in inputs]}
    fixed_hits = []
    cycle_hits = []
    for label, fn in [("P_T", p_t), ("P_T_inverse", p_t_inv)]:
        for name, start in inputs:
            seen = {start}
            cur = start
            hit = None
            for step in range(1, N_CYCLE_STEPS + 1):
                cur = fn(cur)
                if cur in seen:
                    hit = {"name": name, "function": label, "cycle_detected_at_step": step, "cycle_length": step - 0 if cur == start else None}
                    break
                seen.add(cur)
            if hit:
                cycle_hits.append(hit)
    for name, x in inputs:
        if p_t(x) == x:
            fixed_hits.append({"function": "P_T", "name": name})
        if p_t_inv(x) == x:
            fixed_hits.append({"function": "P_T_inverse", "name": name})
    random_hits = 0
    for _ in range(N_FIXED_RANDOM):
        x = rng.integers(0, 256, size=64, dtype=np.uint8).tobytes()
        if p_t(x) == x:
            random_hits += 1
    fp["fixed_hits_in_probe_set"] = fixed_hits
    fp["random_fixed_hits"] = random_hits
    fp["random_fixed_trials"] = N_FIXED_RANDOM
    fp["cycle_hits"] = cycle_hits
    fp["cycle_steps_per_start"] = N_CYCLE_STEPS
    fp["note"] = "No hit is only a finite observation; a random 512-bit permutation is expected to have about one fixed point, not zero. Short-cycle absence cannot be inferred from this search."
    fp["rev0_zero_fixed_check"] = {
        "C20_of_zero_hex": c20(bytes(64)).hex(),
        "Lambda_of_zero_hex": lam(bytes(64)).hex(),
        "C20c_of_zero_hex": c20c(bytes(64)).hex(),
        "P_T_of_zero_hex": p_t(bytes(64)).hex(),
        "P_T_zero_is_fixed": p_t(bytes(64)) == bytes(64),
    }
    out["fixed_points_short_cycles"] = fp
    out["parameters"] = {"seed": SEED, "bit_bias_samples": N_BIAS, "low_weight": {"deltas_per_weight": N_AVALANCHE_DELTAS, "x_per_delta": N_AVALANCHE_X_PER_DELTA}}
    return out


def read_json(path):
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def review_vectors_and_lab(log):
    vec = read_json(ROOT / "docs" / "vectors-a2-t64.json")
    lab = read_json(ROOT / "review" / "t64lab" / "lab-results-rev1-full.json")
    checks = {}
    ak = bytes.fromhex(vec["kat"]["ak_hex"])
    h = hashlib.sha256(vec["kat"]["header_ascii"].encode("ascii")).digest()
    kin, kout = derive_keys(ak, h)
    x = bytes(range(64))
    checks["rc0_match"] = vec["algorithm"]["c20c"]["rc0_hex"] == RC0.hex()
    checks["rc1_match"] = vec["algorithm"]["c20c"]["rc1_hex"] == RC1.hex()
    checks["hfull_match"] = vec["kat"]["h_full_hex"] == h.hex()
    checks["kin_match"] = vec["kat"]["k_in_hex"] == kin.hex()
    checks["kout_match"] = vec["kat"]["k_out_hex"] == kout.hex()
    checks["kat_after_c20c_match"] = vec["kat"]["after_c20c_hex"] == c20c(x).hex()
    checks["kat_after_lambda_match"] = vec["kat"]["after_lambda_hex"] == lam(c20c(x)).hex()
    checks["kat_after_c20c_twice_match"] = vec["kat"]["after_c20c_twice_hex"] == p_t(x).hex()
    checks["kat_p_t_match"] = vec["kat"]["p_t_output_hex"] == p_t(x).hex()
    checks["kat_em_output_match"] = vec["kat"]["output_hex"] == (
        bytes(a ^ b for a, b in zip(p_t(bytes(a ^ b for a, b in zip(x, kin))), kout))
    ).hex()
    checks["kat_roundtrip"] = p_t_inv(p_t(x)) == x
    pv_ok = True
    for row in vec["public_permutation_vectors"]:
        v = bytes.fromhex(row["input_hex"])
        pv_ok &= row["c20_raw_output_hex"] == c20(v).hex()
        pv_ok &= row["c20c_output_hex"] == c20c(v).hex()
        pv_ok &= row["lambda_of_c20c_output_hex"] == lam(c20c(v)).hex()
        pv_ok &= row["p_t_output_hex"] == p_t(v).hex()
        pv_ok &= row["p_t_inverse_of_p_t_output_hex"] == p_t_inv(p_t(v)).hex()
    checks["public_permutation_vectors_match"] = pv_ok
    known = vec["symmetry_probes"]["known_column_rotation"]
    lamc = grid_translation_candidate(0, 2)
    checks["json_known_c20_commutes_value"] = c20(lamc.apply_bytes(x)) == lamc.apply_bytes(c20(x))
    checks["json_known_c20c_commutes_value"] = c20c(lamc.apply_bytes(x)) == lamc.apply_bytes(c20c(x))
    checks["json_known_lambda_commutes_value"] = lam(lamc.apply_bytes(x)) == lamc.apply_bytes(lam(x))
    checks["json_known_p_t_commutes_value"] = p_t(lamc.apply_bytes(x)) == lamc.apply_bytes(p_t(x))
    checks["json_known_c20_commutes_field_matches"] = known["c20_raw_commutes"] == checks["json_known_c20_commutes_value"]
    checks["json_known_c20c_commutes_field_matches"] = known["c20c_commutes"] == checks["json_known_c20c_commutes_value"]
    checks["json_known_lambda_commutes_field_matches"] = known["lambda_commutes"] == checks["json_known_lambda_commutes_value"]
    checks["json_known_p_t_commutes_field_matches"] = known["p_t_commutes"] == checks["json_known_p_t_commutes_value"]

    # Recomputed word-grid translation probe lists on the documented x.
    for fnname, fn, key in [
        ("C20", c20, "c20_raw_commuting_translations"),
        ("C20c", c20c, "c20c_commuting_translations"),
        ("Lambda", lam, "lambda_commuting_translations"),
        ("P_T", p_t, "p_t_commuting_translations"),
    ]:
        got = []
        for dr in range(4):
            for dc in range(4):
                if dr == 0 and dc == 0:
                    continue
                t = grid_translation_candidate(dr, dc)
                if fn(t.apply_bytes(x)) == t.apply_bytes(fn(x)):
                    got.append([dr, dc])
        checks[f"json_{key}_recomputed"] = got
        checks[f"json_{key}_claim_matches"] = vec["symmetry_probes"]["word_grid_translation_family"][key] == got
    checks["gf_basic_57x83"] = gf_mul(0x57, 0x83) == 0xC1
    checks["gf_basic_xtime80"] = ((0x80 << 1) & 0xFF) ^ 0x1B == 0x1B
    checks["fixed_probe_zero_p_t_match"] = vec["fixed_point_probes"]["rows"][0]["p_t_output_hex"] == p_t(bytes(64)).hex()

    # Independent recomputation of the reported lab statistics.
    av = lab["avalanche"]
    hist = av["histogram_bit_flips_0_to_512"]
    N = sum(hist)
    mean = sum(k * v for k, v in enumerate(hist)) / N
    var = sum(v * (k - mean) ** 2 for k, v in enumerate(hist)) / N
    avre = {
        "n": N,
        "mean": mean,
        "std_pop": math.sqrt(var),
        "min": min(k for k, v in enumerate(hist) if v),
        "max": max(k for k, v in enumerate(hist) if v),
        "reported_mean": av["mean_bit_flips"],
        "reported_std": av["stddev"],
        "matches": abs(mean - av["mean_bit_flips"]) < 1e-12 and abs(math.sqrt(var) - av["stddev"]) < 1e-12,
    }
    # Descriptive goodness-of-fit to Binomial(512,1/2), pooling to expected >=5.
    pmf = [math.comb(512, k) / (1 << 512) for k in range(513)]
    bins = []
    lo = obs = 0
    exp = 0.0
    for hi in range(16, 513, 16):
        for k in range(lo, hi):
            obs += hist[k]
            exp += N * pmf[k]
        if exp >= 5 or hi == 512:
            bins.append((lo, hi - 1, obs, exp))
            lo, obs, exp = hi, 0, 0.0
    avchi = sum((o - e) ** 2 / e for _, _, o, e in bins)
    avre["binomial_gof"] = {
        "bins": [{"lo": l, "hi": h, "observed": o, "expected": e} for l, h, o, e in bins],
        "chi2": avchi,
        "df": len(bins) - 1,
        "p_value_descriptive": chi2_sf(avchi, len(bins) - 1),
    }
    bb = lab["bit_bias"]
    counts = bb["bit_one_counts"]
    N2 = bb["samples"]
    probs = np.asarray(counts, dtype=np.float64) / N2
    chi2 = float(np.sum((np.asarray(counts) - N2 / 2.0) ** 2 / (N2 / 4.0)))
    bbre = {
        "samples": N2,
        "overall_one_probability": sum(counts) / (N2 * 512),
        "min_probability": float(probs.min()),
        "max_probability": float(probs.max()),
        "max_abs_deviation": float(np.max(np.abs(probs - 0.5))),
        "argmax_bit_index": int(np.argmax(np.abs(probs - 0.5))),
        "chi2": chi2,
        "df": 511,
        "p_value_descriptive": chi2_sf(chi2, 511),
        "reported_chi2": bb["chi_square"],
        "reported_max_abs_deviation": bb["max_abs_deviation_from_half"],
        "roughly_consistent": abs(chi2 - bb["chi_square"]) < 1e-7,
    }
    checks["lab_avalanche_recomputed"] = avre
    checks["lab_bit_bias_recomputed"] = bbre
    checks["lab_fixed_probes_only_four"] = len(lab["fixed_points"]["probes"]) == 4
    checks["lab_g3_incomplete_disclaimer_present"] = bool(lab.get("g3_not_completed")) and "not" in lab.get("disclaimer", "").lower()
    checks["json_status_experimental"] = "EXPERIMENTAL" in vec.get("status", "")
    checks["all_boolean_checks_pass"] = all(
        v is True for k, v in checks.items()
        if isinstance(v, bool) and not k.endswith("_value")
    )
    log("review: all_boolean_checks_pass=%s" % checks["all_boolean_checks_pass"])
    return checks


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(HERE / "g3_structure_results.json"))
    ap.add_argument("--log", default=str(HERE / "g3_structure_run.log"))
    args = ap.parse_args()
    log_lines = []

    def log(s):
        line = f"{time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())} {s}"
        print(line, flush=True)
        log_lines.append(line)

    t0 = time.time()
    log("G3 structure script start; Python %s; numpy %s; cwd=%s" % (sys.version.split()[0], np.__version__, Path.cwd()))
    log("seed=0x%x N_EXCHANGE=%d N_BIAS=%d N_AVALANCHE_PER_WEIGHT=%d" % (SEED, N_EXCHANGE, N_BIAS, N_AVALANCHE_PER_WEIGHT))
    rng = np.random.default_rng(SEED)
    structure = task_structure(log)
    log("structure part done %.2fs" % (time.time() - t0))
    statistics = stats_experiment(rng)
    log("statistics part done %.2fs" % (time.time() - t0))
    review = review_vectors_and_lab(log)
    log("review part done %.2fs" % (time.time() - t0))
    result = {
        "schema": "argoseal-g3-t64-2-structure-v1",
        "candidate": "T64-2/TEM-512 rev.1",
        "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "seed": SEED,
        "command": "python review/g3/structure/g3_structure.py",
        "scope_note": "Finite structural probes and measurements only; no security conclusion.",
        "structure": structure,
        "statistics": statistics,
        "review_vectors_and_lab": review,
        "runtime_seconds": time.time() - t0,
    }
    with open(args.out, "w", encoding="utf-8", newline="\n") as f:
        json.dump(result, f, indent=2, ensure_ascii=False)
        f.write("\n")
    log("wrote %s in %.2fs" % (args.out, time.time() - t0))
    with open(args.log, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(log_lines) + "\n")


if __name__ == "__main__":
    main()
