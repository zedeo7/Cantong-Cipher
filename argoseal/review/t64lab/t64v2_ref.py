#!/usr/bin/env python3
"""Independent reference for the EXPERIMENTAL T64-2 / TEM-512 transform.

Written separately from the Go implementation in t64_2.go, directly from
docs/SPEC-A2.md §3 step 6 and §5. It uses only the Python standard library
(manual HKDF, nested-list GF(2^8) tensor arithmetic) and is intentionally not
performance-oriented. It produces docs/vectors-a2-t64.json.

No statement here is a security claim. T64-2 remains unvalidated beyond the
automated checks recorded in review/A2_T64_2_VALIDATION.md.
"""

import argparse
import functools
import hashlib
import hmac
import json
import operator

MASK32 = 0xFFFFFFFF
BLOCK = 64
AK_HEX = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
HEADER_ASCII = "ArgoSeal A2 T64-2 KAT header"
P_BYTES = bytes.fromhex("0005000200010001")
LABEL_IN = b"ARGSEAL3/tensor64-v2/key-in/v1\x00"
LABEL_OUT = b"ARGSEAL3/tensor64-v2/key-out/v1\x00"
PERM_CONST_DOMAIN = b"ARGSEAL3/tensor64-v2/perm-const/v1\x00"
# rev.1 public permutation constants: SHAKE256(domain, 128 output bytes).
_RC = hashlib.shake_256(PERM_CONST_DOMAIN).digest(128)
RC0 = _RC[:64]
RC1 = _RC[64:128]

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


def gf_mul(a, b):
    """GF(2^8) multiply modulo 0x11B (bit-serial, independent of MDS tables)."""
    result = 0
    while b:
        if b & 1:
            result ^= a
        carry = a & 0x80
        a = (a << 1) & 0xFF
        if carry:
            a ^= 0x1B
        b >>= 1
    return result


def rotl32(x, n):
    return ((x << n) | (x >> (32 - n))) & MASK32


def rotr32(x, n):
    return ((x >> n) | (x << (32 - n))) & MASK32


def qr(w, a, b, c, d):
    """ChaCha QuarterRound in place on word list w."""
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
    """Inverse of qr, undoing every step in reverse order."""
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


COLUMNS = [(0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15)]
DIAGONALS = [(0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14)]


def c20(x):
    assert len(x) == BLOCK
    w = [int.from_bytes(x[4 * i : 4 * i + 4], "little") for i in range(16)]
    for _ in range(10):
        for q in COLUMNS:
            qr(w, *q)
        for q in DIAGONALS:
            qr(w, *q)
    return b"".join(v.to_bytes(4, "little") for v in w)


def c20_inverse(x):
    assert len(x) == BLOCK
    w = [int.from_bytes(x[4 * i : 4 * i + 4], "little") for i in range(16)]
    for _ in range(10):
        for q in reversed(DIAGONALS):
            qr_inv(w, *q)
        for q in reversed(COLUMNS):
            qr_inv(w, *q)
    return b"".join(v.to_bytes(4, "little") for v in w)


def to_tensor(x):
    return [[list(x[16 * i + 4 * j : 16 * i + 4 * j + 4]) for j in range(4)] for i in range(4)]


def from_tensor(t):
    return bytes(t[i][j][k] for i in range(4) for j in range(4) for k in range(4))


def linear_mode(t, mode, matrix):
    out = [[[0 for _ in range(4)] for _ in range(4)] for _ in range(4)]
    if mode == 0:
        for j in range(4):
            for k in range(4):
                for i in range(4):
                    out[i][j][k] = 0
                    for l in range(4):
                        out[i][j][k] ^= gf_mul(matrix[i][l], t[l][j][k])
    elif mode == 1:
        for i in range(4):
            for k in range(4):
                for j in range(4):
                    out[i][j][k] = 0
                    for l in range(4):
                        out[i][j][k] ^= gf_mul(matrix[j][l], t[i][l][k])
    elif mode == 2:
        for i in range(4):
            for j in range(4):
                for k in range(4):
                    out[i][j][k] = 0
                    for l in range(4):
                        out[i][j][k] ^= gf_mul(matrix[k][l], t[i][j][l])
    else:
        raise ValueError(mode)
    return out


def sigma(x):
    out = bytearray(BLOCK)
    for n in range(BLOCK):
        out[(5 * n + 17) % 64] = x[n]
    return bytes(out)


def sigma_inverse(y):
    return bytes(y[(5 * n + 17) % 64] for n in range(BLOCK))


def lam(x):
    t = to_tensor(x)
    for mode in (0, 1, 2):
        t = linear_mode(t, mode, M)
    return sigma(from_tensor(t))


def lam_inverse(y):
    x = sigma_inverse(y)
    t = to_tensor(x)
    for mode in (2, 1, 0):
        t = linear_mode(t, mode, M_INV)
    return from_tensor(t)


def c20c(x):
    """rev.1 wrapped public permutation: C20(x xor RC0) xor RC1."""
    inner = c20(bytes(u ^ v for u, v in zip(x, RC0)))
    return bytes(a ^ b for a, b in zip(inner, RC1))


def c20c_inverse(y):
    """Inverse of c20c: C20^{-1}(y xor RC1) xor RC0."""
    inner = c20_inverse(bytes(u ^ v for u, v in zip(y, RC1)))
    return bytes(a ^ b for a, b in zip(inner, RC0))


def p_t(x):
    return c20c(lam(c20c(x)))


def p_t_inverse(y):
    return c20c_inverse(lam_inverse(c20c_inverse(y)))


def hkdf_sha512(ikm, salt, info, length=64):
    prk = hmac.new(salt, ikm, hashlib.sha512).digest()
    okm = b""
    t = b""
    counter = 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha512).digest()
        okm += t
        counter += 1
    return okm[:length]


def derive(ak, h_full):
    return (
        hkdf_sha512(ak, h_full, LABEL_IN + P_BYTES, 64),
        hkdf_sha512(ak, h_full, LABEL_OUT + P_BYTES, 64),
    )


def em_encrypt(k_in, k_out, x):
    return bytes(a ^ b for a, b in zip(p_t(bytes(a ^ b for a, b in zip(x, k_in))), k_out))


def em_decrypt(k_in, k_out, y):
    return bytes(a ^ b for a, b in zip(p_t_inverse(bytes(a ^ b for a, b in zip(y, k_out))), k_in))


def apply_frame(k_in, k_out, frame, inverse=False):
    out = bytearray(frame)
    fn = em_decrypt if inverse else em_encrypt
    for off in range(0, len(frame) - len(frame) % 64, 64):
        out[off : off + 64] = fn(k_in, k_out, bytes(out[off : off + 64]))
    return bytes(out)


def grid_translation(x, dr, dc):
    """Move the 32-bit word at grid position (r,c) to (r+dr,c+dc) mod 4."""
    out = bytearray(64)
    for r in range(4):
        for c in range(4):
            src = 4 * (4 * r + c)
            rr = (r + dr) % 4
            cc = (c + dc) % 4
            dst = 4 * (4 * rr + cc)
            out[dst : dst + 4] = x[src : src + 4]
    return bytes(out)


def public_vectors():
    inputs = {
        "zero": bytes(64),
        "all_ff": bytes([0xFF]) * 64,
        "ascending": bytes(range(64)),
        "a5": bytes([0xA5]) * 64,
    }
    rows = []
    for name, x in inputs.items():
        c_raw = c20(x)
        c2 = c20c(x)
        t = lam(c2)
        pt = c20c(t)
        rows.append(
            {
                "name": name,
                "input_hex": x.hex(),
                "c20_raw_output_hex": c_raw.hex(),
                "c20_raw_inverse_of_output_hex": c20_inverse(c_raw).hex(),
                "c20c_output_hex": c2.hex(),
                "c20c_inverse_of_output_hex": c20c_inverse(c2).hex(),
                "lambda_of_c20c_output_hex": t.hex(),
                "lambda_inverse_of_lambda_of_c20c_output_hex": lam_inverse(t).hex(),
                "p_t_output_hex": pt.hex(),
                "p_t_inverse_of_p_t_output_hex": p_t_inverse(pt).hex(),
            }
        )
    return rows


def fixed_point_probes():
    inputs = {
        "zero": bytes(64),
        "all_ff": bytes([0xFF]) * 64,
        "ascending": bytes(range(64)),
        "a5": bytes([0xA5]) * 64,
    }
    rows = []
    for name, x in inputs.items():
        c_raw = c20(x)
        c2 = c20c(x)
        pt = p_t(x)
        rows.append(
            {
                "name": name,
                "input_hex": x.hex(),
                "c20_raw_output_hex": c_raw.hex(),
                "c20_raw_fixes_input": c_raw == x,
                "c20c_output_hex": c2.hex(),
                "c20c_fixes_input": c2 == x,
                "p_t_output_hex": pt.hex(),
                "p_t_fixes_input": pt == x,
            }
        )
    return {
        "sample_kind": "four structured inputs (zero, all_ff, ascending, a5); NOT an exhaustive fixed-point search",
        "rev0_observation": "rev.0 had C20(0)=0 because raw C20 has no constants; Lambda(0)=0, hence P_T(0)=0. This was the motivating finding for rev.1 and is not a property of the rev.1 P_T.",
        "rows": rows,
    }


def _commuting_translations(fn, x):
    return [
        [dr, dc]
        for dr in range(4)
        for dc in range(4)
        if (dr != 0 or dc != 0)
        and fn(grid_translation(x, dr, dc)) == grid_translation(fn(x), dr, dc)
    ]


def symmetry_probes():
    x = bytes(range(64))
    # Known ChaCha column-rotation invariant: cyclically shift the four
    # 128-bit columns by two positions (columns 0<->2, 1<->3). In word-grid
    # terms output word (r,c) = input word (r,(c+2) mod 4), i.e. dr=0, dc=2.
    dc = 2
    lx = grid_translation(x, 0, dc)
    known = {
        "dr": 0,
        "dc": dc,
        "definition": "cyclically shift the four 128-bit columns by two positions in every row: output word (r,c) = input word (r,(c+2) mod 4); equivalently swap columns 0<->2 and 1<->3",
        "x_hex": x.hex(),
        "lambda_x_hex": lx.hex(),
        "c20_raw_commutes": c20(lx) == grid_translation(c20(x), 0, dc),
        "c20_raw_of_lambda_x_hex": c20(lx).hex(),
        "lambda_of_c20_raw_x_hex": grid_translation(c20(x), 0, dc).hex(),
        "c20c_commutes": c20c(lx) == grid_translation(c20c(x), 0, dc),
        "c20c_of_lambda_x_hex": c20c(lx).hex(),
        "lambda_of_c20c_x_hex": grid_translation(c20c(x), 0, dc).hex(),
        "lambda_commutes": lam(lx) == grid_translation(lam(x), 0, dc),
        "lambda_of_lambda_x_hex": lam(lx).hex(),
        "lambda_of_lambda_x_expected_hex": grid_translation(lam(x), 0, dc).hex(),
        "p_t_commutes": p_t(lx) == grid_translation(p_t(x), 0, dc),
        "p_t_of_lambda_x_hex": p_t(lx).hex(),
        "lambda_of_p_t_x_hex": grid_translation(p_t(x), 0, dc).hex(),
    }
    return {
        "word_grid_translation_family": {
            "definition": "for (dr,dc) in Z4xZ4, move the 32-bit word at grid position (r,c) to (r+dr,c+dc) mod 4; word index = 4*r+c, little-endian",
            "sample_input_hex": x.hex(),
            "c20_raw_commuting_translations": _commuting_translations(c20, x),
            "c20c_commuting_translations": _commuting_translations(c20c, x),
            "lambda_commuting_translations": _commuting_translations(lam, x),
            "p_t_commuting_translations": _commuting_translations(p_t, x),
        },
        "known_column_rotation": known,
    }


def build_document():
    ak = bytes.fromhex(AK_HEX)
    h_full = hashlib.sha256(HEADER_ASCII.encode("ascii")).digest()
    k_in, k_out = derive(ak, h_full)
    x = bytes(range(64))
    assert c20_inverse(c20(x)) == x
    assert c20c_inverse(c20c(x)) == x
    assert lam_inverse(lam(x)) == x
    assert p_t_inverse(p_t(x)) == x
    assert em_decrypt(k_in, k_out, em_encrypt(k_in, k_out, x)) == x
    assert p_t(bytes(64)) != bytes(64)

    c2 = c20c(x)
    l = lam(c2)
    p = c20c(l)
    y = em_encrypt(k_in, k_out, x)

    doc = {
        "schema": "argoseal-a2-t64-vectors-v1",
        "revision": "rev.1",
        "status": "EXPERIMENTAL / research candidate only; these vectors are consistency checks, not a security claim",
        "spec": "docs/SPEC-A2.md §3 step 6, §5 plus candidate revision rev.1 (public C20c constants)",
        "source": "review/t64lab/t64v2_ref.py (independent Python standard-library reference)",
        "revision_history": [
            {
                "revision": "rev.0",
                "public_permutation": "C20(Lambda_tensor(C20(X)))",
                "note": "Initial SPEC-A2 §5 candidate. Both implementations found C20(0)=0 (raw ChaCha permutation has no constants), Lambda(0)=0 and hence P_T(0)=0. Its KAT/output values are obsolete and must not be used for rev.1.",
            },
            {
                "revision": "rev.1",
                "public_permutation": "C20c(Lambda_tensor(C20c(X))), C20c(X) = C20(X xor RC0) xor RC1",
                "note": "Public constant masks added only to the public permutation. EM, frame semantics, P_t64, HKDF labels and hence K_in/K_out are unchanged; T64-2 output/KAT change.",
            },
        ],
        "algorithm": {
            "name": "T64-2 / TEM-512",
            "revision": "rev.1",
            "block_bytes": 64,
            "suite_id": 5,
            "transform_id": 2,
            "P_t64_hex": P_BYTES.hex(),
            "c20": {
                "description": "raw ChaCha permutation, no constants/key/counter/feed-forward; kept as a public subcomponent",
                "rounds": 20,
                "double_rounds": 10,
                "word_bits": 32,
                "byte_order": "little-endian words",
                "quarter_round": "a+=b; d^=a; d=rotl(d,16); c+=d; b^=c; b=rotl(b,12); a+=b; d^=a; d=rotl(d,8); c+=d; b^=c; b=rotl(b,7); additions mod 2^32",
                "columns": [list(q) for q in COLUMNS],
                "diagonals": [list(q) for q in DIAGONALS],
            },
            "c20c": {
                "description": "rev.1 wrapped public permutation",
                "encrypt": "C20c(X) = C20(X xor RC0) xor RC1",
                "decrypt": "C20c^{-1}(Y) = C20^{-1}(Y xor RC1) xor RC0",
                "constant_domain_hex": PERM_CONST_DOMAIN.hex(),
                "constant_definition": "RC = SHAKE256(ASCII label 'ARGSEAL3/tensor64-v2/perm-const/v1' || 0x00, 128 bytes); RC0=RC[0:64], RC1=RC[64:128]",
                "rc0_hex": RC0.hex(),
                "rc1_hex": RC1.hex(),
            },
            "lambda_tensor": {
                "field_polynomial": "x^8+x^4+x^3+x+1 (0x11B)",
                "flat_index": "16*i+4*j+k",
                "mds": M,
                "mds_inverse": M_INV,
                "mode_order": [0, 1, 2],
                "sigma": "sigma(n) = (5*n+17) mod 64; Y[sigma(n)] = X[n]",
                "inverse_mode_order": [2, 1, 0],
            },
            "p_t": "C20c(Lambda_tensor(C20c(X)))",
            "p_t_inverse": "C20c^{-1}(Lambda_tensor^{-1}(C20c^{-1}(Y)))",
            "em": {
                "encrypt": "P_T(X xor K_in) xor K_out",
                "decrypt": "P_T^{-1}(Y xor K_out) xor K_in",
                "frame": "transform each complete 64-byte block in order; copy 1..63-byte tail verbatim",
            },
            "hkdf": {
                "hash": "SHA-512",
                "ikm": "AK (32 bytes)",
                "salt": "H_full (32-byte SHA-256 of complete Header)",
                "info": "label including trailing NUL byte, followed by P_t64 bytes",
                "L": 64,
                "key_in_label": "ARGSEAL3/tensor64-v2/key-in/v1\\x00",
                "key_out_label": "ARGSEAL3/tensor64-v2/key-out/v1\\x00",
            },
        },
        "kat": {
            "name": "T64-2 KAT rev.1 (SPEC-A2 §5.2 inputs, revised public permutation)",
            "ak_hex": ak.hex(),
            "header_ascii": HEADER_ASCII,
            "h_full_definition": 'SHA-256(ASCII("ArgoSeal A2 T64-2 KAT header"))',
            "h_full_hex": h_full.hex(),
            "p_t64_hex": P_BYTES.hex(),
            "info_in_hex": (LABEL_IN + P_BYTES).hex(),
            "info_out_hex": (LABEL_OUT + P_BYTES).hex(),
            "k_in_hex": k_in.hex(),
            "k_out_hex": k_out.hex(),
            "input_hex": x.hex(),
            "after_c20c_hex": c2.hex(),
            "after_lambda_hex": l.hex(),
            "after_c20c_twice_hex": p.hex(),
            "p_t_input_hex": x.hex(),
            "p_t_output_hex": p.hex(),
            "p_t_inverse_output_hex": p_t_inverse(p).hex(),
            "output_hex": y.hex(),
            "decrypt_output_hex": em_decrypt(k_in, k_out, y).hex(),
        },
        "public_permutation_vectors": public_vectors(),
        "fixed_point_probes": fixed_point_probes(),
        "symmetry_probes": symmetry_probes(),
        "gf_basic_examples": {
            "0x57_times_0x83_hex": "c1",
            "xtime_0x80_hex": "1b",
            "m_times_m_inverse_is_identity": all(
                functools.reduce(
                    operator.xor,
                    (gf_mul(M[i][k], M_INV[k][j]) for k in range(4)),
                    0,
                )
                == (1 if i == j else 0)
                for i in range(4)
                for j in range(4)
            ),
        },
    }
    return doc


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", help="write JSON document to this path")
    args = ap.parse_args()
    doc = build_document()
    text = json.dumps(doc, indent=2, ensure_ascii=False) + "\n"
    if args.out:
        with open(args.out, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
        print("wrote", args.out)
    else:
        print(text, end="")


if __name__ == "__main__":
    main()
