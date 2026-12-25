#!/usr/bin/env python3
"""Independent pure-Python implementation and check of the T64-1 tensor layer.

Written from docs/SPEC-T1.md section 5 and design-t1/01-tensor-design.md section
3 only.  It does not call or translate the Go implementation: GF(2^8), the AES
S-box (from its field definition), M/M^-1, Lambda, pi_r and T64-1 are all
rebuilt here.  The Go source is read only to cross-check its hard-coded KAT
literals and S-box tables against these independent values.

Checks:
  * GF basic examples (0x57*0x83=0xC1, 0x53^-1=0xCA, xtime(0x57)=0xAE),
  * S(0x53)=0xED, S(0x00)=0x63, S(0xFF)=0x16, S/S^-1 inverse for all 256,
  * M*M^-1 = I and M*(DB,13,53,45)=(8E,4D,A1,BC), M^-1 inverse,
  * Lambda^-1(Lambda(X))=X on deterministic samples,
  * pi_r/pi_r^-1 for all r=0..15, n=0..63,
  * H, TK, C[0:16], round keys, KAT input 00..3f -> expected 64-byte output,
    and inverse of that output,
  * full-round round-trips for lengths 0..200 (tail unchanged; no padding),
  * t1_tensor_test.go KAT literals and t1_tensor.go S-box tables match.

Usage: python verify_t64.py      (exit 0 = all checks passed)
"""
import hashlib
import hmac
import random
import re
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
TENSOR_GO = ROOT / "t1_tensor.go"
TENSOR_TEST = ROOT / "t1_tensor_test.go"


def be16(x):
    return struct.pack(">H", x)


def xtime(a):
    a <<= 1
    if a & 0x100:
        a ^= 0x11B
    return a & 0xFF


def gf_mul(a, b):
    res = 0
    for _ in range(8):
        if b & 1:
            res ^= a
        b >>= 1
        a = xtime(a)
    return res


def gf_pow(a, n):
    res = 1
    base = a
    while n:
        if n & 1:
            res = gf_mul(res, base)
        base = gf_mul(base, base)
        n >>= 1
    return res


def gf_inv(a):
    return 0 if a == 0 else gf_pow(a, 254)


def rotl8(x, n):
    return ((x << n) | (x >> (8 - n))) & 0xFF


def sbox_byte(x):
    u = gf_inv(x)
    return u ^ rotl8(u, 1) ^ rotl8(u, 2) ^ rotl8(u, 3) ^ rotl8(u, 4) ^ 0x63


SBOX = [sbox_byte(x) for x in range(256)]
INV_SBOX = [0] * 256
for _x, _y in enumerate(SBOX):
    INV_SBOX[_y] = _x

M = [[0x02, 0x03, 0x01, 0x01],
     [0x01, 0x02, 0x03, 0x01],
     [0x01, 0x01, 0x02, 0x03],
     [0x03, 0x01, 0x01, 0x02]]
M_INV = [[0x0E, 0x0B, 0x0D, 0x09],
         [0x09, 0x0E, 0x0B, 0x0D],
         [0x0D, 0x09, 0x0E, 0x0B],
         [0x0B, 0x0D, 0x09, 0x0E]]

L2_T64_KEY = b"ARGSEAL2/tensor64/key/v1\x00"
L2_T64_RK = b"ARGSEAL2/tensor64/round-keys/v1\x00"
L2_T64_CONST = b"ARGSEAL2/tensor64/round-constants/v1\x00"
P = bytes.fromhex("0003000100100001")


def mat_mul(a, b):
    return [[_xor_sum(gf_mul(a[i][k], b[k][j]) for k in range(4)) for j in range(4)] for i in range(4)]


def mat_vec(a, v):
    return [_xor_sum(gf_mul(a[i][j], v[j]) for j in range(4)) for i in range(4)]


def _xor_sum(xs):
    r = 0
    for x in xs:
        r ^= x
    return r


def mix_mode(b, mode, mat):
    out = [0] * 64
    for i in range(4):
        for j in range(4):
            for k in range(4):
                s = 0
                for a in range(4):
                    if mode == 0:
                        si, sj, sk = a, j, k
                        c = mat[i][a]
                    elif mode == 1:
                        si, sj, sk = i, a, k
                        c = mat[j][a]
                    else:
                        si, sj, sk = i, j, a
                        c = mat[k][a]
                    s ^= gf_mul(c, b[16 * si + 4 * sj + sk])
                out[16 * i + 4 * j + k] = s
    return out


def lam(x):
    y = list(x)
    for mode in (0, 1, 2):
        y = mix_mode(y, mode, M)
    return y


def lam_inv(x):
    y = list(x)
    for mode in (2, 1, 0):
        y = mix_mode(y, mode, M_INV)
    return y


def pi(r, n):
    return (5 * n + 17 * (r + 1)) % 64


def pi_inv(r, m):
    return (13 * (m - 17 * (r + 1))) % 64


def pi_apply(x, r):
    y = [0] * 64
    for n in range(64):
        y[pi(r, n)] = x[n]
    return y


def pi_inv_apply(y, r):
    # (pi_r^-1(Y))[n] = Y[pi_r(n)]
    return [y[pi(r, n)] for n in range(64)]


def hkdf_extract(salt, ikm):
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def hkdf_expand(prk, info, length):
    t = b""
    okm = b""
    counter = 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha256).digest()
        okm += t
        counter += 1
    return okm[:length]


def expand_keys(dek, h):
    tk = hkdf_expand(hkdf_extract(h, dek), L2_T64_KEY + P, 32)
    okm = hkdf_expand(tk, L2_T64_RK + P, 18 * 64)
    constants = hashlib.shake_256(L2_T64_CONST + be16(16) + be16(1)).digest(64 * 16)
    pre = okm[0:64]
    post = okm[17 * 64:18 * 64]
    rk = []
    for r in range(16):
        kb = okm[(r + 1) * 64:(r + 2) * 64]
        cb = constants[r * 64:(r + 1) * 64]
        rk.append(bytes(a ^ b for a, b in zip(kb, cb)))
    return {"tk": tk, "okm": okm, "constants": constants, "pre": pre, "post": post, "rk": rk}


def t64_forward(x, keys):
    if len(x) != 64:
        raise ValueError("T64-1 operates on 64-byte blocks")
    v = [a ^ b for a, b in zip(x, keys["pre"])]
    for r in range(16):
        v = [SBOX[a] for a in v]
        v = lam(v)
        v = pi_apply(v, r)
        v = [a ^ b for a, b in zip(v, keys["rk"][r])]
    v = [a ^ b for a, b in zip(v, keys["post"])]
    return bytes(v)


def t64_inverse(x, keys):
    if len(x) != 64:
        raise ValueError("T64-1 operates on 64-byte blocks")
    v = [a ^ b for a, b in zip(x, keys["post"])]
    for r in range(15, -1, -1):
        v = [a ^ b for a, b in zip(v, keys["rk"][r])]
        v = pi_inv_apply(v, r)
        v = lam_inv(v)
        v = [INV_SBOX[a] for a in v]
    v = [a ^ b for a, b in zip(v, keys["pre"])]
    return bytes(v)


def frame_forward(data, keys):
    out = bytearray(data)  # tail stays unchanged; no padding
    for off in range(0, len(data) - (len(data) % 64), 64):
        out[off:off + 64] = t64_forward(data[off:off + 64], keys)
    return bytes(out)


def frame_inverse(data, keys):
    out = bytearray(data)
    for off in range(0, len(data) - (len(data) % 64), 64):
        out[off:off + 64] = t64_inverse(data[off:off + 64], keys)
    return bytes(out)


def parse_go_byte_table(src, var):
    m = re.search(r"var\s+" + var + r"\s*=\s*\[256\]byte\{(.*?)\n\}", src, re.S)
    if not m:
        return None
    return bytes(int(x, 16) for x in re.findall(r"0x([0-9a-fA-F]{2})", m.group(1)))


def main():
    failures = []

    def check(cond, msg):
        if cond:
            print("  PASS  " + msg)
        else:
            print("  FAIL  " + msg)
            failures.append(msg)

    tensor_go = TENSOR_GO.read_text(encoding="utf-8")
    tensor_test = TENSOR_TEST.read_text(encoding="utf-8")

    print("== GF(2^8) basics ==")
    check(gf_mul(0x57, 0x83) == 0xC1 and gf_mul(0x83, 0x57) == 0xC1, "0x57 * 0x83 = 0xC1 (both orders)")
    check(gf_mul(0x53, 0xCA) == 1 and gf_inv(0x53) == 0xCA, "0x53^-1 = 0xCA")
    check(xtime(0x57) == 0xAE, "xtime(0x57) = 0xAE")
    check(all(gf_mul(x, gf_inv(x)) == 1 for x in range(1, 256)), "a * a^-1 = 1 for every non-zero byte")

    print("\n== AES S-box from its GF definition ==")
    check(SBOX[0x00] == 0x63 and SBOX[0x53] == 0xED and SBOX[0xFF] == 0x16,
          "S(0x00)=0x63, S(0x53)=0xED, S(0xFF)=0x16")
    check(all(INV_SBOX[SBOX[x]] == x and SBOX[INV_SBOX[x]] == x for x in range(256)),
          "S^-1(S(x))=x and S(S^-1(x))=x for all 256 bytes")
    go_s = parse_go_byte_table(tensor_go, "t64TensorSBox")
    go_sinv = parse_go_byte_table(tensor_go, "t64TensorInvSBox")
    check(go_s == bytes(SBOX), "t1_tensor.go t64TensorSBox table == independently derived S-box (256 bytes)")
    check(go_sinv == bytes(INV_SBOX), "t1_tensor.go t64TensorInvSBox table == independently derived inverse")
    # Known FIPS 197 first/last rows sanity.
    check(bytes(SBOX[:8]) == bytes.fromhex("637c777bf26b6fc5")
          and bytes(SBOX[240:248]) == bytes.fromhex("8ca1890dbfe64268")
          and bytes(SBOX[248:]) == bytes.fromhex("41992d0fb054bb16"),
          "S-box matches FIPS 197 first/last row values")
    check("0x63, 0x7c, 0x77, 0x7b" in tensor_go and "0x17, 0x2b, 0x04, 0x7e" in tensor_go,
          "Go table literals visible as expected")

    print("\n== M / M^-1 and Lambda ==")
    ident = [[1 if i == j else 0 for j in range(4)] for i in range(4)]
    check(mat_mul(M, M_INV) == ident and mat_mul(M_INV, M) == ident, "M * M^-1 = M^-1 * M = I_4")
    check(mat_vec(M, [0xDB, 0x13, 0x53, 0x45]) == [0x8E, 0x4D, 0xA1, 0xBC],
          "M * (DB,13,53,45)^T = (8E,4D,A1,BC)^T")
    check(mat_vec(M_INV, [0x8E, 0x4D, 0xA1, 0xBC]) == [0xDB, 0x13, 0x53, 0x45],
          "M^-1 * (8E,4D,A1,BC)^T = (DB,13,53,45)^T")
    check(mat_mul(M_INV, M) == ident, "M^-1 is the inverse of M")
    rng = random.Random(20261225)
    ok_lam = True
    for _ in range(32):
        x = [rng.randrange(256) for _ in range(64)]
        if lam_inv(lam(x)) != x or lam(lam_inv(x)) != x:
            ok_lam = False
    check(ok_lam, "Lambda^-1(Lambda(X)) = X and Lambda(Lambda^-1(X)) = X on 32 random 64-byte states")

    print("\n== coordinate permutations pi_r ==")
    ok = True
    for r in range(16):
        seen = set()
        for n in range(64):
            m = pi(r, n)
            seen.add(m)
            if pi_inv(r, m) != n or pi(r, pi_inv(r, n)) != n:
                ok = False
        if len(seen) != 64:
            ok = False
    check(ok, "pi_r is a bijection and pi_r^-1(pi_r(n)) = pi_r(pi_r^-1(n)) = n for all r=0..15, n=0..63")
    check(pi(0, 0) == 17 and pi_inv(0, 17) == 0 and pi(15, 63) == (5 * 63 + 17 * 16) % 64,
          "pi_0(0)=17; pi_15(63) follows (5n+17(r+1)) mod 64")

    print("\n== T64-1 KAT (design-t1 section 3.9 / t1_tensor_test.go) ==")
    h = hashlib.sha256(b"ArgoSeal-T1 design KAT header").digest()
    check(h.hex() == "9cf6168c2a17c44b7a3342596ea9cda2d16e3c36bed7e87e8bdcc83d458c5834",
          "H = SHA-256('ArgoSeal-T1 design KAT header') = 9cf616...5834")
    dek = bytes(range(32))
    keys = expand_keys(dek, h)
    print("  TK       = %s" % keys["tk"].hex())
    print("  C[0:16]  = %s" % keys["constants"][:16].hex())
    print("  K_pre    = %s" % keys["pre"].hex())
    print("  K_post   = %s" % keys["post"].hex())
    check(keys["tk"].hex() == "e6739bae8cf55c5af48836858f612fd20ad13aecff83875d72b583b891bf964a",
          "HKDF TK = e6739bae...1bf964a")
    check(keys["constants"][:16].hex() == "03732ab9ebef8cda6c60af6b972fb0bb",
          "SHAKE256 round constants C[0:16] = 03732ab9...2fb0bb")
    check(len(keys["okm"]) == 18 * 64 and len(keys["pre"]) == 64 and len(keys["post"]) == 64
          and len(keys["rk"]) == 16 and all(len(k) == 64 for k in keys["rk"]),
          "OKM = 1152 bytes: K_pre, 16 round keys, K_post")
    check(all(keys["rk"][r] == bytes(a ^ b for a, b in zip(keys["okm"][(r + 1) * 64:(r + 2) * 64],
                                                            keys["constants"][r * 64:(r + 1) * 64])) for r in range(16)),
          "round key K_r XOR C_r folded correctly (independent K_r from OKM)")
    inp = bytes(range(64))
    out = t64_forward(inp, keys)
    want = bytes.fromhex("deb205865d746823c6f3c41d206d04975e3c95680e9ebc7186f2b21b74326209"
                         "19ee18bab624d350934018dc8601102691dfe9e1e184c7e0651bf6a65e933842")
    print("  T64(00..3f) = %s" % out.hex())
    check(out == want, "T64 forward KAT output = DEB20586...E933842")
    check(t64_inverse(want, keys) == inp, "T64 inverse of the KAT output returns 00..3f")
    check(keys["constants"][64:128].hex() == hashlib.shake_256(L2_T64_CONST + be16(16) + be16(1)).digest(1024)[64:128].hex(),
          "C_1 slice is the next 64 bytes of the same SHAKE256 stream")

    print("\n== T64 forward/inverse round-trips and tail behaviour ==")
    keys2 = expand_keys(bytes(rng.randrange(256) for _ in range(32)),
                        bytes(rng.randrange(256) for _ in range(32)))
    ok = True
    for n in range(0, 201):
        data = bytes(rng.randrange(256) for _ in range(n))
        enc = frame_forward(data, keys2)
        if frame_inverse(enc, keys2) != data or len(enc) != n:
            ok = False
        # Tail beyond the last complete 64-byte block is byte-identical.
        if enc[n - (n % 64):] != data[n - (n % 64):]:
            ok = False
        # Each complete 64-byte block is transformed independently.
        for off in range(0, n - (n % 64), 64):
            if enc[off:off + 64] != t64_forward(data[off:off + 64], keys2):
                ok = False
    check(ok, "lengths 0..200: inverse(forward(x))=x, length unchanged, tail unchanged, blocks independent")
    check(frame_forward(b"\x00" * 64, keys) == t64_forward(b"\x00" * 64, keys)
          and frame_forward(b"\xff" * 64, keys) == t64_forward(b"\xff" * 64, keys),
          "all-zero and all-one 64-byte blocks transform as one full block")
    for n in (0, 1, 63, 64, 65, 127, 128, 129, 200):
        data = bytes((i * 7 + 3) & 0xFF for i in range(n))
        assert frame_inverse(frame_forward(data, keys), keys) == data
    check(True, "boundary lengths 0,1,63,64,65,127,128,129,200 round-trip")
    # Empty frame transform is the identity (tail only, no T64 call).
    check(frame_forward(b"", keys) == b"" and frame_inverse(b"", keys) == b"", "empty frame stays empty")

    print("\n== Go KAT literals / params cross-check ==")
    mm = re.search(r"t64tKATHeaderHash\s*=\s*\"([0-9a-f]+)\"", tensor_test)
    check(mm is not None and mm.group(1) == h.hex(), "t1_tensor_test.go KAT header hash matches")
    mm = re.search(r"t64tKATTK\s*=\s*\"([0-9a-f]+)\"", tensor_test)
    check(mm is not None and mm.group(1) == keys["tk"].hex(), "t1_tensor_test.go KAT TK matches")
    mm = re.search(r"t64tKATConstants\s*=\s*\"([0-9a-f]+)\"", tensor_test)
    check(mm is not None and mm.group(1) == keys["constants"][:16].hex(), "t1_tensor_test.go KAT C[0:16] matches")
    mm = re.search(r"t64tKATOutput\s*=\s*\"([0-9a-f]+)\"\s*\+\s*\n\s*\"([0-9a-f]+)\"", tensor_test)
    got = (mm.group(1) + mm.group(2)) if mm else None
    check(got == want.hex(), "t1_tensor_test.go KAT expected output matches independent output")
    m = re.search(r"t64TensorParams\s*=\s*\[8\]byte\{([^}]*)\}", tensor_go)
    got_p = bytes(int(x, 16) for x in re.findall(r"0x([0-9a-fA-F]{2})", m.group(1))) if m else None
    check(got_p == P, "t64TensorParams = 0003000100100001 (BE16(3)||BE16(1)||BE16(16)||BE16(1))")
    for name, val in (("t64TensorLabelKey", L2_T64_KEY), ("t64TensorLabelRK", L2_T64_RK),
                      ("t64TensorLabelConstants", L2_T64_CONST)):
        mm = re.search(r"\b" + name + r"\s*=\s*\"([^\"]*)\"", tensor_go)
        got = mm.group(1).encode("latin1").decode("unicode_escape").encode("latin1") if mm else None
        check(got == val, "t1_tensor.go %s matches SPEC label with trailing NUL" % name)
    check("for off := 0; off+t64TensorBlockSize <= len(out); off += t64TensorBlockSize" in tensor_go,
          "forwardFrame/inverseFrame process only complete 64-byte blocks (tail copied unchanged)")
    check("t64TensorRounds        = 16" in tensor_go and "t64TensorBlockSize     = 64" in tensor_go,
          "Go T64 parameters: 16 rounds, 64-byte block")

    print("\n== RESULT ==")
    if failures:
        print("  %d FAILURE(S):" % len(failures))
        for f in failures:
            print("   - " + f)
        return 1
    print("  all T64-1 algebra/KAT/inverse checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
