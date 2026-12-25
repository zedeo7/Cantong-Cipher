#!/usr/bin/env python3
"""Independent pure-Python implementation/check of T64-2 rev.1 (TEM-512).

C20, C20c with SHAKE256 RC masks, Lambda_tensor (MDS + sigma), P_T, EM,
HKDF-SHA512 K_in/K_out and the frame rule are written from SPEC-A2 section 5
and docs/vectors-a2-t64.json.  GF(2^8)/MDS helpers are reused from my own
independent T1/T64-1 implementation (../t1verify/verify_t64.py), not from Go.

Checks: RC0/RC1, K_in/K_out, KAT intermediate/final values, all four public
permutation vectors, fixed-point probes (P_T(0) != 0), C20/c20 inverse, P_T
inverse, GF basics, Go hard-coded KAT constants, and T64-1 KAT unchanged.

Usage: python verify_t64_2.py   (exit 0 = all checks passed)
"""
import hashlib
import hmac
import json
import re
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(HERE.parent / "t1verify"))
import verify_t64 as t1  # noqa: E402  (my own independent GF/MDS code)

MASK32 = 0xFFFFFFFF

COLUMNS = ((0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15))
DIAGONALS = ((0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14))
RC_LABEL = b"ARGSEAL3/tensor64-v2/perm-const/v1\x00"
L_IN = b"ARGSEAL3/tensor64-v2/key-in/v1\x00"
L_OUT = b"ARGSEAL3/tensor64-v2/key-out/v1\x00"
P_T64 = bytes.fromhex("0005000200010001")


def rotl32(x, n):
    return ((x << n) | (x >> (32 - n))) & MASK32


def rotr32(x, n):
    return ((x >> n) | (x << (32 - n))) & MASK32


def qr(w, a, b, c, d):
    w[a] = (w[a] + w[b]) & MASK32
    w[d] = rotl32(w[d] ^ w[a], 16)
    w[c] = (w[c] + w[d]) & MASK32
    w[b] = rotl32(w[b] ^ w[c], 12)
    w[a] = (w[a] + w[b]) & MASK32
    w[d] = rotl32(w[d] ^ w[a], 8)
    w[c] = (w[c] + w[d]) & MASK32
    w[b] = rotl32(w[b] ^ w[c], 7)


def qr_inv(w, a, b, c, d):
    w[b] = rotr32(w[b], 7) ^ w[c]
    w[c] = (w[c] - w[d]) & MASK32
    w[d] = rotr32(w[d], 8) ^ w[a]
    w[a] = (w[a] - w[b]) & MASK32
    w[b] = rotr32(w[b], 12) ^ w[c]
    w[c] = (w[c] - w[d]) & MASK32
    w[d] = rotr32(w[d], 16) ^ w[a]
    w[a] = (w[a] - w[b]) & MASK32


def c20(x):
    assert len(x) == 64
    w = list(struct.unpack("<16I", x))
    for _ in range(10):
        for idx in COLUMNS:
            qr(w, *idx)
        for idx in DIAGONALS:
            qr(w, *idx)
    return struct.pack("<16I", *w)


def c20_inv(x):
    assert len(x) == 64
    w = list(struct.unpack("<16I", x))
    for _ in range(10):
        for idx in reversed(DIAGONALS):
            qr_inv(w, *idx)
        for idx in reversed(COLUMNS):
            qr_inv(w, *idx)
    return struct.pack("<16I", *w)


RC = hashlib.shake_256(RC_LABEL).digest(128)
RC0, RC1 = RC[:64], RC[64:]


def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def c20c(x):
    return xor(c20(xor(x, RC0)), RC1)


def c20c_inv(y):
    return xor(c20_inv(xor(y, RC1)), RC0)


def sigma(n):
    return (5 * n + 17) % 64


def lambda_tensor(x):
    y = list(x)
    for mode in (0, 1, 2):
        y = t1.mix_mode(y, mode, t1.M)
    z = [0] * 64
    for n in range(64):
        z[sigma(n)] = y[n]
    return bytes(z)


def lambda_tensor_inv(x):
    y = [x[sigma(n)] for n in range(64)]   # undo sigma: y[n] = x[sigma(n)]
    for mode in (2, 1, 0):
        y = t1.mix_mode(y, mode, t1.M_INV)
    return bytes(y)


def p_t(x):
    return c20c(lambda_tensor(c20c(x)))


def p_t_inv(y):
    return c20c_inv(lambda_tensor_inv(c20c_inv(y)))


def hkdf_sha512(ikm, salt, info, length):
    prk = hmac.new(salt, ikm, hashlib.sha512).digest()
    t = b""
    okm = b""
    c = 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([c]), hashlib.sha512).digest()
        okm += t
        c += 1
    return okm[:length]


def derive_keys(ak, hfull):
    kin = hkdf_sha512(ak, hfull, L_IN + P_T64, 64)
    kout = hkdf_sha512(ak, hfull, L_OUT + P_T64, 64)
    return kin, kout


def em_enc(kin, kout, x):
    return xor(p_t(xor(x, kin)), kout)


def em_dec(kin, kout, y):
    return xor(p_t_inv(xor(y, kout)), kin)


def frame_enc(kin, kout, data):
    out = bytearray(data)
    for off in range(0, len(data) - (len(data) % 64), 64):
        out[off:off + 64] = em_enc(kin, kout, data[off:off + 64])
    return bytes(out)


def frame_dec(kin, kout, data):
    out = bytearray(data)
    for off in range(0, len(data) - (len(data) % 64), 64):
        out[off:off + 64] = em_dec(kin, kout, data[off:off + 64])
    return bytes(out)


def main():
    failures = []

    def check(cond, msg):
        if cond:
            print("  PASS  " + msg)
        else:
            print("  FAIL  " + msg)
            failures.append(msg)

    vec = json.loads((ROOT / "docs" / "vectors-a2-t64.json").read_text(encoding="utf-8"))
    kat = vec["kat"]
    alg = vec["algorithm"]
    go_test = (ROOT / "t64_2_test.go").read_text(encoding="utf-8")
    go_src = (ROOT / "t64_2.go").read_text(encoding="utf-8")

    print("== constants / RC ==")
    check(vec["schema"] == "argoseal-a2-t64-vectors-v1" and vec["revision"] == "rev.1", "schema and revision rev.1")
    check(alg["P_t64_hex"] == P_T64.hex(), "P_T64 = BE16(5)||BE16(2)||BE16(1)||BE16(1) = 0005000200010001")
    check(alg["c20c"]["constant_domain_hex"] == RC_LABEL.hex(), "RC domain label hex includes trailing 00")
    check(RC0.hex() == alg["c20c"]["rc0_hex"] and RC1.hex() == alg["c20c"]["rc1_hex"],
          "RC = SHAKE256(L_RC,128), RC0/RC1 match vector")
    print("  RC0 = %s" % RC0.hex())
    print("  RC1 = %s" % RC1.hex())
    check(len(RC0) == 64 and len(RC1) == 64 and RC0 != RC1, "RC0, RC1 are distinct 64-byte public constants")
    check(go_src.count("t64v2PermConstDomain") >= 1, "t64_2.go references the rev.1 perm-const domain")

    print("\n== GF basic examples ==")
    gf = vec["gf_basic_examples"]
    check(t1.gf_mul(0x57, 0x83) == 0xC1 == int(gf["0x57_times_0x83_hex"], 16), "0x57*0x83 = 0xC1")
    check(t1.xtime(0x80) == 0x1B == int(gf["xtime_0x80_hex"], 16), "xtime(0x80) = 0x1B")
    ident = [[1 if i == j else 0 for j in range(4)] for i in range(4)]
    check(t1.mat_mul(t1.M, t1.M_INV) == ident and gf["m_times_m_inverse_is_identity"] is True, "M * M^-1 = I_4")

    print("\n== C20 / C20c / Lambda_tensor checks ==")
    rng = __import__("random").Random(20261225)
    ok_c20 = True
    for _ in range(100):
        x = bytes(rng.randrange(256) for _ in range(64))
        if c20_inv(c20(x)) != x or c20(c20_inv(x)) != x:
            ok_c20 = False
        if c20c_inv(c20c(x)) != x or c20c(c20c_inv(x)) != x:
            ok_c20 = False
        if lambda_tensor_inv(lambda_tensor(x)) != x or lambda_tensor(lambda_tensor_inv(x)) != x:
            ok_c20 = False
        if p_t_inv(p_t(x)) != x or p_t(p_t_inv(x)) != x:
            ok_c20 = False
    check(ok_c20, "C20/C20c/Lambda_tensor/P_T inverse both ways on 100 random 64-byte inputs")
    check(c20(bytes(64)) == bytes(64), "raw C20(0) = 0 (constant-less permutation; expected)")
    check(p_t(bytes(64)) != bytes(64), "C20c-wrapped P_T(0) != 0 (rev.1 fixed point removed)")
    print("  P_T(0) = %s" % p_t(bytes(64)).hex())
    check(sigma(0) == 17 and lambda_tensor(bytes(64)) == bytes(64), "sigma(0)=17; Lambda_tensor(0)=0 (linear)")

    def mds_only(x):
        y = list(x)
        for mode in (0, 1, 2):
            y = t1.mix_mode(y, mode, t1.M)
        return bytes(y)

    def sigma_apply(y):
        out = [0] * 64
        for n in range(64):
            out[sigma(n)] = y[n]
        return bytes(out)

    ok_sigma = len({sigma(n) for n in range(64)}) == 64
    for _ in range(16):
        z = bytes(rng.randrange(256) for _ in range(64))
        ok_sigma = ok_sigma and lambda_tensor(z) == sigma_apply(mds_only(z))
    check(ok_sigma, "sigma is a bijection and Lambda_tensor = sigma_apply(MDS(x)) with Y[sigma(n)]=X[n]")

    print("\n== KAT (rev.1) ==")
    ak = bytes.fromhex(kat["ak_hex"])
    h = hashlib.sha256(kat["header_ascii"].encode()).digest()
    check(h.hex() == kat["h_full_hex"], "H_full = SHA-256('ArgoSeal A2 T64-2 KAT header') = %s" % h.hex())
    kin, kout = derive_keys(ak, h)
    print("  K_in  = %s" % kin.hex())
    print("  K_out = %s" % kout.hex())
    check(kin.hex() == kat["k_in_hex"] and kout.hex() == kat["k_out_hex"], "K_in/K_out = HKDF-SHA512(AK,H_full,label||P), L=64 match")
    check((L_IN + P_T64).hex() == kat["info_in_hex"] and (L_OUT + P_T64).hex() == kat["info_out_hex"],
          "info_in/info_out = label(with NUL)||P_T64 match")
    x = bytes.fromhex(kat["input_hex"])
    x1 = c20c(x)
    x2 = lambda_tensor(x1)
    x3 = c20c(x2)
    out = em_enc(kin, kout, x)
    print("  after C20c        = %s" % x1.hex())
    print("  after Lambda      = %s" % x2.hex())
    print("  after C20c twice  = %s" % x3.hex())
    print("  T64-2 output      = %s" % out.hex())
    check(x1.hex() == kat["after_c20c_hex"], "after_c20c_hex matches")
    check(x2.hex() == kat["after_lambda_hex"], "after_lambda_hex matches")
    check(x3.hex() == kat["after_c20c_twice_hex"], "after_c20c_twice_hex matches")
    check(x3.hex() == kat["p_t_output_hex"] and p_t(x).hex() == kat["p_t_output_hex"], "P_T(input) matches p_t_output_hex")
    check(p_t_inv(bytes.fromhex(kat["p_t_output_hex"])).hex() == kat["p_t_inverse_output_hex"], "P_T^-1(p_t_output) = input")
    check(out.hex() == kat["output_hex"], "EM output matches output_hex")
    check(em_dec(kin, kout, out).hex() == kat["decrypt_output_hex"], "T64-2 decryption recovers input")

    print("\n== T64-2 Go hard-coded KAT constants ==")
    for name, val in (("t64v2KATAKHex", ak.hex()), ("t64v2KATHFullHex", h.hex()),
                      ("t64v2KATRC0Hex", RC0.hex()), ("t64v2KATRC1Hex", RC1.hex()),
                      ("t64v2KATKInHex", kin.hex()), ("t64v2KATKOutHex", kout.hex()),
                      ("t64v2KATInputHex", x.hex()), ("t64v2KATAfterC20cHex", x1.hex()),
                      ("t64v2KATAfterLambdaHex", x2.hex()), ("t64v2KATAfterC20cTwice", x3.hex()),
                      ("t64v2KATOutputHex", out.hex())):
        mm = re.search(r"\b" + name + r"\s*=\s*\"([0-9a-fA-F]+)\"", go_test)
        got = mm.group(1).lower() if mm else None
        check(got == val, "t64_2_test.go %s matches independent value" % name)

    print("\n== public permutation vectors ==")
    for pv in vec["public_permutation_vectors"]:
        nm = pv["name"]
        xi = bytes.fromhex(pv["input_hex"])
        c_raw = c20(xi)
        c_c = c20c(xi)
        lam = lambda_tensor(c_c)
        pt = p_t(xi)
        ok = (c_raw.hex() == pv["c20_raw_output_hex"]
              and c20_inv(c_raw).hex() == pv["c20_raw_inverse_of_output_hex"]
              and c_c.hex() == pv["c20c_output_hex"]
              and c20c_inv(c_c).hex() == pv["c20c_inverse_of_output_hex"]
              and lam.hex() == pv["lambda_of_c20c_output_hex"]
              and lambda_tensor_inv(lam).hex() == pv["lambda_inverse_of_lambda_of_c20c_output_hex"]
              and pt.hex() == pv["p_t_output_hex"]
              and p_t_inv(pt).hex() == pv["p_t_inverse_of_p_t_output_hex"])
        check(ok, "public vector '%s': C20 raw/C20c/Lambda/P_T forward+inverse match" % nm)
        if nm == "zero":
            print("  zero probe: C20 raw(0) = %s" % c_raw.hex()[:32])
            print("  zero probe: C20c(0)   = %s" % c_c.hex())
            print("  zero probe: P_T(0)    = %s" % pt.hex())
            check(pt != bytes(64), "P_T(0) is non-zero (rev.1)")

    print("\n== fixed-point probe rows ==")
    for row in vec["fixed_point_probes"]["rows"]:
        xi = bytes.fromhex(row["input_hex"])
        pt = p_t(xi)
        check(pt.hex() == row["p_t_output_hex"] and (pt != xi) == (not row["p_t_fixes_input"]),
              "fixed-point probe '%s': output matches and fixes_input flag %s" % (row["name"], row["p_t_fixes_input"]))

    print("\n== frame rule: full blocks only, tail unchanged ==")
    ok = True
    for n in range(0, 201):
        data = bytes(rng.randrange(256) for _ in range(n))
        enc = frame_enc(kin, kout, data)
        if len(enc) != n or frame_dec(kin, kout, enc) != data:
            ok = False
        if enc[n - (n % 64):] != data[n - (n % 64):]:
            ok = False
        for off in range(0, n - (n % 64), 64):
            if enc[off:off + 64] != em_enc(kin, kout, data[off:off + 64]):
                ok = False
    check(ok, "lengths 0..200: EM frame forward+inverse, blocks independent, tail unchanged")
    check(frame_enc(kin, kout, b"") == b"" and frame_dec(kin, kout, b"") == b"", "empty frame unchanged")

    print("\n== T64-1 / T1 KAT unchanged spot check ==")
    h1 = hashlib.sha256(b"ArgoSeal-T1 design KAT header").digest()
    k1 = t1.expand_keys(bytes(range(32)), h1)
    out1 = t1.t64_forward(bytes(range(64)), k1)
    check(k1["tk"].hex() == "e6739bae8cf55c5af48836858f612fd20ad13aecff83875d72b583b891bf964a"
          and out1.hex() == "deb205865d746823c6f3c41d206d04975e3c95680e9ebc7186f2b21b7432620919ee18bab624d350934018dc8601102691dfe9e1e184c7e0651bf6a65e933842",
          "old T64-1 KAT TK/output still match (unchanged)")

    print("\n== RESULT ==")
    if failures:
        print("  %d FAILURE(S):" % len(failures))
        for f in failures:
            print("   - " + f)
        return 1
    print("  all T64-2 rev.1 checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
