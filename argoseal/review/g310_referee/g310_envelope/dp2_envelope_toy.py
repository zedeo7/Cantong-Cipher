#!/usr/bin/env python3
"""Toy/mock validator for the proposed ARGSEAL4 / suite 6 / transform 3 DP2 header.

This is NOT production code and NOT a cryptographic audit.  It:
  * implements a 48-byte v4 prefix and extended 2520-byte recipient slots:
    two X-Wing-shaped encapsulations give ss1/ss2; both are required for the
    AK wrapper, while K1/K2 produce two XOR masks and a joint HMAC-SHA-512 tag
    over C = X xor S(K1) xor S(K2);
  * uses real XChaCha20-Poly1305 (pure Python, checked against an RFC 8439
    ChaCha20-Poly1305 vector and a published HChaCha20 vector);
  * replaces X-Wing with a deterministic hash-based toy KEM of the same byte
    sizes (32-byte shared secret, 1120-byte ciphertext, 1216-byte public key);
  * checks round trips, wrong recipients, narrow tampering, and replay.

This is a research toy only.  DP2 is a custom two-mask construction, not an
AEAD.  Known-X meet-in-the-middle is a 2^256-time/memory attack and remains an
open G4 issue; the 2^512 bound discussed here concerns candidate generation
from public C when X is unknown.

Only hashlib/hmac and the Python standard library are used.  No production
Go code is imported or executed.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import struct
import sys
import time
from pathlib import Path

MASK32 = 0xFFFFFFFF

# ---------------------------------------------------------------------------
# Proposed v4 / suite 6 constants.  Labels end in NUL and differ from ARGSEAL3.
# ---------------------------------------------------------------------------
A4_MAGIC = b"ARGSEAL4"
A4_VERSION = 4
A4_SUITE_XSEED = 6
A4_TRANSFORM_XSEED = 3
A4_CHUNK_SIZE = 1 << 20
A4_PREFIX_SIZE = 48
A4_XSEED_LEN = 128
A4_MASK_LEN = A4_XSEED_LEN
A4_DP2_TAG_LEN = 64
A4_SLOT_SIZE = 2520
A4_SLOT_PUBLIC_SIZE = 2280
A4_SLOT_OFFSET = A4_PREFIX_SIZE
A4_MAX_SLOTS = 256
A4_HEADER_TAG_SIZE = 16

# DP2 proposal labels: new ARGSEAL4 prefix, all NUL-terminated.
L4_HBIND = b"ARGSEAL4/dp2/header-bind/v1\x00"
L4_AK_KEY = b"ARGSEAL4/dp2/ak-wrap-key/v1\x00"        # both ss1||ss2
L4_AK_AAD = b"ARGSEAL4/dp2/ak-wrap-aad/v1\x00"
L4_K1 = b"ARGSEAL4/dp2/xseed-key1/v1\x00"
L4_K2 = b"ARGSEAL4/dp2/xseed-key2/v1\x00"
L4_PAD = b"ARGSEAL4/dp2/pad/v1\x00"
L4_TAG = b"ARGSEAL4/dp2/xseed-tag/v1\x00"
L4_HTAG = b"ARGSEAL4/dp2/header-tag/v1\x00"
L4_AEAD_KEY = b"ARGSEAL4/dp2/aead-key/v1\x00"
L4_CHUNK = b"ARGSEAL4/dp2/chunk/v1\x00"
L4_FOOTER = b"ARGSEAL4/dp2/footer/v1\x00"
L4_EOF = b"ARGSEAL4/dp2/eof/v1\x00"
# The recipient hint is a public lookup hash of the same X-Wing public key.
L_RECIPIENT_HINT = b"ARGSEAL3/recipient-hint/v1\x00"

SLOT_HINT = 0
SLOT_NONCE = 16
SLOT_KEM = 40
SLOT_KEM2 = 1160
SLOT_WRAPPED = 2280
SLOT_C = 2328
SLOT_TAG = 2456


class EnvelopeError(Exception):
    pass


def header_len(slot_count: int) -> int:
    return A4_PREFIX_SIZE + A4_SLOT_SIZE * slot_count + A4_HEADER_TAG_SIZE


def header_tag_offset(slot_count: int) -> int:
    return A4_SLOT_OFFSET + A4_SLOT_SIZE * slot_count


def u16(v: int) -> bytes:
    return struct.pack(">H", v)


def u32(v: int) -> bytes:
    return struct.pack(">I", v)


def u64(v: int) -> bytes:
    return struct.pack(">Q", v)


def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    okm = b""
    t = b""
    for counter in range(1, 256):
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha256).digest()
        okm += t
        if len(okm) >= length:
            return okm[:length]
    raise ValueError("HKDF output too long")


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


# ---------------------------------------------------------------------------
# Pure-Python ChaCha20 / HChaCha20 / Poly1305 / XChaCha20-Poly1305.
# This is for the toy validator only, not a constant-time implementation.
# ---------------------------------------------------------------------------

def rotl32(x: int, n: int) -> int:
    return ((x << n) | (x >> (32 - n))) & MASK32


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


CHACHA_COLUMNS = ((0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15))
CHACHA_DIAGS = ((0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14))
CHACHA_CONST = b"expand 32-byte k"


def _words_le(x: bytes):
    return list(struct.unpack("<%dI" % (len(x) // 4), x))


def _pack_words_le(w) -> bytes:
    return struct.pack("<%dI" % len(w), *w)


def chacha20_block(key: bytes, counter: int, nonce12: bytes) -> bytes:
    assert len(key) == 32 and len(nonce12) == 12
    initial = _words_le(CHACHA_CONST + key) + [counter & MASK32] + _words_le(nonce12)
    w = list(initial)
    for _ in range(10):
        for q in CHACHA_COLUMNS:
            qr(w, *q)
        for q in CHACHA_DIAGS:
            qr(w, *q)
    out = [(a + b) & MASK32 for a, b in zip(w, initial)]
    return _pack_words_le(out)


def hchacha20(key: bytes, nonce16: bytes) -> bytes:
    assert len(key) == 32 and len(nonce16) == 16
    w = _words_le(CHACHA_CONST + key + nonce16)
    for _ in range(10):
        for q in CHACHA_COLUMNS:
            qr(w, *q)
        for q in CHACHA_DIAGS:
            qr(w, *q)
    return _pack_words_le(w[0:4] + w[12:16])


def _pad16(x: bytes) -> bytes:
    return b"\x00" * ((-len(x)) & 15)


def poly1305(msg: bytes, key: bytes) -> bytes:
    assert len(key) == 32
    r = int.from_bytes(key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key[16:], "little")
    p = (1 << 130) - 5
    acc = 0
    for i in range(0, len(msg), 16):
        block = msg[i : i + 16]
        n = int.from_bytes(block + b"\x01", "little")
        acc = ((acc + n) * r) % p
    return ((acc + s) & ((1 << 128) - 1)).to_bytes(16, "little")


def aead_seal(key: bytes, nonce12: bytes, aad: bytes, plaintext: bytes) -> bytes:
    otk = chacha20_block(key, 0, nonce12)[:32]
    stream = bytearray()
    counter = 1
    while len(stream) < len(plaintext):
        stream += chacha20_block(key, counter, nonce12)
        counter += 1
    ct = bytes(a ^ b for a, b in zip(plaintext, stream))
    mac_data = (
        aad
        + _pad16(aad)
        + ct
        + _pad16(ct)
        + struct.pack("<Q", len(aad))
        + struct.pack("<Q", len(ct))
    )
    return ct + poly1305(mac_data, otk)


def aead_open(key: bytes, nonce12: bytes, aad: bytes, sealed: bytes):
    if len(sealed) < 16:
        return None
    ct, tag = sealed[:-16], sealed[-16:]
    otk = chacha20_block(key, 0, nonce12)[:32]
    mac_data = (
        aad
        + _pad16(aad)
        + ct
        + _pad16(ct)
        + struct.pack("<Q", len(aad))
        + struct.pack("<Q", len(ct))
    )
    if not hmac.compare_digest(tag, poly1305(mac_data, otk)):
        return None
    stream = bytearray()
    counter = 1
    while len(stream) < len(ct):
        stream += chacha20_block(key, counter, nonce12)
        counter += 1
    return bytes(a ^ b for a, b in zip(ct, stream))


def xaead_seal(key: bytes, nonce24: bytes, aad: bytes, plaintext: bytes) -> bytes:
    assert len(key) == 32 and len(nonce24) == 24
    subkey = hchacha20(key, nonce24[:16])
    return aead_seal(subkey, b"\x00\x00\x00\x00" + nonce24[16:], aad, plaintext)


def xaead_open(key: bytes, nonce24: bytes, aad: bytes, sealed: bytes):
    assert len(key) == 32 and len(nonce24) == 24
    subkey = hchacha20(key, nonce24[:16])
    return aead_open(subkey, b"\x00\x00\x00\x00" + nonce24[16:], aad, sealed)


def check_crypto_self_tests():
    rfc_key = bytes.fromhex(
        "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"
    )
    rfc_nonce = bytes.fromhex("070000004041424344454647")
    rfc_aad = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
    rfc_plain = (
        b"Ladies and Gentlemen of the class of '99: If I could offer you only one "
        b"tip for the future, sunscreen would be it."
    )
    rfc_expected = bytes.fromhex(
        "d31a8d34648e60db7b86afbc53ef7ec2"
        "a4aded51296e08fea9e2b5a736ee62d6"
        "3dbea45e8ca9671282fafb69da92728b"
        "1a71de0a9e060b2905d6a5b67ecd3b36"
        "92ddbd7f2d778b8c9803aee328091b58"
        "fab324e4fad675945585808b4831d7bc"
        "3ff4def08e4b7a9de576d26586cec64b"
        "6116"
        "1ae10b594f09e26a7e902ecbd0600691"
    )
    got = aead_seal(rfc_key, rfc_nonce, rfc_aad, rfc_plain)
    opened = aead_open(rfc_key, rfc_nonce, rfc_aad, got)
    # Published libsodium HChaCha20 test vector.
    hchacha_expected = "82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc"
    hc = hchacha20(bytes(range(32)), bytes.fromhex("000000090000004a0000000031415927")).hex()
    return {
        "rfc8439_aead_seal_exact": got == rfc_expected,
        "rfc8439_aead_open_exact": opened == rfc_plain,
        "hchacha20_libsodium_vector_exact": hc == hchacha_expected,
        "hchacha20_actual_hex": hc,
    }


# ---------------------------------------------------------------------------
# Toy KEM.  It deliberately is NOT X-Wing; only the byte shape is mimicked.
# ---------------------------------------------------------------------------

TOY_PK_PREFIX = b"TOY-XWING-PK\x00"
TOY_CT_PREFIX = b"TOY-XWING-CT\x00"
TOY_SS_PREFIX = b"TOY-XWING-SS\x00"
TOY_SK_PREFIX = b"TOY-XWING-SK\x00"


def toy_keypair(seed: bytes):
    if len(seed) != 32:
        raise ValueError("toy seed must be 32 bytes")
    sk = hashlib.sha256(TOY_SK_PREFIX + seed).digest()
    pk = hashlib.shake_256(TOY_PK_PREFIX + sk).digest(1216)
    return sk, pk


def toy_hint(pk: bytes) -> bytes:
    return hashlib.sha256(L_RECIPIENT_HINT + pk).digest()[:16]


def toy_encaps(pk: bytes, ephemeral_seed: bytes):
    if len(pk) != 1216 or len(ephemeral_seed) != 32:
        raise ValueError("bad toy KEM input")
    ct = ephemeral_seed + hashlib.shake_256(TOY_CT_PREFIX + ephemeral_seed + pk).digest(1088)
    ss = hashlib.shake_256(TOY_SS_PREFIX + ephemeral_seed + pk).digest(32)
    return ct, ss


def toy_decaps(sk: bytes, ct: bytes):
    if len(sk) != 32 or len(ct) != 1120:
        return None
    pk = hashlib.shake_256(TOY_PK_PREFIX + sk).digest(1216)
    eph = ct[:32]
    want = eph + hashlib.shake_256(TOY_CT_PREFIX + eph + pk).digest(1088)
    if not hmac.compare_digest(ct, want):
        return None
    return hashlib.shake_256(TOY_SS_PREFIX + eph + pk).digest(32)


# ---------------------------------------------------------------------------
# Proposed v4 header builder / strict parser.
# ---------------------------------------------------------------------------

def make_prefix(
    slot_count: int,
    payload_kind: int,
    nonce_prefix: bytes,
) -> bytes:
    if len(nonce_prefix) != 16:
        raise ValueError("nonce length")
    if payload_kind not in (1, 2) or not (1 <= slot_count <= A4_MAX_SLOTS):
        raise ValueError("field range")
    p = bytearray(A4_PREFIX_SIZE)
    p[0:8] = A4_MAGIC
    p[8:10] = u16(A4_VERSION)
    p[10:12] = u16(A4_SUITE_XSEED)
    p[12:14] = u16(0)  # flags
    p[14] = payload_kind
    p[15] = A4_TRANSFORM_XSEED
    p[16:20] = u32(header_len(slot_count))
    p[20:24] = u32(A4_CHUNK_SIZE)
    p[24:40] = nonce_prefix
    p[40:42] = u16(slot_count)
    p[42:44] = u16(0)  # reserved0
    p[44:48] = u32(0)  # reserved1
    return bytes(p)


def parse_header(header: bytes):
    if not isinstance(header, (bytes, bytearray)) or len(header) < A4_PREFIX_SIZE:
        raise EnvelopeError("truncated")
    p = bytes(header[:A4_PREFIX_SIZE])
    if p[0:8] != A4_MAGIC:
        raise EnvelopeError("bad magic")
    version = struct.unpack(">H", p[8:10])[0]
    suite = struct.unpack(">H", p[10:12])[0]
    flags = struct.unpack(">H", p[12:14])[0]
    payload_kind = p[14]
    transform = p[15]
    hlen = struct.unpack(">I", p[16:20])[0]
    chunk = struct.unpack(">I", p[20:24])[0]
    nonce_prefix = p[24:40]
    n = struct.unpack(">H", p[40:42])[0]
    reserved0 = struct.unpack(">H", p[42:44])[0]
    reserved1 = struct.unpack(">I", p[44:48])[0]
    if version != A4_VERSION:
        raise EnvelopeError("unsupported version")
    if suite != A4_SUITE_XSEED:
        raise EnvelopeError("unsupported suite for ARGSEAL4")
    if flags != 0:
        raise EnvelopeError("flags")
    if payload_kind not in (1, 2):
        raise EnvelopeError("payload kind")
    if transform != A4_TRANSFORM_XSEED:
        raise EnvelopeError("transform")
    if chunk != A4_CHUNK_SIZE:
        raise EnvelopeError("chunk size")
    if not (1 <= n <= A4_MAX_SLOTS):
        raise EnvelopeError("slot count")
    if reserved0 or reserved1:
        raise EnvelopeError("reserved")
    if hlen != len(header) or hlen != header_len(n):
        raise EnvelopeError("header length mismatch")
    return {
        "version": version,
        "suite": suite,
        "payload_kind": payload_kind,
        "transform": transform,
        "header_len": hlen,
        "chunk_size": chunk,
        "nonce_prefix": nonce_prefix,
        "slot_count": n,
        "xseed_len": A4_XSEED_LEN,
    }


def compute_hbind(header: bytes, n: int) -> bytes:
    h = hashlib.sha256()
    h.update(L4_HBIND)
    h.update(header[:A4_PREFIX_SIZE])
    for i in range(n):
        start = A4_SLOT_OFFSET + i * A4_SLOT_SIZE
        h.update(header[start : start + A4_SLOT_PUBLIC_SIZE])
    return h.digest()


def dp2_ctx(hbind: bytes, index: int) -> bytes:
    return hbind + u16(index)


def derive_k1(ss1: bytes, ctx: bytes) -> bytes:
    # Secret-key HMAC PRF: no public HKDF-Extract salt.
    return hmac.new(ss1, L4_K1 + ctx, hashlib.sha256).digest()


def derive_k2(ss2: bytes, ctx: bytes) -> bytes:
    return hmac.new(ss2, L4_K2 + ctx, hashlib.sha256).digest()


def ak_wrap_key(ss1: bytes, ss2: bytes, ctx: bytes) -> bytes:
    # Both shared secrets are the HMAC key.  A single-ss AK wrapper would let
    # an attacker verify/enumerate ss1 via wrapped_ak/header_tag in 2^256 and
    # then recover K1, reducing the X-Seed search to 2^256 for K2.
    return hmac.new(ss1 + ss2, L4_AK_KEY + ctx, hashlib.sha256).digest()


def ak_aad(ctx: bytes) -> bytes:
    return L4_AK_AAD + ctx


def dp2_pad(k: bytes, role: int, ctx: bytes, slot_nonce: bytes) -> bytes:
    # Four HMAC-SHA256 blocks, exactly the Pad formula used by the EM report.
    if role not in (1, 2):
        raise ValueError("role")
    return b"".join(
        hmac.new(k, L4_PAD + bytes([role]) + ctx + slot_nonce + u32(counter), hashlib.sha256).digest()
        for counter in range(4)
    )


def dp2_masks(k1: bytes, k2: bytes, slot_nonce: bytes, ctx: bytes):
    return dp2_pad(k1, 1, ctx, slot_nonce), dp2_pad(k2, 2, ctx, slot_nonce)


def dp2_tag(k1: bytes, k2: bytes, slot_nonce: bytes, ctx: bytes, c: bytes) -> bytes:
    # Direct joint HMAC-SHA512 with the 64-byte concatenated key K1||K2.
    return hmac.new(k1 + k2, L4_TAG + ctx + slot_nonce + c, hashlib.sha512).digest()


def build_header(
    ak: bytes,
    xseed: bytes,
    recipients,
    slot_nonces,
    ephemeral_seeds,
    nonce_prefix: bytes,
    payload_kind: int = 1,
):
    if len(ak) != 32 or len(xseed) != A4_XSEED_LEN:
        raise ValueError("AK/XSEED length")
    n = len(recipients)
    if n != len(slot_nonces) or n != len(ephemeral_seeds):
        raise ValueError("slot input count")
    prefix = make_prefix(n, payload_kind, nonce_prefix)
    header = bytearray(header_len(n))
    header[:A4_PREFIX_SIZE] = prefix
    for i, pk in enumerate(recipients):
        start = A4_SLOT_OFFSET + i * A4_SLOT_SIZE
        header[start + SLOT_HINT : start + SLOT_HINT + 16] = toy_hint(pk)
        header[start + SLOT_NONCE : start + SLOT_NONCE + 24] = slot_nonces[i]
        eph1, eph2 = ephemeral_seeds[i]
        ct1, ss1 = toy_encaps(pk, eph1)
        ct2, ss2 = toy_encaps(pk, eph2)
        header[start + SLOT_KEM : start + SLOT_KEM + 1120] = ct1
        header[start + SLOT_KEM2 : start + SLOT_KEM2 + 1120] = ct2
    hbind = compute_hbind(bytes(header), n)
    for i, pk in enumerate(recipients):
        start = A4_SLOT_OFFSET + i * A4_SLOT_SIZE
        eph1, eph2 = ephemeral_seeds[i]
        _, ss1 = toy_encaps(pk, eph1)
        _, ss2 = toy_encaps(pk, eph2)
        ctx = dp2_ctx(hbind, i)
        ks_ak = ak_wrap_key(ss1, ss2, ctx)
        wrapped_ak = xaead_seal(ks_ak, slot_nonces[i], ak_aad(ctx), ak)
        assert len(wrapped_ak) == 48
        header[start + SLOT_WRAPPED : start + SLOT_WRAPPED + 48] = wrapped_ak
        k1 = derive_k1(ss1, ctx)
        k2 = derive_k2(ss2, ctx)
        s1, s2 = dp2_masks(k1, k2, slot_nonces[i], ctx)
        c_x = bytes(a ^ b ^ c for a, b, c in zip(xseed, s1, s2))
        tag_x = dp2_tag(k1, k2, slot_nonces[i], ctx, c_x)
        assert len(c_x) == A4_MASK_LEN and len(tag_x) == A4_DP2_TAG_LEN
        header[start + SLOT_C : start + SLOT_C + A4_MASK_LEN] = c_x
        header[start + SLOT_TAG : start + SLOT_TAG + A4_DP2_TAG_LEN] = tag_x
    tag_offset = header_tag_offset(n)
    htag_nonce = nonce_prefix + u64(0xC000000000000000)
    tag = xaead_seal(ak, htag_nonce, L4_HTAG + bytes(header[:tag_offset]), b"")
    assert len(tag) == A4_HEADER_TAG_SIZE
    header[tag_offset : tag_offset + A4_HEADER_TAG_SIZE] = tag
    hfull = hashlib.sha256(bytes(header)).digest()
    kaead = hkdf_sha256(ak, nonce_prefix, L4_AEAD_KEY + hfull)
    return {
        "header": bytes(header),
        "hbind": hbind,
        "hfull": hfull,
        "k_aead": kaead,
        "k_in": xseed[:64],
        "k_out": xseed[64:],
        "xseed": xseed,
        "ak": ak,
        "nonce_prefix": nonce_prefix,
    }


def open_header(header: bytes, recipient_sk: bytes):
    try:
        meta = parse_header(header)
    except EnvelopeError:
        return None
    n = meta["slot_count"]
    hbind = compute_hbind(header, n)
    pk = hashlib.shake_256(TOY_PK_PREFIX + recipient_sk).digest(1216)
    hint = toy_hint(pk)
    tag_offset = header_tag_offset(n)
    tag = header[tag_offset : tag_offset + A4_HEADER_TAG_SIZE]
    htag_aad = L4_HTAG + header[:tag_offset]
    htag_nonce = meta["nonce_prefix"] + u64(0xC000000000000000)
    for i in range(n):
        start = A4_SLOT_OFFSET + i * A4_SLOT_SIZE
        if not hmac.compare_digest(header[start + SLOT_HINT : start + SLOT_HINT + 16], hint):
            continue
        ss1 = toy_decaps(recipient_sk, header[start + SLOT_KEM : start + SLOT_KEM + 1120])
        ss2 = toy_decaps(recipient_sk, header[start + SLOT_KEM2 : start + SLOT_KEM2 + 1120])
        if ss1 is None or ss2 is None:
            continue
        slot_nonce = header[start + SLOT_NONCE : start + SLOT_NONCE + 24]
        ctx = dp2_ctx(hbind, i)
        ks = ak_wrap_key(ss1, ss2, ctx)
        opened = xaead_open(
            ks,
            slot_nonce,
            ak_aad(ctx),
            header[start + SLOT_WRAPPED : start + SLOT_WRAPPED + 48],
        )
        if opened is None or len(opened) != 32:
            continue
        ak = opened
        empty = xaead_open(ak, htag_nonce, htag_aad, tag)
        if empty != b"":
            continue
        k1 = derive_k1(ss1, ctx)
        k2 = derive_k2(ss2, ctx)
        c_x = header[start + SLOT_C : start + SLOT_C + A4_MASK_LEN]
        tag_x = header[start + SLOT_TAG : start + SLOT_TAG + A4_DP2_TAG_LEN]
        if not hmac.compare_digest(tag_x, dp2_tag(k1, k2, slot_nonce, ctx, c_x)):
            continue
        s1, s2 = dp2_masks(k1, k2, slot_nonce, ctx)
        xseed = bytes(a ^ b ^ c for a, b, c in zip(c_x, s1, s2))
        hfull = hashlib.sha256(header).digest()
        kaead = hkdf_sha256(ak, meta["nonce_prefix"], L4_AEAD_KEY + hfull)
        return {
            "ak": ak,
            "xseed": xseed,
            "k_in": xseed[:64],
            "k_out": xseed[64:],
            "hbind": hbind,
            "hfull": hfull,
            "k_aead": kaead,
            "tag_hex": tag.hex(),
            "meta": meta,
        }
    return None


def deterministic_inputs():
    ak = bytes((7 * i + 3) & 0xFF for i in range(32))
    xseed = bytes((13 * i + 5) & 0xFF for i in range(128))
    nonce_prefix = bytes((3 * i + 0x11) & 0xFF for i in range(16))
    seed0 = bytes((11 * i + 0x31) & 0xFF for i in range(32))
    seed1 = bytes((17 * i + 0x51) & 0xFF for i in range(32))
    sk0, pk0 = toy_keypair(seed0)
    sk1, pk1 = toy_keypair(seed1)
    slot_nonces = [
        bytes((29 * i + 0x41) & 0xFF for i in range(24)),
        bytes((31 * i + 0x61) & 0xFF for i in range(24)),
    ]
    ephemerals = [
        (
            bytes((37 * i + 0x71) & 0xFF for i in range(32)),
            bytes((43 * i + 0x91) & 0xFF for i in range(32)),
        ),
        (
            bytes((41 * i + 0x81) & 0xFF for i in range(32)),
            bytes((47 * i + 0xA1) & 0xFF for i in range(32)),
        ),
    ]
    return {
        "ak": ak,
        "xseed": xseed,
        "nonce_prefix": nonce_prefix,
        "recipients": [(sk0, pk0), (sk1, pk1)],
        "slot_nonces": slot_nonces,
        "ephemerals": ephemerals,
    }


def run():
    test = check_crypto_self_tests()
    inputs = deterministic_inputs()
    recipients = [pk for _, pk in inputs["recipients"]]
    built1 = build_header(
        inputs["ak"],
        inputs["xseed"],
        recipients[:1],
        inputs["slot_nonces"][:1],
        inputs["ephemerals"][:1],
        inputs["nonce_prefix"],
        payload_kind=1,
    )
    built2 = build_header(
        inputs["ak"],
        inputs["xseed"],
        recipients,
        inputs["slot_nonces"],
        inputs["ephemerals"],
        inputs["nonce_prefix"],
        payload_kind=2,
    )
    # A same-slot-count header with a different X-Seed, used only to test
    # context binding by swapping its X-Seed ciphertext into h2.
    xseed_alt = bytes((19 * i + 7) & 0xFF for i in range(128))
    built2_alt = build_header(
        inputs["ak"],
        xseed_alt,
        recipients,
        inputs["slot_nonces"],
        inputs["ephemerals"],
        inputs["nonce_prefix"],
        payload_kind=2,
    )
    h1, h2, h2_alt = built1["header"], built2["header"], built2_alt["header"]
    opened0 = open_header(h1, inputs["recipients"][0][0])
    opened1 = open_header(h2, inputs["recipients"][1][0])
    opened2 = open_header(h2, inputs["recipients"][0][0])

    # A second, unrelated recipient fails on h2.
    other_sk, _ = toy_keypair(hashlib.sha256(b"other recipient").digest())

    def mutate(h, offset, xor=1):
        b = bytearray(h)
        b[offset] ^= xor
        return bytes(b)

    tag2_off = header_tag_offset(2)
    slot0 = A4_SLOT_OFFSET
    c2_off = slot0 + SLOT_C
    xt2_off = slot0 + SLOT_TAG

    def set_field(h, start, replacement):
        b = bytearray(h)
        b[start : start + len(replacement)] = replacement
        return bytes(b)

    negative_cases = [
        ("xseed_mask_ciphertext_C_bit_flip", mutate(h2, c2_off), inputs["recipients"][0][0]),
        ("joint_xseed_tag_bit_flip", mutate(h2, xt2_off), inputs["recipients"][0][0]),
        ("slot_public_nonce_bit_flip", mutate(h2, slot0 + SLOT_NONCE), inputs["recipients"][0][0]),
        ("kem_ct_ak_bit_flip", mutate(h2, slot0 + SLOT_KEM), inputs["recipients"][0][0]),
        ("second_kem_ct_bit_flip", mutate(h2, slot0 + SLOT_KEM2), inputs["recipients"][0][0]),
        ("wrapped_ak_bit_flip", mutate(h2, slot0 + SLOT_WRAPPED), inputs["recipients"][0][0]),
        ("header_tag_bit_flip", mutate(h2, tag2_off + 15), inputs["recipients"][0][0]),
        ("header_tag_truncated", h2[:-1], inputs["recipients"][0][0]),
        ("trailing_byte", h2 + b"\x00", inputs["recipients"][0][0]),
        ("version_3", set_field(h2, 8, u16(3)), inputs["recipients"][0][0]),
        ("suite_5_downgrade", set_field(h2, 10, u16(5)), inputs["recipients"][0][0]),
        ("magic_ARGSEAL3", set_field(h2, 0, b"ARGSEAL3"), inputs["recipients"][0][0]),
        ("reserved0_nonzero", mutate(h2, 43), inputs["recipients"][0][0]),
        ("reserved1_nonzero", mutate(h2, 47), inputs["recipients"][0][0]),
        ("slot_count_tamper", mutate(h2, 41), inputs["recipients"][0][0]),
        ("wrong_recipient", h2, other_sk),
    ]
    negative_results = {name: (open_header(h, sk) is None) for name, h, sk in negative_cases}
    # Cross-header X-Seed ciphertext swap between equal-slot-count headers.
    swapped = bytearray(h2)
    swapped[c2_off : c2_off + A4_MASK_LEN] = h2_alt[c2_off : c2_off + A4_MASK_LEN]
    negative_results["xseed_C_swap_between_headers"] = open_header(bytes(swapped), inputs["recipients"][0][0]) is None

    # Replay is intentionally accepted by a stateless parser.
    replay_first = open_header(h2, inputs["recipients"][0][0])
    replay_second = open_header(h2, inputs["recipients"][0][0])

    ok_open0 = opened0 is not None and opened0["ak"] == inputs["ak"] and opened0["xseed"] == inputs["xseed"]
    ok_open1 = opened1 is not None and opened1["ak"] == inputs["ak"] and opened1["xseed"] == inputs["xseed"]
    ok_open2 = opened2 is not None and opened2["ak"] == inputs["ak"] and opened2["xseed"] == inputs["xseed"]
    if opened0:
        ok_open0 = (
            ok_open0
            and opened0["k_in"] == inputs["xseed"][:64]
            and opened0["k_out"] == inputs["xseed"][64:]
            and opened0["hfull"] == built1["hfull"]
            and opened0["k_aead"] == built1["k_aead"]
        )
    ok_replay = (
        replay_first is not None
        and replay_second is not None
        and replay_first["ak"] == replay_second["ak"]
        and replay_first["xseed"] == replay_second["xseed"]
    )
    sizes = {
        "v4_n1": len(h1),
        "v4_n2": len(h2),
        "v3_n1": 48 + 1208 + 16,
        "v3_n2": 48 + 2 * 1208 + 16,
        "v4_overhead_vs_v3": len(h1) - (48 + 1208 + 16),
        "formula_n2": header_len(2),
    }
    all_functional_tests = (
        all(test[k] for k in ("rfc8439_aead_seal_exact", "rfc8439_aead_open_exact", "hchacha20_libsodium_vector_exact"))
        and ok_open0
        and ok_open1
        and ok_open2
        and all(negative_results.values())
        and ok_replay
        and sizes["v4_n2"] == sizes["formula_n2"]
    )
    vector = {
        "name": "TOY ONLY / G4 OPEN: ARGSEAL4/suite6/transform3 DP2 double-mask X-Seed envelope",
        "not_production": True,
        "kem": "deterministic hash-based toy KEM, NOT X-Wing",
        "aead": "XChaCha20-Poly1305 only for wrapped_ak/header_tag; C is the custom XOR-mask construction, not AEAD",
        "inputs": {
            "ak_hex": inputs["ak"].hex(),
            "xseed_hex": inputs["xseed"].hex(),
            "nonce_prefix_hex": inputs["nonce_prefix"].hex(),
            "recipient_seed0_hex": bytes((11 * i + 0x31) & 0xFF for i in range(32)).hex(),
            "slot0_nonce_hex": inputs["slot_nonces"][0].hex(),
            "slot0_ephemeral_seed1_hex": inputs["ephemerals"][0][0].hex(),
            "slot0_ephemeral_seed2_hex": inputs["ephemerals"][0][1].hex(),
        },
        "header_n1_hex": h1.hex(),
        "header_n1_sha256": hashlib.sha256(h1).hexdigest(),
        "hbind_n1_hex": built1["hbind"].hex(),
        "hfull_n1_hex": built1["hfull"].hex(),
        "k_aead_n1_hex": built1["k_aead"].hex(),
        "k_in_n1_hex": built1["k_in"].hex(),
        "k_out_n1_hex": built1["k_out"].hex(),
        "header_tag_n1_hex": h1[-16:].hex(),
        "c_n1_hex": h1[SLOT_C : SLOT_C + A4_MASK_LEN].hex(),
        "joint_tag_n1_hex": h1[SLOT_TAG : SLOT_TAG + A4_DP2_TAG_LEN].hex(),
    }
    result = {
        "schema": "argoseal-g310-dp2-envelope-toy-v1",
        "generated_local": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "status": "RESEARCH DP2 CANDIDATE / G4 OPEN; toy/structure demonstration only; fake KEM; not audited",
        "verdict": "DP2_TOY_G4_OPEN",
        "canonical": "dp2-canonical-v1: two X-Wing, secret-key HMAC K1/K2/Pad, joint HMAC(ss1||ss2) K_ak, direct HMAC-SHA512(K1||K2) tag",
        "meets_P0_support_requirement": False,
        "candidate_generation_unknown_X_bits": 512,
        "known_X_meet_in_the_middle_bits": 256,
        "tag_key_bits": 512,
        "xwing_security_target_bits_approx": 128,
        "limitations": [
            "X-Wing's IETF draft target is about 128-bit security (NIST level 1), not 256/512-bit; two X-Wing encapsulations do not add up to a 512-bit security level.",
            "Known-X meet-in-the-middle on S(K1) xor S(K2) costs about 2^256 time and memory; DP2 is not a standard 512-bit-key AEAD.",
            "DP2 security depends on S being a PRG and on the joint HMAC-SHA-512 tag; neither is proven here.",
            "P_T is fixed public; standard EM random-permutation premise remains unmet.",
            "AK remains 256-bit for K_aead/header_tag; whole-archive 512-bit security is not claimed.",
        ],
        "constants": {
            "magic": A4_MAGIC.decode("ascii"),
            "version": A4_VERSION,
            "suite": A4_SUITE_XSEED,
            "transform_id": A4_TRANSFORM_XSEED,
            "prefix_size": A4_PREFIX_SIZE,
            "xseed_len": A4_XSEED_LEN,
            "mask_len": A4_MASK_LEN,
            "joint_tag_len": A4_DP2_TAG_LEN,
            "slot0_wrapped_ak_offset": A4_SLOT_OFFSET + SLOT_WRAPPED,
            "slot0_C_offset": A4_SLOT_OFFSET + SLOT_C,
            "slot0_joint_tag_offset": A4_SLOT_OFFSET + SLOT_TAG,
            "slot_size": A4_SLOT_SIZE,
            "slot_public_size": A4_SLOT_PUBLIC_SIZE,
            "slot_offset": A4_SLOT_OFFSET,
            "header_tag_size": A4_HEADER_TAG_SIZE,
            "header_tag_offset_n1": header_tag_offset(1),
            "header_len_n1": header_len(1),
            "labels_hex": {
                "HBIND": L4_HBIND.hex(),
                "AK_KEY": L4_AK_KEY.hex(),
                "AK_AAD": L4_AK_AAD.hex(),
                "K1": L4_K1.hex(),
                "K2": L4_K2.hex(),
                "PAD": L4_PAD.hex(),
                "TAG": L4_TAG.hex(),
                "HTAG": L4_HTAG.hex(),
                "AEAD_KEY": L4_AEAD_KEY.hex(),
            },
        },
        "crypto_self_tests": test,
        "roundtrip_n1_recipient0": ok_open0,
        "roundtrip_n2_recipient0": ok_open2,
        "roundtrip_n2_recipient1": ok_open1,
        "wrong_recipient_rejected": opened1 is not None and open_header(h2, other_sk) is None,
        "negative_cases_rejected": negative_results,
        "replay_accepted_stateless": ok_replay,
        "sizes": sizes,
        "all_functional_tests_pass": all_functional_tests,
        "vector_draft": vector,
    }
    return result


def main():
    out_dir = Path(__file__).resolve().parent
    out_path = out_dir / "dp2_envelope_toy_results.json"
    log_path = out_dir / "dp2_envelope_toy_run.log"
    t0 = time.time()
    result = run()
    with open(out_path, "w", encoding="utf-8", newline="\n") as f:
        json.dump(result, f, indent=2, ensure_ascii=False)
        f.write("\n")
    lines = [
        "command: python review/g310_envelope/dp2_envelope_toy.py",
        "python: " + sys.version.split()[0],
        "status: " + result["status"],
        "verdict=" + result["verdict"] + " meets_P0_support_requirement=" + str(result["meets_P0_support_requirement"]),
        "limitations: " + " | ".join(result["limitations"]),
        "crypto_self_tests: " + json.dumps(result["crypto_self_tests"], sort_keys=True),
        "roundtrip_n1_recipient0=%s roundtrip_n2_recipient0=%s roundtrip_n2_recipient1=%s"
        % (result["roundtrip_n1_recipient0"], result["roundtrip_n2_recipient0"], result["roundtrip_n2_recipient1"]),
        "replay_accepted_stateless=%s" % result["replay_accepted_stateless"],
        "negative_cases_rejected: " + json.dumps(result["negative_cases_rejected"], sort_keys=True),
        "sizes: " + json.dumps(result["sizes"], sort_keys=True),
        "all_functional_tests_pass=" + str(result["all_functional_tests_pass"]),
        "results: " + str(out_path),
        "elapsed_seconds=%.3f" % (time.time() - t0),
    ]
    with open(log_path, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines) + "\n")
    print("\n".join(lines))
    if not result["all_functional_tests_pass"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
