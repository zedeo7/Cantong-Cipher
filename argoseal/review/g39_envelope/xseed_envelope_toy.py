#!/usr/bin/env python3
"""Toy/mock validator for the proposed ARGSEAL4 / suite 6 / transform 3 X-Seed header.

This is NOT production code and NOT a cryptographic audit.  It:
  * implements the proposed 48-byte v4 prefix and extended 2472-byte recipient
    slots: AK KEM-ciphertext/shared-secret wraps AK, and two independent
    X-Wing-shaped encapsulations (two 256-bit shared secrets) wrap X-Seed;
  * uses real XChaCha20-Poly1305 (pure Python, checked against an RFC 8439
    ChaCha20-Poly1305 vector and a published HChaCha20 vector);
  * replaces X-Wing with a deterministic hash-based toy KEM of the same byte
    sizes (32-byte shared secret, 1120-byte ciphertext, 1216-byte public key);
  * checks round trips, wrong recipients, narrow tampering, and replay.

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
A4_XSEED_CT_LEN = A4_XSEED_LEN + 16
A4_SLOT_SIZE = 2472
A4_SLOT_PUBLIC_SIZE = 2280
A4_SLOT_OFFSET = A4_PREFIX_SIZE
A4_MAX_SLOTS = 256
A4_HEADER_TAG_SIZE = 16

# Shared labels follow the slot-wrapped revision; see G3.9_XSEED_ENVELOPE.md.
L4_HBIND = b"ARGSEAL3/slot-xseed-hbind/v2\x00"
L4_SLOT_KEY = b"ARGSEAL3/slot-key/v2\x00"              # wraps AK with ss1
L4_SLOT_AAD = b"ARGSEAL3/slot-aad/v2\x00"
L4_SLOT_XSEED_KEY = b"ARGSEAL3/slot-xseed-key/v2\x00"  # wraps X with ss1||ss2
L4_SLOT_XSEED_AAD = b"ARGSEAL3/slot-xseed-aad/v2\x00"
L4_HTAG = b"ARGSEAL3/header-tag/v2\x00"
L4_AEAD_KEY = b"ARGSEAL3/aead-key/v2\x00"
L4_CHUNK = b"ARGSEAL3/chunk/v2\x00"
L4_FOOTER = b"ARGSEAL3/footer/v2\x00"
L4_EOF = b"ARGSEAL3/eof/v2\x00"
# The recipient hint is a public lookup hash of the same X-Wing public key.
L_RECIPIENT_HINT = b"ARGSEAL3/recipient-hint/v1\x00"

SLOT_HINT = 0
SLOT_NONCE = 16
SLOT_KEM = 40
SLOT_KEM_XSEED = 1160
SLOT_WRAPPED = 2280
SLOT_WRAPPED_XSEED = 2328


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


def slot_key(ss: bytes, slot_nonce: bytes, hbind: bytes, index: int) -> bytes:
    return hkdf_sha256(ss, slot_nonce, L4_SLOT_KEY + hbind + u16(index))


def slot_aad(hbind: bytes, index: int) -> bytes:
    return L4_SLOT_AAD + hbind + u16(index)


def slot_xseed_key(ss1: bytes, ss2: bytes, slot_nonce: bytes, hbind: bytes, index: int) -> bytes:
    # Two independent 256-bit X-Wing shared secrets supply 512 secret IKM bits.
    # The 32-byte output is nevertheless only a 256-bit AEAD key: the newest
    # G3.9 red-team blocker applies and this toy is NOT a P0 fix.
    return hkdf_sha256(ss1 + ss2, slot_nonce, L4_SLOT_XSEED_KEY + hbind + u16(index))


def slot_xseed_aad(hbind: bytes, index: int) -> bytes:
    return L4_SLOT_XSEED_AAD + hbind + u16(index)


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
        eph_ak, eph_xs = ephemeral_seeds[i]
        ct_ak, ss_ak = toy_encaps(pk, eph_ak)
        ct_xs, ss_xs = toy_encaps(pk, eph_xs)
        header[start + SLOT_KEM : start + SLOT_KEM + 1120] = ct_ak
        header[start + SLOT_KEM_XSEED : start + SLOT_KEM_XSEED + 1120] = ct_xs
    hbind = compute_hbind(bytes(header), n)
    for i, pk in enumerate(recipients):
        start = A4_SLOT_OFFSET + i * A4_SLOT_SIZE
        eph_ak, eph_xs = ephemeral_seeds[i]
        _, ss_ak = toy_encaps(pk, eph_ak)
        _, ss_xs = toy_encaps(pk, eph_xs)
        ks_ak = slot_key(ss_ak, slot_nonces[i], hbind, i)
        wrapped_ak = xaead_seal(ks_ak, slot_nonces[i], slot_aad(hbind, i), ak)
        assert len(wrapped_ak) == 48
        header[start + SLOT_WRAPPED : start + SLOT_WRAPPED + 48] = wrapped_ak
        ks_xs = slot_xseed_key(ss_ak, ss_xs, slot_nonces[i], hbind, i)
        wrapped_xs = xaead_seal(ks_xs, slot_nonces[i], slot_xseed_aad(hbind, i), xseed)
        assert len(wrapped_xs) == A4_XSEED_CT_LEN
        header[start + SLOT_WRAPPED_XSEED : start + SLOT_WRAPPED_XSEED + A4_XSEED_CT_LEN] = wrapped_xs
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
        ss_ak = toy_decaps(recipient_sk, header[start + SLOT_KEM : start + SLOT_KEM + 1120])
        ss_xs = toy_decaps(recipient_sk, header[start + SLOT_KEM_XSEED : start + SLOT_KEM_XSEED + 1120])
        if ss_ak is None or ss_xs is None:
            continue
        slot_nonce = header[start + SLOT_NONCE : start + SLOT_NONCE + 24]
        ks = slot_key(ss_ak, slot_nonce, hbind, i)
        opened = xaead_open(
            ks,
            slot_nonce,
            slot_aad(hbind, i),
            header[start + SLOT_WRAPPED : start + SLOT_WRAPPED + 48],
        )
        if opened is None or len(opened) != 32:
            continue
        ak = opened
        empty = xaead_open(ak, htag_nonce, htag_aad, tag)
        if empty != b"":
            continue
        kxs = slot_xseed_key(ss_ak, ss_xs, slot_nonce, hbind, i)
        xseed = xaead_open(
            kxs,
            slot_nonce,
            slot_xseed_aad(hbind, i),
            header[start + SLOT_WRAPPED_XSEED : start + SLOT_WRAPPED_XSEED + A4_XSEED_CT_LEN],
        )
        if xseed is None or len(xseed) != A4_XSEED_LEN:
            continue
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
    xct2_off = slot0 + SLOT_WRAPPED_XSEED

    def set_field(h, start, replacement):
        b = bytearray(h)
        b[start : start + len(replacement)] = replacement
        return bytes(b)

    negative_cases = [
        ("wrapped_xseed_ciphertext_bit_flip", mutate(h2, xct2_off), inputs["recipients"][0][0]),
        ("slot_public_nonce_bit_flip", mutate(h2, slot0 + SLOT_NONCE), inputs["recipients"][0][0]),
        ("kem_ct_ak_bit_flip", mutate(h2, slot0 + SLOT_KEM), inputs["recipients"][0][0]),
        ("kem_ct_xseed_bit_flip", mutate(h2, slot0 + SLOT_KEM_XSEED), inputs["recipients"][0][0]),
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
    swapped[xct2_off : xct2_off + A4_XSEED_CT_LEN] = h2_alt[xct2_off : xct2_off + A4_XSEED_CT_LEN]
    negative_results["xseed_ct_swap_between_headers"] = open_header(bytes(swapped), inputs["recipients"][0][0]) is None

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
        "name": "TOY ONLY / REJECTED AS P0 FIX: ARGSEAL4/suite6/transform3 two-X-Wing-plus-32B-AEAD-key envelope",
        "not_production": True,
        "kem": "deterministic hash-based toy KEM, NOT X-Wing",
        "aead": "pure-Python XChaCha20-Poly1305 with a 32-byte key; checked against RFC 8439 / libsodium HChaCha20 vectors. This is the rejected 256-bit final-key construction.",
        "inputs": {
            "ak_hex": inputs["ak"].hex(),
            "xseed_hex": inputs["xseed"].hex(),
            "nonce_prefix_hex": inputs["nonce_prefix"].hex(),
            "recipient_seed0_hex": bytes((11 * i + 0x31) & 0xFF for i in range(32)).hex(),
            "slot0_nonce_hex": inputs["slot_nonces"][0].hex(),
            "slot0_ephemeral_seed_ak_hex": inputs["ephemerals"][0][0].hex(),
            "slot0_ephemeral_seed_xseed_hex": inputs["ephemerals"][0][1].hex(),
        },
        "header_n1_hex": h1.hex(),
        "header_n1_sha256": hashlib.sha256(h1).hexdigest(),
        "hbind_n1_hex": built1["hbind"].hex(),
        "hfull_n1_hex": built1["hfull"].hex(),
        "k_aead_n1_hex": built1["k_aead"].hex(),
        "k_in_n1_hex": built1["k_in"].hex(),
        "k_out_n1_hex": built1["k_out"].hex(),
        "header_tag_n1_hex": h1[-16:].hex(),
    }
    result = {
        "schema": "argoseal-g39-xseed-envelope-toy-v1",
        "generated_local": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "status": "BLOCKER / NOT A P0 FIX; toy/structure demonstration only; fake KEM; not audited",
        "verdict": "BLOCKER_UNRESOLVED",
        "meets_P0_support_requirement": False,
        "blocker": "Two independent X-Wing shared secrets give 512 bits of IKM, but the final XChaCha20-Poly1305 key is only 32 bytes. A public-ciphertext adversary can enumerate the final 256-bit key and obtain candidate X/K_in (|S_h| <= 2^256).",
        "constants": {
            "magic": A4_MAGIC.decode("ascii"),
            "version": A4_VERSION,
            "suite": A4_SUITE_XSEED,
            "transform_id": A4_TRANSFORM_XSEED,
            "prefix_size": A4_PREFIX_SIZE,
            "xseed_len": A4_XSEED_LEN,
            "xseed_ciphertext_len": A4_XSEED_CT_LEN,
            "slot0_wrapped_ak_offset": A4_SLOT_OFFSET + SLOT_WRAPPED,
            "slot0_wrapped_xseed_offset": A4_SLOT_OFFSET + SLOT_WRAPPED_XSEED,
            "slot_size": A4_SLOT_SIZE,
            "slot_public_size": A4_SLOT_PUBLIC_SIZE,
            "slot_offset": A4_SLOT_OFFSET,
            "header_tag_size": A4_HEADER_TAG_SIZE,
            "header_tag_offset_n1": header_tag_offset(1),
            "header_len_n1": header_len(1),
            "labels_hex": {
                "HBIND": L4_HBIND.hex(),
                "SLOT_KEY": L4_SLOT_KEY.hex(),
                "SLOT_AAD": L4_SLOT_AAD.hex(),
                "SLOT_XSEED_KEY": L4_SLOT_XSEED_KEY.hex(),
                "SLOT_XSEED_AAD": L4_SLOT_XSEED_AAD.hex(),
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
    out_path = out_dir / "xseed_envelope_toy_results.json"
    log_path = out_dir / "xseed_envelope_toy_run.log"
    t0 = time.time()
    result = run()
    with open(out_path, "w", encoding="utf-8", newline="\n") as f:
        json.dump(result, f, indent=2, ensure_ascii=False)
        f.write("\n")
    lines = [
        "command: python review/g39_envelope/xseed_envelope_toy.py",
        "python: " + sys.version.split()[0],
        "status: BLOCKER / NOT A P0 FIX; toy/structure demonstration only; fake KEM; 32-byte final AEAD key",
        "verdict=" + result["verdict"] + " meets_P0_support_requirement=" + str(result["meets_P0_support_requirement"]),
        "blocker: " + result["blocker"],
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
