#!/usr/bin/env python3
"""G3.5 T64-2 instance checks (read-only; emits facts, not security claims).

Checks the exact T64-2 key-schedule bytes against the KAT, records header-hash
dependencies, and gives the n=8 identity-permutation toy counterexample.
No production file is modified.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import struct
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]


def extract(hash_name: str, salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt, ikm, hash_name).digest()


def expand(hash_name: str, prk: bytes, info: bytes, length: int) -> bytes:
    out = b""
    t = b""
    i = 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([i]), hash_name).digest()
        out += t
        i += 1
    return out[:length]


def main() -> None:
    kat = json.loads((ROOT / "docs/vectors-a2-t64.json").read_text(encoding="utf-8"))["kat"]
    fmt_src = (ROOT / "a2_format.go").read_text(encoding="utf-8")
    t64_src = (ROOT / "t64_2.go").read_text(encoding="utf-8")
    stream_src = (ROOT / "a2_stream.go").read_text(encoding="utf-8")

    label_in = b"ARGSEAL3/tensor64-v2/key-in/v1\x00"
    label_out = b"ARGSEAL3/tensor64-v2/key-out/v1\x00"
    label_aead = b"ARGSEAL3/aead-key/v1\x00"
    params = bytes.fromhex(kat["p_t64_hex"])

    # Exact source literals (Go escapes \x00); guards against quoting drift.
    assert 'a2LabelT64In         = []byte("ARGSEAL3/tensor64-v2/key-in/v1\\x00")' in fmt_src
    assert 'a2LabelT64Out        = []byte("ARGSEAL3/tensor64-v2/key-out/v1\\x00")' in fmt_src
    assert 'a2LabelAEADKey       = []byte("ARGSEAL3/aead-key/v1\\x00")' in fmt_src
    assert 't64v2LabelIn   = "ARGSEAL3/tensor64-v2/key-in/v1\\x00"' in t64_src
    assert 't64v2LabelOut  = "ARGSEAL3/tensor64-v2/key-out/v1\\x00"' in t64_src
    assert "kaead = a2HKDF32(ak[:], h.NoncePrefix[:], kInfo)" in stream_src
    assert "hkdf.New(sha512.New, ak, headerHash, info)" in t64_src
    assert "hkdf.New(sha256.New, ikm, salt, info)" in stream_src

    info_in = label_in + params
    info_out = label_out + params
    assert info_in.hex() == kat["info_in_hex"]
    assert info_out.hex() == kat["info_out_hex"]

    print("== exact labels and info (NUL is part of the label) ==")
    print(f"L2_T64IN  len={len(label_in)} hex={label_in.hex()}")
    print(f"L2_T64OUT len={len(label_out)} hex={label_out.hex()}")
    print(f"L2_AEADKEY len={len(label_aead)} hex={label_aead.hex()}")
    print(f"P_T64 len={len(params)} hex={params.hex()}")
    print(f"info_in len={len(info_in)}; info_out len={len(info_out)}; labels differ={label_in != label_out}")

    ak = bytes.fromhex(kat["ak_hex"])
    h_full = bytes.fromhex(kat["h_full_hex"])
    assert hashlib.sha256(kat["header_ascii"].encode("ascii")).hexdigest() == h_full.hex()
    assert len(ak) == 32 and len(h_full) == 32

    prk512 = extract("sha512", h_full, ak)
    k_in = expand("sha512", prk512, info_in, 64)
    k_out = expand("sha512", prk512, info_out, 64)
    print("\n== KAT derivation, implemented directly from RFC 5869 HMAC ==")
    print(f"PRK_T (HMAC-SHA512 keyed by H_full, msg AK) = {prk512.hex()}")
    print(f"K_in  ({len(k_in)} B) = {k_in.hex()}")
    print(f"K_out ({len(k_out)} B) = {k_out.hex()}")
    print(f"matches vectors K_in={k_in.hex() == kat['k_in_hex']}; "
          f"K_out={k_out.hex() == kat['k_out_hex']}; K_in!=K_out={k_in != k_out}")
    assert k_in.hex() == kat["k_in_hex"] and k_out.hex() == kat["k_out_hex"]
    # Expand is a single HMAC block for L=64=hash length.
    assert k_in == hmac.new(prk512, info_in + b"\x01", "sha512").digest()
    assert k_out == hmac.new(prk512, info_out + b"\x01", "sha512").digest()

    # Synthetic K_aead check: same KAT AK, arbitrary public nonce_prefix; no
    # independent expected vector is asserted, only the exact code formula.
    nonce_prefix = bytes(range(16))
    prk256 = extract("sha256", nonce_prefix, ak)
    k_aead = expand("sha256", prk256, label_aead + h_full, 32)
    print("\n== K_aead formula (synthetic nonce_prefix=00..0f; formula check only) ==")
    print(f"PRK_A (HMAC-SHA256 keyed by nonce_prefix, msg AK) = {prk256.hex()}")
    print(f"K_aead ({len(k_aead)} B) = {k_aead.hex()}")
    print("K_aead info = L2_AEADKEY || H_full; salt = nonce_prefix")

    print("\n== support/correlation facts (not enumerated) ==")
    print("For fixed public header context, AK -> (K_aead,K_in,K_out) is deterministic:")
    print("  |support| <= 2^256 for the whole triple, not 2^(256+512+512).")
    print("  H(K_aead,K_in,K_out | Header) <= H(AK | Header) <= H(AK) <= 256 bits.")

    # H_full covers the complete Header, including wrapped_ak and header_tag,
    # both of which are computed using AK. Demonstrate this with an A2-X sample.
    sample = (ROOT / "examples/sample.zip.a2x.aseal").read_bytes()
    header_len = struct.unpack(">I", sample[16:20])[0]
    slot_count = struct.unpack(">H", sample[40:42])[0]
    prefix_len = 48 + 1208 * slot_count
    tag_off = prefix_len
    wrapped0_off = 48 + 1160
    header = sample[:header_len]
    h0 = hashlib.sha256(header).digest()
    tampered = bytearray(header)
    tampered[tag_off] ^= 1
    h1 = hashlib.sha256(tampered).digest()
    print("\n== sample A2-X Header ==")
    print(f"header_len={header_len} slot_count={slot_count} prefix_len={prefix_len}")
    print(f"first wrapped_ak at [{wrapped0_off},{wrapped0_off+48}); header_tag at [{tag_off},{tag_off+16})")
    print(f"H_full = {h0.hex()}")
    print(f"SHA-256(header with one header_tag bit flipped) = {h1.hex()}")
    print(f"H_full changes under header_tag flip={h1 != h0} (H_full includes AK-keyed tag material)")

    # Identity counterexample toy: n=8, P(x)=x, E(x)=x xor K1 xor K2.
    nbytes = 1
    n = 8 * nbytes
    deltas = {(a ^ b).to_bytes(nbytes, "big") for a in range(2**n) for b in range(2**n)}
    assert len(deltas) == 2**n
    for d in deltas:
        x0 = b"\x00"
        x1 = b"\x01"
        y0 = bytes(u ^ v for u, v in zip(x0, d))
        y1 = bytes(u ^ v for u, v in zip(x1, d))
        assert bytes(u ^ v for u, v in zip(y0, y1)) == b"\x01"
    print("\n== identity-P toy counterexample (n=8 bits, full key enumeration) ==")
    print(f"distinct permutations E=P_id(x) xor K1 xor K2 over {2**n}^2 key pairs: {len(deltas)} (=2^{n}), not 2^{n}!")
    print("for every key pair E(0) xor E(1) = 1; a random permutation satisfies this with probability 1/(2^n-1)")
    print(f"n=8: 1/{2**n-1}; n=512: 1/(2^512-1). distinguisher makes 2 construction queries, no P query.")

    print("\nRESULT: PASS (consistency/instance facts only; no security conclusion)")


if __name__ == "__main__":
    main()
