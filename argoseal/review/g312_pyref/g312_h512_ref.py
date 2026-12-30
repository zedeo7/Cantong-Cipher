#!/usr/bin/env python3
"""Independent Python byte reference for the H512 canonical v1 research candidate.

This module uses only the Python standard library. It was written from the
published formulas in G3.11_H512.md and G3.11_H512_ENVELOPE.md; it does not
import or invoke any G3.11 toy/reference implementation.

Scope: K_raw, K_pad, K_tag, K_ak, Pad, C, T and the K_in/K_out views of X.
It contains no X-Wing, KEM, AK wrapping, header serialization, AEAD, suite,
or production archive codec.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import struct
import sys
from pathlib import Path
from typing import Any


SCHEMA = "cantong-x-g312-h512-pyref-kat/1"
SPEC = "canonical-v1.1 (G3.12 H512 spec; labels/formulas from G3.11 ENVELOPE sections 1.1/1.4)"

LABELS: dict[str, bytes] = {
    "PADKEY": b"ARGSEAL4/h512/pad-key/v1\0",
    "TAGKEY": b"ARGSEAL4/h512/tag-key/v1\0",
    "AK": b"ARGSEAL4/h512/ak-wrap-key/v1\0",
    "PAD": b"ARGSEAL4/h512/pad/v1\0",
    "TAG": b"ARGSEAL4/h512/xseed-tag/v1\0",
}

EXPECTED_LENGTHS = {
    "ss1": 32,
    "ss2": 32,
    "ctx": 34,
    "nonce": 24,
    "X": 128,
    "K_raw": 64,
    "K_pad": 64,
    "K_tag": 64,
    "K_ak": 32,
    "Pad": 128,
    "C": 128,
    "T": 64,
    "K_in": 64,
    "K_out": 64,
}


class KATError(ValueError):
    """A byte-level KAT or reference invariant failed."""


def _require_length(name: str, value: bytes, length: int) -> None:
    if len(value) != length:
        raise KATError(f"{name}: expected {length} bytes, got {len(value)}")


def _field(data: bytes) -> dict[str, Any]:
    return {"hex": data.hex(), "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}


def _hmac(digest: Any, key: bytes, message: bytes) -> bytes:
    return hmac.new(key, message, digest).digest()


def kdf_label(digest: Any, key: bytes, label: bytes, ctx: bytes) -> bytes:
    """HMAC-Digest(key, label || ctx); label bytes include the terminal NUL."""
    return _hmac(digest, key, label + ctx)


def pad_block(k_pad: bytes, ctx: bytes, nonce: bytes, counter: int) -> bytes:
    """One 64-byte Pad block, with an unsigned big-endian 32-bit counter."""
    _require_length("K_pad", k_pad, 64)
    _require_length("ctx", ctx, 34)
    _require_length("nonce", nonce, 24)
    if not 0 <= counter <= 0xFFFFFFFF:
        raise KATError("Pad counter outside uint32")
    return _hmac(
        hashlib.sha512,
        k_pad,
        LABELS["PAD"] + ctx + nonce + struct.pack(">I", counter),
    )


def compute_tag(k_tag: bytes, ctx: bytes, nonce: bytes, ciphertext: bytes, tag_label: bytes = LABELS["TAG"]) -> bytes:
    """T = HMAC-SHA512(K_tag, tag_label || ctx || nonce || C)."""
    _require_length("K_tag", k_tag, 64)
    _require_length("ctx", ctx, 34)
    _require_length("nonce", nonce, 24)
    _require_length("C", ciphertext, 128)
    return _hmac(hashlib.sha512, k_tag, tag_label + ctx + nonce + ciphertext)


def derive(ss1: bytes, ss2: bytes, ctx: bytes, nonce: bytes, X: bytes) -> dict[str, bytes]:
    """Evaluate canonical H512 objects exactly as specified (hex/byte level)."""
    _require_length("ss1", ss1, 32)
    _require_length("ss2", ss2, 32)
    _require_length("ctx", ctx, 34)
    _require_length("nonce", nonce, 24)
    _require_length("X", X, 128)

    k_raw = ss1 + ss2
    k_pad = kdf_label(hashlib.sha512, k_raw, LABELS["PADKEY"], ctx)
    k_tag = kdf_label(hashlib.sha512, k_raw, LABELS["TAGKEY"], ctx)
    k_ak = kdf_label(hashlib.sha256, k_raw, LABELS["AK"], ctx)
    pad = pad_block(k_pad, ctx, nonce, 0) + pad_block(k_pad, ctx, nonce, 1)
    ciphertext = bytes(left ^ right for left, right in zip(X, pad))
    tag = compute_tag(k_tag, ctx, nonce, ciphertext)
    out = {
        "K_raw": k_raw,
        "K_pad": k_pad,
        "K_tag": k_tag,
        "K_ak": k_ak,
        "Pad": pad,
        "C": ciphertext,
        "T": tag,
        "X": X,
        "K_in": X[:64],
        "K_out": X[64:128],
    }
    for name, value in out.items():
        _require_length(name, value, EXPECTED_LENGTHS[name])
    return out


def verify_tag(k_tag: bytes, ctx: bytes, nonce: bytes, ciphertext: bytes, tag: bytes) -> bool:
    """Constant-time tag comparison, with no unauthenticated X recovery."""
    _require_length("tag", tag, 64)
    expected = compute_tag(k_tag, ctx, nonce, ciphertext)
    return hmac.compare_digest(expected, tag)


def open_seed(ss1: bytes, ss2: bytes, ctx: bytes, nonce: bytes, ciphertext: bytes, tag: bytes) -> bytes:
    """Verify T before XOR. Raises KATError for a mismatch; returns X on success."""
    _require_length("ss1", ss1, 32)
    _require_length("ss2", ss2, 32)
    _require_length("C", ciphertext, 128)
    _require_length("tag", tag, 64)
    k_raw = ss1 + ss2
    k_tag = kdf_label(hashlib.sha512, k_raw, LABELS["TAGKEY"], ctx)
    if not verify_tag(k_tag, ctx, nonce, ciphertext, tag):
        raise KATError("H512 tag mismatch")
    k_pad = kdf_label(hashlib.sha512, k_raw, LABELS["PADKEY"], ctx)
    pad = pad_block(k_pad, ctx, nonce, 0) + pad_block(k_pad, ctx, nonce, 1)
    return bytes(left ^ right for left, right in zip(ciphertext, pad))


def fixed_inputs() -> dict[str, bytes]:
    """The fixed G3.12 T5 vector inputs (independent synthetic test values)."""
    return {
        "ss1": bytes(range(0x00, 0x20)),
        "ss2": bytes(range(0x20, 0x40)),
        "ctx": bytes(range(0x00, 0x22)),
        "nonce": bytes(range(0x40, 0x58)),
        "X": bytes(range(0x00, 0x80)),
    }


def kat_document() -> dict[str, Any]:
    inputs = fixed_inputs()
    out = derive(**inputs)
    order = ["X", "K_raw", "K_pad", "K_tag", "K_ak", "Pad", "C", "T", "K_in", "K_out"]
    doc: dict[str, Any] = {
        "schema": SCHEMA,
        "spec": SPEC,
        "spec_version": "canonical-v1.1",
        "normative_core_kat": "argoseal/review/g312_spec/h512_kat_core_v1_1.json",
        "scope": "H512 canonical v1 byte/formula reference only; not production; no X-Wing, KEM, AEAD, header, or new suite.",
        "encoding": "lowercase hex; sha256 is over the decoded bytes",
        "labels": {
            name: {"ascii_escaped": value.decode("ascii").replace("\0", "\\0"), "hex": value.hex()}
            for name, value in LABELS.items()
        },
        "inputs": {name: _field(inputs[name]) for name in ("ss1", "ss2", "ctx", "nonce")},
        "construction": {
            "K_raw": "ss1 || ss2 (two 32-byte shares)",
            "K_pad": "HMAC-SHA512(K_raw, PADKEY || ctx); 64 bytes",
            "K_tag": "HMAC-SHA512(K_raw, TAGKEY || ctx); 64 bytes",
            "K_ak": "HMAC-SHA256(K_raw, AK || ctx); 32 bytes",
            "Pad": "HMAC-SHA512(K_pad, PAD || ctx || nonce || BE32(0)) || HMAC-SHA512(K_pad, PAD || ctx || nonce || BE32(1))",
            "C": "X xor Pad, bytewise; both 128 bytes",
            "T": "HMAC-SHA512(K_tag, TAG || ctx || nonce || C); full 64 bytes",
            "K_in": "X[0:64]",
            "K_out": "X[64:128]",
        },
    }
    for name in order:
        doc[name] = _field(out[name])
    return doc


def verify_document(doc: dict[str, Any]) -> dict[str, Any]:
    """Recompute and compare every value of the fixed KAT document."""
    if doc.get("schema") != SCHEMA:
        raise KATError("unexpected schema")
    if doc.get("spec") != SPEC:
        raise KATError("unexpected spec identifier")
    if doc.get("spec_version") != "canonical-v1.1":
        raise KATError("unexpected canonical spec version")
    inputs = fixed_inputs()
    for name in ("ss1", "ss2", "ctx", "nonce"):
        if doc.get("inputs", {}).get(name, {}).get("hex") != inputs[name].hex():
            raise KATError(f"fixed input {name} differs")
    expected_labels = {
        name: {"ascii_escaped": value.decode("ascii").replace("\0", "\\0"), "hex": value.hex()}
        for name, value in LABELS.items()
    }
    if doc.get("labels") != expected_labels:
        raise KATError("label table differs")
    out = derive(**inputs)
    checked = []
    for name, value in out.items():
        obj = doc.get(name)
        if not isinstance(obj, dict):
            raise KATError(f"missing field {name}")
        want = _field(value)
        if obj.get("hex") != want["hex"] or obj.get("sha256") != want["sha256"] or obj.get("bytes") != want["bytes"]:
            raise KATError(f"field mismatch: {name}")
        if hashlib.sha256(bytes.fromhex(obj["hex"])).hexdigest() != obj["sha256"]:
            raise KATError(f"sha256 mismatch: {name}")
        checked.append(name)
    return {"ok": True, "schema": SCHEMA, "checked_fields": checked}


def selftest() -> dict[str, Any]:
    inputs = fixed_inputs()
    out = derive(**inputs)
    ctx, nonce, ciphertext, tag = inputs["ctx"], inputs["nonce"], out["C"], out["T"]
    k_tag = out["K_tag"]

    wrong_label_tag = compute_tag(
        k_tag, ctx, nonce, ciphertext, b"ARGSEAL4/h512/xseed-tag/v2\0"
    )
    wrong_nonce = bytes([nonce[0] ^ 1]) + nonce[1:]
    wrong_nonce_tag = compute_tag(k_tag, ctx, wrong_nonce, ciphertext)
    changed_c = bytes([ciphertext[0] ^ 1]) + ciphertext[1:]

    checks = {
        "original_tag_accepts": verify_tag(k_tag, ctx, nonce, ciphertext, tag),
        "wrong_tag_label_rejected": not verify_tag(k_tag, ctx, nonce, ciphertext, wrong_label_tag),
        "wrong_nonce_rejected": not verify_tag(k_tag, ctx, wrong_nonce, ciphertext, tag)
        and not verify_tag(k_tag, ctx, nonce, ciphertext, wrong_nonce_tag),
        "modified_c_rejected": not verify_tag(k_tag, ctx, nonce, changed_c, tag),
        "wrong_tag_key_rejected": not verify_tag(out["K_pad"], ctx, nonce, ciphertext, tag),
        "recovery_accepts_original": open_seed(inputs["ss1"], inputs["ss2"], ctx, nonce, ciphertext, tag) == inputs["X"],
        "recovery_rejects_changed_c_before_xor": False,
    }
    try:
        open_seed(inputs["ss1"], inputs["ss2"], ctx, nonce, changed_c, tag)
    except KATError:
        checks["recovery_rejects_changed_c_before_xor"] = True

    if not all(checks.values()):
        raise KATError(f"H512 negative self-test failed: {checks}")
    return {
        "ok": True,
        "checks": checks,
        "negative_cases": {
            "wrong_tag_label_tag_hex": wrong_label_tag.hex(),
            "wrong_nonce_hex": wrong_nonce.hex(),
            "wrong_nonce_tag_hex": wrong_nonce_tag.hex(),
            "modified_c_hex": changed_c.hex(),
        },
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p_kat = sub.add_parser("kat", help="emit the deterministic fixed-vector JSON")
    p_kat.add_argument("-o", "--output", help="write JSON here instead of stdout")
    p_verify = sub.add_parser("verify", help="recompute and verify a KAT JSON document")
    p_verify.add_argument("document")
    p_verify.add_argument("-o", "--output")
    p_self = sub.add_parser("selftest", help="run tag/nonce/ciphertext negative checks")
    p_self.add_argument("-o", "--output")
    ns = ap.parse_args(argv)

    if ns.cmd == "kat":
        result: Any = kat_document()
    elif ns.cmd == "verify":
        result = verify_document(json.loads(Path(ns.document).read_text(encoding="utf-8")))
    else:
        result = selftest()
    text = json.dumps(result, ensure_ascii=True, indent=2) + "\n"
    if ns.output:
        # write_bytes keeps LF on every platform and works on Python 3.9.
        Path(ns.output).write_bytes(text.encode("utf-8"))
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KATError as exc:
        print(f"H512 reference error: {exc}", file=sys.stderr)
        raise SystemExit(1)
