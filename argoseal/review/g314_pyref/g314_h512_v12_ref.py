#!/usr/bin/env python3
"""Independent stdlib reference and fixed KAT for H512 canonical v1.2.

v1.2 changes only K_ak: it is the first 32 bytes of
HMAC-SHA512(K_raw, L_AK || ctx). K_raw/K_pad/K_tag/Pad/C/T/K_in/K_out remain
the canonical v1.1 formulas. This is a research byte reference, not a
production implementation, and carries no security proof.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import struct
import sys
from pathlib import Path


SCHEMA = "cantong-x-g314-h512-pyref-kat-v12/1"
SPEC_VERSION = "canonical-v1.2"
SPEC = "H512 canonical v1.2 (G3.14 T2 final spec JSON; /v2 AK/envelope profile with shared core KDF labels kept /v1)"
LABELS = {
    "PADKEY": b"ARGSEAL4/h512/pad-key/v1\0",
    "TAGKEY": b"ARGSEAL4/h512/tag-key/v1\0",
    "AK": b"ARGSEAL4/h512/ak-wrap-key/v2\0",
    "PAD": b"ARGSEAL4/h512/pad/v1\0",
    "TAG": b"ARGSEAL4/h512/xseed-tag/v1\0",
}
V11_AK_LABEL = b"ARGSEAL4/h512/ak-wrap-key/v1\0"
LENGTHS = {"ss1": 32, "ss2": 32, "ctx": 34, "nonce": 24, "X": 128,
           "K_raw": 64, "K_pad": 64, "K_tag": 64, "K_ak": 32,
           "Pad": 128, "C": 128, "T": 64, "K_in": 64, "K_out": 64}


class KATError(ValueError):
    pass


def need(name: str, data: bytes, size: int) -> None:
    if len(data) != size:
        raise KATError(f"{name} must be {size} bytes, got {len(data)}")


def enc_field(data: bytes) -> dict:
    return {"hex": data.hex(), "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}


def hmac512(key: bytes, message: bytes) -> bytes:
    return hmac.new(key, message, hashlib.sha512).digest()


def kderived(key: bytes, label_name: str, ctx: bytes) -> bytes:
    return hmac512(key, LABELS[label_name] + ctx)


def pad_half(k_pad: bytes, ctx: bytes, nonce: bytes, counter: int) -> bytes:
    need("K_pad", k_pad, 64)
    need("ctx", ctx, 34)
    need("nonce", nonce, 24)
    if not 0 <= counter <= 0xFFFFFFFF:
        raise KATError("counter outside uint32")
    return hmac512(k_pad, LABELS["PAD"] + ctx + nonce + struct.pack(">I", counter))


def make_tag(k_tag: bytes, ctx: bytes, nonce: bytes, ciphertext: bytes,
             tag_label: bytes = None) -> bytes:
    if tag_label is None:
        tag_label = LABELS["TAG"]
    need("K_tag", k_tag, 64)
    need("ctx", ctx, 34)
    need("nonce", nonce, 24)
    need("C", ciphertext, 128)
    return hmac512(k_tag, tag_label + ctx + nonce + ciphertext)


def k_ak_v12(k_raw: bytes, ctx: bytes) -> tuple[bytes, bytes]:
    need("K_raw", k_raw, 64)
    need("ctx", ctx, 34)
    full = kderived(k_raw, "AK", ctx)
    return full[:32], full


def derive_v12(ss1: bytes, ss2: bytes, ctx: bytes, nonce: bytes, X: bytes) -> dict:
    need("ss1", ss1, 32)
    need("ss2", ss2, 32)
    need("ctx", ctx, 34)
    need("nonce", nonce, 24)
    need("X", X, 128)
    k_raw = ss1 + ss2
    k_pad = kderived(k_raw, "PADKEY", ctx)
    k_tag = kderived(k_raw, "TAGKEY", ctx)
    k_ak, _full_ak = k_ak_v12(k_raw, ctx)
    pad = pad_half(k_pad, ctx, nonce, 0) + pad_half(k_pad, ctx, nonce, 1)
    c = bytes(x ^ p for x, p in zip(X, pad))
    tag = make_tag(k_tag, ctx, nonce, c)
    result = {"K_raw": k_raw, "K_pad": k_pad, "K_tag": k_tag, "K_ak": k_ak,
              "Pad": pad, "C": c, "T": tag, "K_in": X[:64], "K_out": X[64:]}
    for name, value in result.items():
        need(name, value, LENGTHS[name])
    return result


def verify_tag(k_tag: bytes, ctx: bytes, nonce: bytes, c: bytes, tag: bytes) -> bool:
    need("tag", tag, 64)
    return hmac.compare_digest(make_tag(k_tag, ctx, nonce, c), tag)


def recover_X(ss1: bytes, ss2: bytes, ctx: bytes, nonce: bytes, c: bytes, tag: bytes) -> bytes:
    need("C", c, 128)
    need("tag", tag, 64)
    need("ss1", ss1, 32)
    need("ss2", ss2, 32)
    k_raw = ss1 + ss2
    k_tag = kderived(k_raw, "TAGKEY", ctx)
    if not verify_tag(k_tag, ctx, nonce, c, tag):
        raise KATError("v1.2 H512 tag mismatch")
    k_pad = kderived(k_raw, "PADKEY", ctx)
    pad = pad_half(k_pad, ctx, nonce, 0) + pad_half(k_pad, ctx, nonce, 1)
    return bytes(x ^ p for x, p in zip(c, pad))


def inputs() -> dict:
    return {"ss1": bytes(range(0x00, 0x20)), "ss2": bytes(range(0x20, 0x40)),
            "ctx": bytes(range(0x00, 0x22)), "nonce": bytes(range(0x40, 0x58)),
            "X": bytes(range(0x00, 0x80))}


def labels_json() -> dict:
    return {k: {"ascii": v.decode("ascii").replace("\0", "\\0"), "hex": v.hex()} for k, v in LABELS.items()}


def kat() -> dict:
    ins = inputs()
    out = derive_v12(**ins)
    full_ak = kderived(out["K_raw"], "AK", ins["ctx"])
    doc = {
        "schema": SCHEMA, "spec_version": SPEC_VERSION, "spec": SPEC,
        "normative_spec": "argoseal/review/g314_spec/h512_spec_v1_2.json; shared core KAT h512_kat_core_v1_2.json",
        "label_policy": "L_H512V2_AK = ARGSEAL4/h512/ak-wrap-key/v2\\0; L_H512_PADKEY/TAGKEY/PAD/TAG remain /v1 per final T2 spec; suite_id=7, transform_id=4 placeholder for envelope (outside this core KAT)",
        "scope": "v1.2 core byte reference only; no X-Wing/KEM/AEAD/header/new suite; not production or a security proof",
        "change_from_v11": "K_ak = Trunc32(HMAC-SHA512(K_raw, L_H512V2_AK||ctx)) with L_H512V2_AK=/v2; the four shared core KDF labels PADKEY/TAGKEY/PAD/TAG stay /v1 per final T2 spec, so only K_ak changes for the same direct ctx inputs",
        "labels": labels_json(),
        "inputs": {k: enc_field(ins[k]) for k in ("ss1", "ss2", "ctx", "nonce")},
        "K_ak_full_hmac_sha512": enc_field(full_ak),
        "construction": {
            "K_raw": "ss1 || ss2 (64B)",
            "K_pad": "HMAC-SHA512(K_raw, PADKEY||ctx)",
            "K_tag": "HMAC-SHA512(K_raw, TAGKEY||ctx)",
            "K_ak": "HMAC-SHA512(K_raw, AK||ctx)[0:32] (leftmost 32B truncation); NOT HMAC-SHA256 and NOT the suffix",
            "Pad": "HMAC-SHA512(K_pad, PAD||ctx||nonce||BE32(0)) || HMAC-SHA512(K_pad, PAD||ctx||nonce||BE32(1))",
            "C": "X xor Pad (128B)",
            "T": "HMAC-SHA512(K_tag, TAG||ctx||nonce||C), full 64B",
            "K_in": "X[0:64]", "K_out": "X[64:128]",
        },
    }
    for name in ("K_raw", "K_pad", "K_tag", "K_ak", "Pad", "C", "T", "K_in", "K_out"):
        doc[name] = enc_field(out[name])
    doc["X"] = enc_field(ins["X"])
    return doc


def verify_document(doc: dict) -> dict:
    if doc.get("schema") != SCHEMA or doc.get("spec_version") != SPEC_VERSION:
        raise KATError("unexpected v1.2 schema/spec_version")
    ins = inputs()
    for k in ("ss1", "ss2", "ctx", "nonce"):
        if doc.get("inputs", {}).get(k, {}).get("hex") != ins[k].hex():
            raise KATError(f"fixed input mismatch: {k}")
    if doc.get("labels") != labels_json():
        raise KATError("label profile mismatch")
    out = derive_v12(**ins)
    checked = []
    for name, value in out.items():
        want = enc_field(value)
        got = doc.get(name, {})
        if any(got.get(field) != want[field] for field in ("hex", "bytes", "sha256")):
            raise KATError(f"output mismatch: {name}")
        if hashlib.sha256(bytes.fromhex(got["hex"])).hexdigest() != got["sha256"]:
            raise KATError(f"sha256 field mismatch: {name}")
        checked.append(name)
    if doc.get("X") != enc_field(ins["X"]):
        raise KATError("X mismatch")
    full = kderived(out["K_raw"], "AK", ins["ctx"])
    if doc.get("K_ak_full_hmac_sha512") != enc_field(full):
        raise KATError("full HMAC-SHA512 AK digest mismatch")
    if out["K_ak"] != full[:32] or out["K_ak"] == full[32:]:
        raise KATError("K_ak is not the leftmost 32 bytes of HMAC-SHA512")
    old_hmac256 = hmac.new(out["K_raw"], V11_AK_LABEL + ins["ctx"], hashlib.sha256).digest()
    if out["K_ak"] == old_hmac256:
        raise KATError("v1.2 K_ak accidentally equals v1.1 HMAC-SHA256")
    return {"ok": True, "schema": SCHEMA, "spec_version": SPEC_VERSION,
            "checked_fields": checked, "K_ak_is_leftmost32_of_sha512": True,
            "K_ak_differs_from_v11_hmac_sha256": True}


def selftest() -> dict:
    ins = inputs()
    out = derive_v12(**ins)
    full = kderived(out["K_raw"], "AK", ins["ctx"])
    old = hmac.new(out["K_raw"], V11_AK_LABEL + ins["ctx"], hashlib.sha256).digest()
    ctx, nonce, c, tag = ins["ctx"], ins["nonce"], out["C"], out["T"]
    other_label_tag = make_tag(out["K_tag"], ctx, nonce, c, b"ARGSEAL4/h512/xseed-tag/v2\0")
    other_nonce = bytes([nonce[0] ^ 1]) + nonce[1:]
    other_nonce_tag = make_tag(out["K_tag"], ctx, other_nonce, c)
    changed_c = bytes([c[0] ^ 1]) + c[1:]
    checks = {
        "correct_tag_accepts": verify_tag(out["K_tag"], ctx, nonce, c, tag),
        "wrong_tag_label_rejects": not verify_tag(out["K_tag"], ctx, nonce, c, other_label_tag),
        "wrong_nonce_rejects": not verify_tag(out["K_tag"], ctx, other_nonce, c, tag)
        and not verify_tag(out["K_tag"], ctx, nonce, c, other_nonce_tag),
        "modified_c_rejects": not verify_tag(out["K_tag"], ctx, nonce, changed_c, tag),
        "wrong_tag_key_rejects": not verify_tag(out["K_pad"], ctx, nonce, c, tag),
        "tag_truncated_63_rejects": False,
        "tag_truncated_32_rejects": False,
        "recovery_accepts_original": recover_X(ins["ss1"], ins["ss2"], ctx, nonce, c, tag) == ins["X"],
        "recovery_rejects_modified_c_before_xor": False,
        "k_ak_is_leftmost32_of_sha512": out["K_ak"] == full[:32],
        "k_ak_not_suffix32": out["K_ak"] != full[32:],
        "k_ak_not_v11_hmac_sha256": out["K_ak"] != old,
        "k_ak_length_32": len(out["K_ak"]) == 32,
    }
    for name, bad_tag in (("tag_truncated_63_rejects", tag[:63]), ("tag_truncated_32_rejects", tag[:32])):
        try:
            verify_tag(out["K_tag"], ctx, nonce, c, bad_tag)
        except KATError:
            checks[name] = True
    try:
        recover_X(ins["ss1"], ins["ss2"], ctx, nonce, changed_c, tag)
    except KATError:
        checks["recovery_rejects_modified_c_before_xor"] = True
    if not all(checks.values()):
        raise KATError(f"v1.2 negative self-test failed: {checks}")
    return {"ok": True, "checks": checks,
            "negative_values": {"wrong_label_tag_hex": other_label_tag.hex(),
                                "wrong_nonce_hex": other_nonce.hex(),
                                "wrong_nonce_tag_hex": other_nonce_tag.hex(),
                                "modified_c_hex": changed_c.hex(),
                                "truncated_tag_63_tail_hex": tag[-1:].hex(),
                                "truncated_tag_32_tail_hex": tag[-1:].hex()}}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("kat"); p.add_argument("-o", "--output")
    p = sub.add_parser("verify"); p.add_argument("document"); p.add_argument("-o", "--output")
    p = sub.add_parser("selftest"); p.add_argument("-o", "--output")
    ns = ap.parse_args(argv)
    if ns.cmd == "kat":
        result = kat()
    elif ns.cmd == "verify":
        result = verify_document(json.loads(Path(ns.document).read_text(encoding="utf-8")))
    else:
        result = selftest()
    raw = (json.dumps(result, ensure_ascii=True, indent=2) + "\n").encode("utf-8")
    if ns.output:
        Path(ns.output).write_bytes(raw)
    else:
        sys.stdout.write(raw.decode("utf-8"))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KATError as e:
        print(f"v1.2 reference error: {e}", file=sys.stderr)
        raise SystemExit(1)
