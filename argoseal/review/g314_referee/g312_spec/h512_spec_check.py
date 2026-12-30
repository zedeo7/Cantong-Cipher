#!/usr/bin/env python3
"""Check the G3.12 H512 canonical-v1.1 tables and recompute the shared core KAT.

Only reads the spec/vector files and (optionally) the G3.11 envelope report.
Writes h512_spec_check_results.json and h512_spec_check.log in this directory.
This is a layout/formula consistency check, not a security proof or production codec.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import struct
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
SPEC_PATH = HERE / "h512_spec_v1_1.json"
KAT_PATH = HERE / "h512_kat_core_v1_1.json"
G311_PATH = HERE.parent / "G3.11_H512_ENVELOPE.md"


def check(ok, label, detail=None, failures=None):
    row = {"check": label, "pass": bool(ok)}
    if detail is not None:
        row["detail"] = detail
    if failures is not None:
        failures.append(row)
    return row


def main():
    spec = json.loads(SPEC_PATH.read_text(encoding="utf-8"))
    kat = json.loads(KAT_PATH.read_text(encoding="utf-8"))
    g311 = G311_PATH.read_text(encoding="utf-8")
    results = []
    failures = []

    labels = {row["name"]: row for row in spec["labels"]}
    expected_label_names = {
        "L_H512_HBIND", "L_H512_AK", "L_H512_AK_AAD", "L_H512_PADKEY",
        "L_H512_TAGKEY", "L_H512_PAD", "L_H512_TAG", "L_H512_HTAG",
        "L_H512_AEADKEY", "L_H512_CHUNK", "L_H512_FOOTER", "L_H512_EOF",
    }
    results.append(check(set(labels) == expected_label_names, "label_names_exact"))
    for name, row in labels.items():
        b = row["ascii_with_nul"].encode("ascii")
        ok = (
            row["ascii_with_nul"].endswith("\x00")
            and len(b) == row["ascii_len"]
            and b.hex() == row["hex"]
            and b.count(b"\x00") == 1
        )
        results.append(check(ok, "label_" + name, {"length": len(b), "hex": b.hex()}, failures if not ok else None))

    # Cross-check literal labels against the G3.11 canonical source text.
    parsed_g311 = {}
    for line in g311.splitlines():
        m = re.match(r'^(L_H512_[A-Z_]+)\s*=\s*"(.+)"\s*$', line.strip())
        if m:
            parsed_g311[m.group(1)] = m.group(2).replace("\\0", "\x00")
    labels_match_g311 = (
        set(parsed_g311) == set(labels)
        and all(parsed_g311[k] == labels[k]["ascii_with_nul"] for k in labels)
    )
    results.append(check(
        labels_match_g311,
        "labels_match_G3.11_H512_ENVELOPE",
        {"parsed": len(parsed_g311), "spec": len(labels)},
        failures if not labels_match_g311 else None,
    ))

    hdr = spec["header"]
    prefix = hdr["prefix_fields"]
    slots = hdr["slot_fields"]
    pos = 0
    prefix_contiguous = True
    for f in prefix:
        prefix_contiguous &= f["offset"] == pos
        pos += f["length"]
    ok = prefix_contiguous and pos == hdr["prefix_size"] == 48
    results.append(check(ok, "prefix_fields_contiguous_48", {"end": pos}, failures if not ok else None))

    pos = 0
    slot_contiguous = True
    for f in slots:
        slot_contiguous &= f["offset"] == pos
        pos += f["length"]
    ok = slot_contiguous and pos == hdr["slot_size"] == 2520
    results.append(check(ok, "slot_fields_contiguous_2520", {"end": pos}, failures if not ok else None))
    pub_end = next(f["offset"] for f in slots if f["name"] == "wrapped_ak")
    ok = pub_end == hdr["slot_public_size"] == 2280
    results.append(check(ok, "slot_public_prefix_2280", {"public_end": pub_end}, failures if not ok else None))
    ok = hdr["header_tag_size"] == 16 and hdr["slot_count_min"] == 1 and hdr["slot_count_max"] == 256
    results.append(check(ok, "header_tag_and_slot_count_limits"))

    for row in hdr["boundaries"]:
        n = row["N"]
        expect = {
            "public_slots_bytes": 2280 * n,
            "last_slot_offset": 48 + 2520 * (n - 1),
            "header_tag_offset": 48 + 2520 * n,
            "header_len": 64 + 2520 * n,
        }
        ok = all(row[k] == v for k, v in expect.items())
        results.append(check(ok, f"boundary_N_{n}", expect, failures if not ok else None))
    ok = [r["N"] for r in hdr["boundaries"]] == [1, 2, 256]
    results.append(check(ok, "boundary_N_set"))

    # Validate integer encodings declared in the machine-readable table.
    expected_encoding = {
        "version": "u16be", "suite_id": "u16be", "flags": "u16be",
        "header_len": "u32be", "chunk_size": "u32be", "slot_count": "u16be",
        "reserved0": "u16be", "reserved1": "u32be",
    }
    enc_ok = all(next(f for f in prefix if f["name"] == k)["encoding"] == v for k, v in expected_encoding.items())
    results.append(check(enc_ok, "prefix_multibyte_unsigned_big_endian", expected_encoding))
    results.append(check(spec["conventions"]["slot_index_base"] == 0, "slot_index_zero_based"))
    results.append(check("once per archive" in spec["conventions"]["x_scope"], "x_once_per_archive_shared", spec["conventions"]["x_scope"]))
    results.append(check(spec["formulas"]["ctx"].startswith("ctx_i = HBIND_v2 || BE16(i)"), "ctx_definition", spec["formulas"]["ctx"]))

    # Recompute the shared core KAT from inputs and compare all expected outputs.
    inp = kat["inputs"]
    ss1 = bytes.fromhex(inp["ss1_hex"])
    ss2 = bytes.fromhex(inp["ss2_hex"])
    ctx = bytes.fromhex(inp["ctx_hex"])
    nonce = bytes.fromhex(inp["slot_nonce_hex"])
    x = bytes.fromhex(inp["X_hex"])
    results.append(check(len(ss1) == 32 and len(ss2) == 32 and len(ctx) == 34 and len(nonce) == 24 and len(x) == 128, "kat_input_lengths"))
    results.append(check(ss1 == bytes(range(0x00, 0x20)) and ss2 == bytes(range(0x20, 0x40)), "kat_ss_ranges"))
    results.append(check(ctx == bytes(range(0x00, 0x22)), "kat_ctx_range_00_21"))
    results.append(check(nonce == bytes(range(0x40, 0x58)), "kat_nonce_range_40_57"))
    results.append(check(x == bytes(range(0x00, 0x80)), "kat_X_range_00_7f"))

    def label(name):
        return bytes.fromhex(labels[name]["hex"])

    raw = ss1 + ss2
    k_pad = hmac.new(raw, label("L_H512_PADKEY") + ctx, hashlib.sha512).digest()
    k_tag = hmac.new(raw, label("L_H512_TAGKEY") + ctx, hashlib.sha512).digest()
    k_ak = hmac.new(raw, label("L_H512_AK") + ctx, hashlib.sha256).digest()
    pad = b"".join(
        hmac.new(k_pad, label("L_H512_PAD") + ctx + nonce + struct.pack(">I", counter), hashlib.sha512).digest()
        for counter in (0, 1)
    )
    c = bytes(a ^ b for a, b in zip(x, pad))
    t = hmac.new(k_tag, label("L_H512_TAG") + ctx + nonce + c, hashlib.sha512).digest()
    calc = {
        "K_raw_hex": raw.hex(), "K_pad_hex": k_pad.hex(), "K_tag_hex": k_tag.hex(),
        "K_ak_hex": k_ak.hex(), "Pad_hex": pad.hex(), "C_hex": c.hex(), "T_hex": t.hex(),
        "K_in_hex": x[:64].hex(), "K_out_hex": x[64:].hex(),
    }
    exp = kat["expected_outputs"]
    for key, got in calc.items():
        ok = exp.get(key) == got
        results.append(check(ok, "kat_" + key, {"got_hex": got}, failures if not ok else None))
    results.append(check(calc["K_in_hex"] == x[:64].hex() and calc["K_out_hex"] == x[64:].hex(), "kat_K_in_out_are_X_halves"))

    out = {
        "schema": "argoseal-g312-h512-spec-check-v1",
        "generated_local": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "spec_version": spec["spec_version"],
        "all_checks_pass": all(r["pass"] for r in results),
        "checks": results,
        "failures": failures,
        "input_hashes": {
            "ss1_sha256": hashlib.sha256(ss1).hexdigest(),
            "ss2_sha256": hashlib.sha256(ss2).hexdigest(),
            "ctx_sha256": hashlib.sha256(ctx).hexdigest(),
            "nonce_sha256": hashlib.sha256(nonce).hexdigest(),
            "X_sha256": hashlib.sha256(x).hexdigest(),
        },
        "kat_outputs": calc,
    }
    (HERE / "h512_spec_check_results.json").write_text(json.dumps(out, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    log_lines = [
        "command: python review/g312_spec/h512_spec_check.py",
        "python: " + sys.version.split()[0],
        "spec_version: " + spec["spec_version"],
        "all_checks_pass: " + str(out["all_checks_pass"]),
        "checks: %d pass / %d total" % (sum(r["pass"] for r in results), len(results)),
        "KAT K_pad: " + calc["K_pad_hex"],
        "KAT K_tag: " + calc["K_tag_hex"],
        "KAT K_ak: " + calc["K_ak_hex"],
        "KAT C: " + calc["C_hex"],
        "KAT T: " + calc["T_hex"],
    ]
    (HERE / "h512_spec_check.log").write_text("\n".join(log_lines) + "\n", encoding="utf-8", newline="\n")
    print("\n".join(log_lines))
    if not out["all_checks_pass"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
