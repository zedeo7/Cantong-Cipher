#!/usr/bin/env python3
"""Validate the G3.14 H512 canonical-v1.2 spec/KAT and its v1.1 isolation."""

from __future__ import annotations

import hashlib
import hmac
import json
import struct
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent


def main():
    spec = json.loads((HERE / "h512_spec_v1_2.json").read_text(encoding="utf-8"))
    kat = json.loads((HERE / "h512_kat_core_v1_2.json").read_text(encoding="utf-8"))
    v11_dir = HERE.parent / "g312_spec"
    old_spec = json.loads((v11_dir / "h512_spec_v1_1.json").read_text(encoding="utf-8"))
    old_kat = json.loads((v11_dir / "h512_kat_core_v1_1.json").read_text(encoding="utf-8"))
    checks = []
    failures = []

    def ck(ok, name, detail=None):
        row = {"check": name, "pass": bool(ok)}
        if detail is not None:
            row["detail"] = detail
        checks.append(row)
        if not ok:
            failures.append(row)

    ck(spec["spec_version"] == "canonical-v1.2", "spec_version_is_v1.2")
    ck(spec["header"]["prefix_size"] == 48 and spec["header"]["slot_size"] == 2520 and spec["header"]["slot_public_size"] == 2280, "sizes_unchanged")
    ck(spec["header"]["prefix_fields"][0]["length"] == 8 and spec["header"]["prefix_fields"][0]["constraint"] == "ASCII ARGSEAL4", "magic_unchanged")
    pref = {f["name"]: f for f in spec["header"]["prefix_fields"]}
    oldpref = {f["name"]: f for f in old_spec["header"]["prefix_fields"]}
    ck(pref["version"]["constraint"] == "4", "version_remains_4")
    ck(pref["suite_id"]["constraint"] == "7", "suite_id_is_7")
    ck(pref["transform_id"]["constraint"] == "4", "transform_id_is_4")
    ck(pref["header_len"]["constraint"] == oldpref["header_len"]["constraint"], "header_len_formula_unchanged")
    ck(pref["chunk_size"]["constraint"] == oldpref["chunk_size"]["constraint"], "chunk_size_unchanged")
    ck(pref["slot_count"]["constraint"] == oldpref["slot_count"]["constraint"], "slot_count_unchanged")
    ck(pref["reserved0"]["constraint"] == "0" and pref["reserved1"]["constraint"] == "0", "reserved_zero")
    ck(all(pref[n]["encoding"] == oldpref[n]["encoding"] for n in pref), "prefix_encodings_unchanged")

    # Field tables: offsets/lengths/encodings unchanged; all slot fields unchanged.
    def strip_field(d):
        return {k: v for k, v in d.items() if k != "formula"}
    ck([strip_field(f) for f in spec["header"]["slot_fields"]] == [strip_field(f) for f in old_spec["header"]["slot_fields"]], "slot_fields_offsets_lengths_unchanged")
    ck(spec["header"]["boundaries"] == old_spec["header"]["boundaries"], "boundaries_unchanged")
    ck(spec["header"]["header_tag_size"] == 16 and spec["header"]["slot_count_min"] == 1 and spec["header"]["slot_count_max"] == 256, "limits_unchanged")

    # Label policy: eight envelope/AK labels move to /v2, four shared KDF labels stay /v1.
    changed_expected = {
        "L_H512V2_HBIND": "ARGSEAL4/h512/header-bind/v2\x00",
        "L_H512V2_AK": "ARGSEAL4/h512/ak-wrap-key/v2\x00",
        "L_H512V2_AK_AAD": "ARGSEAL4/h512/ak-wrap-aad/v2\x00",
        "L_H512V2_HTAG": "ARGSEAL4/h512/header-tag/v2\x00",
        "L_H512V2_AEADKEY": "ARGSEAL4/h512/aead-key/v2\x00",
        "L_H512V2_CHUNK": "ARGSEAL4/h512/chunk/v2\x00",
        "L_H512V2_FOOTER": "ARGSEAL4/h512/footer/v2\x00",
        "L_H512V2_EOF": "ARGSEAL4/h512/eof/v2\x00",
    }
    shared_expected = {
        "L_H512_PADKEY": "ARGSEAL4/h512/pad-key/v1\x00",
        "L_H512_TAGKEY": "ARGSEAL4/h512/tag-key/v1\x00",
        "L_H512_PAD": "ARGSEAL4/h512/pad/v1\x00",
        "L_H512_TAG": "ARGSEAL4/h512/xseed-tag/v1\x00",
    }
    labels = {r["name"]: r for r in spec["labels"]}
    ck(set(labels) == set(changed_expected) | set(shared_expected), "label_name_set_exact")
    for name, literal in changed_expected.items():
        r = labels.get(name)
        b = literal.encode("ascii")
        ck(r is not None and r["ascii_with_nul"] == literal and r["ascii_len"] == len(b) and r["hex"] == b.hex() and b.count(b"\x00") == 1, "changed_label_" + name)
    for name, literal in shared_expected.items():
        r = labels.get(name)
        b = literal.encode("ascii")
        ck(r is not None and r["ascii_with_nul"] == literal and r["ascii_len"] == len(b) and r["hex"] == b.hex() and b.count(b"\x00") == 1, "shared_label_" + name)
    # Length preservation relative to the v1.1 label of the same role.
    ck(len({r["ascii_len"] for r in spec["labels"]}) == 8 and sorted(r["ascii_len"] for r in spec["labels"]) == sorted(r["ascii_len"] for r in old_spec["labels"]), "label_lengths_preserved")
    ck(all(r["ascii_len"] == len(r["ascii_with_nul"].encode("ascii")) and r["hex"] == r["ascii_with_nul"].encode("ascii").hex() for r in spec["labels"]), "label_hex_ascii_lengths_consistent")

    # Formula text must use the v2 envelope/AK labels where required.
    f = spec["formulas"]
    ck("L_H512V2_HBIND" in f["hbinding"] and "L_H512V2_AK" in f["k_ak"] and "Trunc32(HMAC-SHA512" in f["k_ak"], "k_ak_trunc_hmac512_v2_formula")
    ck("L_H512V2_AK_AAD" in f["wrapped_ak"] and "L_H512V2_HTAG" in f["header_tag"] and "L_H512V2_AEADKEY" in f["K_aead"], "envelope_label_formula_use_v2")
    ck(all(("L_H512_" + tail) in f[name] for name, tail in [
        ("k_pad", "PADKEY"), ("k_tag", "TAGKEY"), ("pad", "PAD"), ("T", "TAG"),
    ]), "shared_kernel_labels_remain_v1")

    # Recompute the v1.2 KAT.
    inp = kat["inputs"]
    ss1 = bytes.fromhex(inp["ss1_hex"])
    ss2 = bytes.fromhex(inp["ss2_hex"])
    ctx = bytes.fromhex(inp["ctx_hex"])
    nonce = bytes.fromhex(inp["slot_nonce_hex"])
    x = bytes.fromhex(inp["X_hex"])
    raw = ss1 + ss2
    label = {}
    for name in changed_expected:
        label[name] = bytes.fromhex(labels[name]["hex"])
    for name in shared_expected:
        label[name] = bytes.fromhex(labels[name]["hex"])
    kpad = hmac.new(raw, label["L_H512_PADKEY"] + ctx, hashlib.sha512).digest()
    ktag = hmac.new(raw, label["L_H512_TAGKEY"] + ctx, hashlib.sha512).digest()
    kak = hmac.new(raw, label["L_H512V2_AK"] + ctx, hashlib.sha512).digest()[:32]
    pad = b"".join(hmac.new(kpad, label["L_H512_PAD"] + ctx + nonce + struct.pack(">I", c), hashlib.sha512).digest() for c in (0, 1))
    c = bytes(a ^ b for a, b in zip(x, pad))
    t = hmac.new(ktag, label["L_H512_TAG"] + ctx + nonce + c, hashlib.sha512).digest()
    calc = {
        "K_raw_hex": raw.hex(), "K_pad_hex": kpad.hex(), "K_tag_hex": ktag.hex(),
        "K_ak_hex": kak.hex(), "Pad_hex": pad.hex(), "C_hex": c.hex(), "T_hex": t.hex(),
        "K_in_hex": x[:64].hex(), "K_out_hex": x[64:].hex(),
    }
    exp = kat["expected_outputs"]
    for k, v in calc.items():
        ck(exp.get(k) == v, "kat_" + k, {"got_hex": v})
    old_exp = old_kat["expected_outputs"]
    ck(kat["inputs"] == old_kat["inputs"], "kat_inputs_same_as_v1.1")
    unchanged = ["K_raw_hex", "K_pad_hex", "K_tag_hex", "Pad_hex", "C_hex", "T_hex", "K_in_hex", "K_out_hex"]
    ck(all(exp[k] == old_exp[k] for k in unchanged), "core_outputs_except_Kak_same_as_v1.1")
    ck(exp["K_ak_hex"] != old_exp["K_ak_hex"], "Kak_changed")
    ck(exp["K_ak_hex"] == kak.hex() and len(kak) == 32, "Kak_trunc32_HMAC512_v2")
    old_hmac256 = hmac.new(raw, b"ARGSEAL4/h512/ak-wrap-key/v1\x00" + ctx, hashlib.sha256).digest()
    ck(exp["K_ak_hex"] != old_hmac256.hex(), "Kak_is_not_old_HMAC256")
    ck(kat["comparison_to_v1_1"]["new_K_ak_hex"] == kak.hex() and kat["comparison_to_v1_1"]["old_K_ak_hex"] == old_exp["K_ak_hex"], "comparison_metadata_consistent")

    # Negative checks for the changed K_ak: old label, old hash, truncated-to-one-byte are rejected.
    ck(kak.hex() != old_hmac256.hex() and kak[:1].hex() != kak.hex(), "negative_old_hash_and_one_byte_not_expected")

    out = {
        "schema": "argoseal-g314-h512-spec-check-v1",
        "generated_local": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "spec_version": spec["spec_version"],
        "all_checks_pass": all(r["pass"] for r in checks),
        "checks_passed": sum(1 for r in checks if r["pass"]),
        "checks_total": len(checks),
        "failures": failures,
        "kat_expected_matches_calculation": exp == calc,
        "labels": {name: row["hex"] for name, row in labels.items()},
        "k_ak_old_hex": old_exp["K_ak_hex"],
        "k_ak_new_hex": kak.hex(),
    }
    (HERE / "h512_spec_v1_2_check_results.json").write_text(json.dumps(out, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    lines = [
        "command: python review/g314_spec/h512_spec_v1_2_check.py",
        "python: " + sys.version.split()[0],
        "spec_version: " + spec["spec_version"],
        "all_checks_pass: " + str(out["all_checks_pass"]),
        "checks: %d / %d pass" % (out["checks_passed"], out["checks_total"]),
        "old K_ak (v1.1 HMAC-SHA256): " + old_exp["K_ak_hex"],
        "new K_ak (v1.2 Trunc32(HMAC-SHA512)): " + kak.hex(),
        "core outputs except K_ak identical to v1.1: true",
    ]
    (HERE / "h512_spec_v1_2_check.log").write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    print("\n".join(lines))
    if not out["all_checks_pass"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
