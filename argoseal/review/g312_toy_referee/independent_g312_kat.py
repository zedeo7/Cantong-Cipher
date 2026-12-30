#!/usr/bin/env python3
"""Independent G3.12 H512 table/header/KAT/Go-vector consistency audit.

Uses only Python's standard library and constants copied from the prose spec.
No project reference script is imported. Results go only under this directory.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import struct
from pathlib import Path

HERE = Path(__file__).resolve().parent
REV = HERE.parent


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


EXPECTED_LABELS = {
    "L_H512_HBIND": b"ARGSEAL4/h512/header-bind/v1\x00",
    "L_H512_AK": b"ARGSEAL4/h512/ak-wrap-key/v1\x00",
    "L_H512_AK_AAD": b"ARGSEAL4/h512/ak-wrap-aad/v1\x00",
    "L_H512_PADKEY": b"ARGSEAL4/h512/pad-key/v1\x00",
    "L_H512_TAGKEY": b"ARGSEAL4/h512/tag-key/v1\x00",
    "L_H512_PAD": b"ARGSEAL4/h512/pad/v1\x00",
    "L_H512_TAG": b"ARGSEAL4/h512/xseed-tag/v1\x00",
    "L_H512_HTAG": b"ARGSEAL4/h512/header-tag/v1\x00",
    "L_H512_AEADKEY": b"ARGSEAL4/h512/aead-key/v1\x00",
    "L_H512_CHUNK": b"ARGSEAL4/h512/chunk/v1\x00",
    "L_H512_FOOTER": b"ARGSEAL4/h512/footer/v1\x00",
    "L_H512_EOF": b"ARGSEAL4/h512/eof/v1\x00",
}


def H512(k, m):
    return hmac.new(k, m, hashlib.sha512).digest()


def H256(k, m):
    return hmac.new(k, m, hashlib.sha256).digest()


def main():
    spec = json.loads((REV / "g312_spec" / "h512_spec_v1_1.json").read_text(encoding="utf-8"))
    kat = json.loads((REV / "g312_spec" / "h512_kat_core_v1_1.json").read_text(encoding="utf-8"))
    pykat = json.loads((REV / "g312_pyref" / "h512_kat_v1.json").read_text(encoding="utf-8"))
    govec = json.loads((REV / "g312_goref" / "vectors" / "kat_v1.json").read_text(encoding="utf-8"))
    g311env = (REV / "G3.11_H512_ENVELOPE.md").read_text(encoding="utf-8")

    # --- labels ------------------------------------------------------------
    labels = {x["name"]: x for x in spec["labels"]}
    label_checks = {}
    for name, literal in EXPECTED_LABELS.items():
        row = labels.get(name, {})
        b = literal
        label_checks[name] = {
            "present": name in labels,
            "ascii_nul_exact": row.get("ascii_with_nul") == b.decode("ascii"),
            "hex_exact": row.get("hex") == b.hex(),
            "ascii_len_exact": row.get("ascii_len") == len(b),
            "single_trailing_nul": b.endswith(b"\x00") and b.count(b"\x00") == 1,
            "in_G311_envelope_literal": ('"' + b[:-1].decode("ascii") + '\\0"') in g311env,
        }
    labels_ok = set(labels) == set(EXPECTED_LABELS) and all(all(v.values()) for v in label_checks.values())

    # --- inputs and independent derivation ---------------------------------
    ss1, ss2 = bytes(range(0x00, 0x20)), bytes(range(0x20, 0x40))
    ctx, nonce, X = bytes(range(0x00, 0x22)), bytes(range(0x40, 0x58)), bytes(range(0x00, 0x80))
    kin, kout = X[:64], X[64:128]
    kraw = ss1 + ss2
    kpad = H512(kraw, EXPECTED_LABELS["L_H512_PADKEY"] + ctx)
    ktag = H512(kraw, EXPECTED_LABELS["L_H512_TAGKEY"] + ctx)
    kak = H256(kraw, EXPECTED_LABELS["L_H512_AK"] + ctx)
    pad = H512(kpad, EXPECTED_LABELS["L_H512_PAD"] + ctx + nonce + struct.pack(">I", 0))
    pad += H512(kpad, EXPECTED_LABELS["L_H512_PAD"] + ctx + nonce + struct.pack(">I", 1))
    C = bytes(a ^ b for a, b in zip(X, pad))
    T = H512(ktag, EXPECTED_LABELS["L_H512_TAG"] + ctx + nonce + C)
    independent = {"K_raw": kraw, "K_pad": kpad, "K_tag": ktag, "K_ak": kak,
                   "Pad": pad, "C": C, "T": T, "K_in": kin, "K_out": kout}

    inputs_expected = {"ss1_hex": ss1.hex(), "ss2_hex": ss2.hex(), "ctx_hex": ctx.hex(),
                       "slot_nonce_hex": nonce.hex(), "X_hex": X.hex()}
    spec_kat_inputs = all(kat["inputs"].get(k) == v for k, v in inputs_expected.items())
    spec_kat_outputs = {k: kat["expected_outputs"].get(k + "_hex") == v.hex() for k, v in independent.items()}

    # Python reference published JSON
    py_inputs = {"ss1": pykat["inputs"]["ss1"]["hex"], "ss2": pykat["inputs"]["ss2"]["hex"],
                 "ctx": pykat["inputs"]["ctx"]["hex"], "nonce": pykat["inputs"]["nonce"]["hex"],
                 "X": pykat["X"]["hex"]}
    py_inputs_ok = py_inputs == {"ss1": ss1.hex(), "ss2": ss2.hex(), "ctx": ctx.hex(), "nonce": nonce.hex(), "X": X.hex()}
    py_outputs = {k: pykat[k]["hex"] == v.hex() for k, v in independent.items()}
    py_field_meta = {k: (pykat[k]["bytes"] == len(v) and pykat[k]["sha256"] == sha(v)) for k, v in independent.items()}
    py_labels = {name: pykat["labels"][short]["hex"] == EXPECTED_LABELS["L_H512_" + name].hex()
                 for name, short in {"PADKEY": "PADKEY", "TAGKEY": "TAGKEY", "AK": "AK", "PAD": "PAD", "TAG": "TAG"}.items()}

    # Go committed vector and hard-coded expected map
    go_inputs = {"ss1": govec["inputs"]["ss1"], "ss2": govec["inputs"]["ss2"], "ctx": govec["inputs"]["ctx"],
                 "nonce": govec["inputs"]["nonce"], "X": govec["inputs"]["x"]}
    go_inputs_ok = go_inputs == {"ss1": ss1.hex(), "ss2": ss2.hex(), "ctx": ctx.hex(), "nonce": nonce.hex(), "X": X.hex()}
    go_outputs = {k.lower(): govec["outputs"][k.lower()] == v.hex() for k, v in independent.items()}
    go_outsha = {k.lower(): govec["output_sha256"][k.lower()] == sha(v) for k, v in independent.items()}
    core_expected = sha(b"".join(independent[k] for k in ("K_raw", "K_pad", "K_tag", "K_ak", "Pad", "C", "T", "K_in", "K_out")))
    go_core_ok = govec["core_sha256"] == core_expected
    go_labels_expected = {name: EXPECTED_LABELS[name].decode("ascii") for name in
                          ("L_H512_PADKEY", "L_H512_TAGKEY", "L_H512_AK", "L_H512_PAD", "L_H512_TAG")}
    go_labels_ok = govec["labels"] == go_labels_expected
    goexp = (REV / "g312_goref" / "kat_expected.go").read_text(encoding="utf-8")
    goexp_vals = dict(re.findall(r'"(k_(?:raw|pad|tag|ak|in|out)|pad|c|t)":\s*"([0-9a-f]+)"', goexp))
    goexp_ok = all(goexp_vals.get(k.lower()) == v.hex() for k, v in independent.items())
    goexp_core = re.search(r'const fixedExpectedCoreSHA256 = "([0-9a-f]+)"', goexp).group(1) == core_expected
    go_src = (REV / "g312_goref" / "h512.go").read_text(encoding="utf-8")
    go_const_ok = all(('"' + val.decode("ascii")[:-1] + '\\x00"') in go_src for val in (
        EXPECTED_LABELS["L_H512_PADKEY"], EXPECTED_LABELS["L_H512_TAGKEY"], EXPECTED_LABELS["L_H512_AK"],
        EXPECTED_LABELS["L_H512_PAD"], EXPECTED_LABELS["L_H512_TAG"]))
    go_tests = re.findall(r'^func (Test\w+)\(', (REV / "g312_goref" / "h512_test.go").read_text(encoding="utf-8"), re.M)
    go_uses_bigendian = "binary.BigEndian.PutUint32" in go_src
    go_uses_hmac_equal = "hmac.Equal" in go_src
    go_verifies_before_pad = go_src.index("VerifyTag(keys.KTag") < go_src.index("pad, err := Pad128", go_src.index("func Open("))

    # --- header/prefix/slot offsets and byte-order conventions -------------
    h = spec["header"]
    def contiguous(fields):
        pos = 0
        good = True
        for f in fields:
            good &= f["offset"] == pos and f["length"] > 0
            pos += f["length"]
        return good, pos
    prefix_contig, prefix_len = contiguous(h["prefix_fields"])
    slot_contig, slot_len = contiguous(h["slot_fields"])
    prefix_enc = {f["name"]: f["encoding"] for f in h["prefix_fields"]}
    expected_prefix_enc = {"magic": "bytes", "version": "u16be", "suite_id": "u16be", "flags": "u16be",
                           "payload_kind": "u8", "transform_id": "u8", "header_len": "u32be", "chunk_size": "u32be",
                           "nonce_prefix": "bytes", "slot_count": "u16be", "reserved0": "u16be", "reserved1": "u32be"}
    bounds_ok = True
    for b in h["boundaries"]:
        N = b["N"]
        bounds_ok &= b["public_slots_bytes"] == 2280 * N
        bounds_ok &= b["last_slot_offset"] == 48 + 2520 * (N - 1)
        bounds_ok &= b["header_tag_offset"] == 48 + 2520 * N
        bounds_ok &= b["header_len"] == 64 + 2520 * N
    conv = spec["conventions"]
    conv_ok = (conv["integer_encoding"].startswith("unsigned big-endian") and conv["slot_index_base"] == 0
               and "once per archive" in conv["x_scope"] and "shared" in conv["x_scope"]
               and conv["ctx_definition"].startswith("ctx(i)=HBIND_v2 || BE16(i)"))

    # --- independent negative checks (not merely published booleans) -------
    negs = {}
    negs["correct_tag"] = hmac.compare_digest(T, H512(ktag, EXPECTED_LABELS["L_H512_TAG"] + ctx + nonce + C))
    negs["wrong_tag_label"] = T != H512(ktag, b"ARGSEAL4/h512/xseed-tag/v2\x00" + ctx + nonce + C)
    negs["wrong_nonce"] = T != H512(ktag, EXPECTED_LABELS["L_H512_TAG"] + ctx + bytes([nonce[0] ^ 1]) + nonce[1:] + C)
    negs["modified_C"] = T != H512(ktag, EXPECTED_LABELS["L_H512_TAG"] + ctx + nonce + bytes([C[0] ^ 1]) + C[1:])
    negs["K_pad_as_tag_key"] = T != H512(kpad, EXPECTED_LABELS["L_H512_TAG"] + ctx + nonce + C)
    negs["modified_T"] = T != T[:-1] + bytes([T[-1] ^ 1])
    negs["wrong_counter_encoding"] = pad[:64] != H512(kpad, EXPECTED_LABELS["L_H512_PAD"] + ctx + nonce + b"\x01\x00\x00\x00")
    spec_prose = (REV / "G3.12_H512_SPEC.md").read_text(encoding="utf-8")
    negs["independent_hex_in_spec_prose"] = all(independent[k].hex() in spec_prose for k in
                                               ("K_pad", "K_tag", "K_ak", "Pad", "C", "T"))
    # explicitly assert k0/k1 order by recomputing concatenation blocks
    negs["pad_counter0_first"] = pad[:64] == H512(kpad, EXPECTED_LABELS["L_H512_PAD"] + ctx + nonce + struct.pack(">I", 0))
    negs["pad_counter1_second"] = pad[64:] == H512(kpad, EXPECTED_LABELS["L_H512_PAD"] + ctx + nonce + struct.pack(">I", 1))

    checks = {
        "labels_all_12_exact_and_in_G311": labels_ok,
        "spec_version_v11": spec["spec_version"] == kat["spec_version"] == "canonical-v1.1",
        "spec_kat_inputs_exact": spec_kat_inputs,
        "spec_kat_9_outputs_exact": all(spec_kat_outputs.values()),
        "python_inputs_exact": py_inputs_ok,
        "python_9_outputs_exact": all(py_outputs.values()),
        "python_field_bytes_sha256_exact": all(py_field_meta.values()),
        "python_labels_5_exact": all(py_labels.values()),
        "go_committed_inputs_exact": go_inputs_ok,
        "go_committed_9_outputs_exact": all(go_outputs.values()),
        "go_committed_output_sha_exact": all(go_outsha.values()),
        "go_committed_core_sha_exact": go_core_ok,
        "go_committed_labels_5_exact": go_labels_ok,
        "go_hardcoded_expected_map_exact": goexp_ok,
        "go_hardcoded_core_sha_exact": goexp_core,
        "go_source_5_label_literals_exact": go_const_ok,
        "go_source_uint32_bigendian_counter": go_uses_bigendian,
        "go_source_hmac_equal_tag": go_uses_hmac_equal,
        "go_source_verify_before_pad_in_Open": go_verifies_before_pad,
        "go_source_5_tests_present": len(go_tests) == 5,
        "prefix_fields_contiguous": prefix_contig,
        "prefix_size_48": prefix_len == 48 and h["prefix_size"] == 48,
        "slot_fields_contiguous": slot_contig,
        "slot_size_2520": slot_len == 2520 and h["slot_size"] == 2520,
        "slot_public_size_2280": h["slot_public_size"] == 2280,
        "prefix_encodings_exact": prefix_enc == expected_prefix_enc,
        "boundaries_N1_N2_N256_exact": bounds_ok and [b["N"] for b in h["boundaries"]] == [1, 2, 256],
        "conventions_X_once_shared_zero_based_bigendian": conv_ok,
        "independent_negative_checks_all_true": all(negs.values()),
    }
    out = {
        "schema": "g312-h512-referee-independent-v1",
        "all_checks_pass": all(checks.values()),
        "checks": checks,
        "labels": label_checks,
        "independent_outputs_hex": {k: v.hex() for k, v in independent.items()},
        "independent_core_sha256": core_expected,
        "spec_kat_outputs": spec_kat_outputs,
        "python_outputs": py_outputs,
        "go_outputs": go_outputs,
        "negative_checks": negs,
        "go_tests_static": go_tests,
        "go_execution_status": "NOT_EXECUTED: no go executable found on PATH, common install paths, or workspace toolchain directories",
        "spec_sha256_in_audit": sha((REV / "g312_spec" / "h512_spec_v1_1.json").read_bytes()),
        "kat_sha256_in_audit": sha((REV / "g312_spec" / "h512_kat_core_v1_1.json").read_bytes()),
    }
    (HERE / "independent_g312_kat_results.json").write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({k: v for k, v in out.items() if k not in ("labels", "independent_outputs_hex", "spec_kat_outputs", "python_outputs", "go_outputs", "go_tests_static")}, indent=2))


if __name__ == "__main__":
    main()
