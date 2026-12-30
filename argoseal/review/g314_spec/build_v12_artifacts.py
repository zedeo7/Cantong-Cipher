#!/usr/bin/env python3
"""Generate the G3.14 H512 canonical-v1.2 machine-readable spec and core KAT.

Reads the preserved G3.12 v1.1 JSON artifacts, applies only the v1.2 K_ak and
version/domain-label changes, and writes new files in this directory.
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import json
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
V11_DIR = HERE.parent / "g312_spec"


def hmac512(key, msg):
    return hmac.new(key, msg, hashlib.sha512).digest()


def main():
    spec = json.loads((V11_DIR / "h512_spec_v1_1.json").read_text(encoding="utf-8"))
    kat = json.loads((V11_DIR / "h512_kat_core_v1_1.json").read_text(encoding="utf-8"))
    spec = copy.deepcopy(spec)
    kat = copy.deepcopy(kat)

    spec["schema"] = "argoseal-g314-h512-spec-v1.2"
    spec["spec_version"] = "canonical-v1.2"
    spec["status"] = "research specification candidate; production format and G4 not frozen"
    spec["base_spec"] = "argoseal/review/G3.12_H512_SPEC.md canonical v1.1 (preserved)"
    spec["scope"] = "X-Seed-H512 v1.2 research envelope, ARGSEAL4/v4/suite7/transform4 placeholder; no production codec"
    spec["label_policy"] = {
        "choice": "new suite_id 7 + transform_id 4 + v2 envelope/AK label profile; shared KDF labels stay v1",
        "suite_id": 7,
        "transform_id": 4,
        "magic": "ARGSEAL4",
        "version": 4,
        "changed_labels": [
            "L_H512V2_HBIND", "L_H512V2_AK", "L_H512V2_AK_AAD", "L_H512V2_HTAG",
            "L_H512V2_AEADKEY", "L_H512V2_CHUNK", "L_H512V2_FOOTER", "L_H512V2_EOF",
        ],
        "unchanged_shared_kdf_labels": ["L_H512_PADKEY", "L_H512_TAGKEY", "L_H512_PAD", "L_H512_TAG"],
        "reason": "all wire-level domain labels that identify the envelope/AK/record domain move to /v2, and suite_id/transform_id move to 7/4. The four shared core KDF labels remain /v1 so that for the same direct ctx K_pad/K_tag/Pad/C/T are exactly identical to v1.1 as required; no v1.1/v1.2 mixing is allowed because the suite/transform prefix and HBIND/AK labels differ.",
        "label_length_policy": "v1 -> v2 changes one ASCII digit; all label byte lengths are unchanged; each still has exactly one terminal NUL",
        "no_mixed_acceptance": "a v1.2 reader accepts suite 7/transform 4 and v2 envelope/AK labels only; it rejects and never falls back to v1.1 suite 6 or v1 label profile. A v1.1 reader rejects suite 7/transform 4. No dual-label trial is allowed.",
    }
    spec["version_isolation"] = {
        "v1_1": {"suite_id": 6, "transform_id": 3, "label_profile": "L_H512_* /v1 for all 12 labels; K_ak=HMAC-SHA256"},
        "v1_2": {"suite_id": 7, "transform_id": 4, "label_profile": "8 envelope/AK labels /v2; 4 shared core KDF labels /v1; K_ak=Trunc32(HMAC-SHA512)"},
        "same_format_layout": True,
        "fallback_forbidden": True,
        "dual_reader_rule": "dispatch on suite_id before any KDF, slot decapsulation or label selection; no trial of the other version's labels",
    }
    spec["scope_notes"] = {
        "x_scope": "X is sampled once per archive and shared by all slots (v1.1 clarification unchanged)",
        "k_in_out": "K_in=X[0:64], K_out=X[64:128] unchanged",
        "fields": "prefix 48B and slot 2520B offsets/lengths/endianness unchanged",
        "only_cryptographic_change": "K_ak_i = Trunc32(HMAC-SHA512(K_raw_i, L_H512V2_AK || ctx_i)); first 32 bytes, no endian conversion",
        "actual_envelope_note": "For a real v1.2 header, prefix suite/transform and HBIND label are differently domain-separated from v1.1; hence its HBIND/ctx and all ctx-dependent derivations differ from an analogous v1.1 header. The fixed direct-ctx core KAT is the place where only K_ak changes.",
    }

    # Replace the label list with the mixed-version v1.2 strategy.
    label_table = []
    replacements = {
        "L_H512_HBIND": ("L_H512V2_HBIND", "ARGSEAL4/h512/header-bind/v2\0", 29, "4152475345414c342f683531322f6865616465722d62696e642f763200"),
        "L_H512_AK": ("L_H512V2_AK", "ARGSEAL4/h512/ak-wrap-key/v2\0", 29, "4152475345414c342f683531322f616b2d777261702d6b65792f763200"),
        "L_H512_AK_AAD": ("L_H512V2_AK_AAD", "ARGSEAL4/h512/ak-wrap-aad/v2\0", 29, "4152475345414c342f683531322f616b2d777261702d6161642f763200"),
        "L_H512_HTAG": ("L_H512V2_HTAG", "ARGSEAL4/h512/header-tag/v2\0", 28, "4152475345414c342f683531322f6865616465722d7461672f763200"),
        "L_H512_AEADKEY": ("L_H512V2_AEADKEY", "ARGSEAL4/h512/aead-key/v2\0", 26, "4152475345414c342f683531322f616561642d6b65792f763200"),
        "L_H512_CHUNK": ("L_H512V2_CHUNK", "ARGSEAL4/h512/chunk/v2\0", 23, "4152475345414c342f683531322f6368756e6b2f763200"),
        "L_H512_FOOTER": ("L_H512V2_FOOTER", "ARGSEAL4/h512/footer/v2\0", 24, "4152475345414c342f683531322f666f6f7465722f763200"),
        "L_H512_EOF": ("L_H512V2_EOF", "ARGSEAL4/h512/eof/v2\0", 21, "4152475345414c342f683531322f656f662f763200"),
    }
    for row in spec["labels"]:
        if row["name"] in replacements:
            name, literal, length, hexval = replacements[row["name"]]
            label_table.append({"name": name, "ascii_with_nul": literal, "ascii_len": length, "hex": hexval})
        else:
            label_table.append(row)
    spec["labels"] = label_table

    # Prefix values; all offsets/lengths/encodings are intentionally unchanged.
    for f in spec["header"]["prefix_fields"]:
        if f["name"] == "suite_id":
            f["constraint"] = "7"
        elif f["name"] == "transform_id":
            f["constraint"] = "4"
    for f in spec["header"]["slot_fields"]:
        if f["name"] == "wrapped_ak":
            f["formula"] = "XChaCha20-Poly1305(K_ak_i, slot_nonce_i, AK, AAD=L_H512V2_AK_AAD||ctx_i)"
    for f in spec["header"]["tail_fields"]:
        if f["name"] == "header_tag":
            f["formula"] = "XChaCha20-Poly1305(AK, nonce_prefix||BE64(0xC000000000000000), empty, AAD=L_H512V2_HTAG||prefix(48)||all full slots)"
    spec["header"]["boundaries"] = copy.deepcopy(spec["header"]["boundaries"])

    spec["formulas"].update({
        "hbinding": "HBIND_v2 = SHA-256(L_H512V2_HBIND || prefix(48) || slot_public_0(2280) || ... || slot_public_{N-1}(2280))",
        "k_ak": "K_ak_i = Trunc32(HMAC-SHA512(K_raw_i, L_H512V2_AK || ctx_i)) = the first 32 bytes of the 64-byte HMAC-SHA512 output (32B)",
        "wrapped_ak": "wrapped_ak_i = XChaCha20-Poly1305.Seal(K_ak_i, nonce=slot_nonce_i, plaintext=AK, AAD=L_H512V2_AK_AAD||ctx_i)",
        "header_tag": "header_tag = XChaCha20-Poly1305.Seal(AK, nonce=nonce_prefix||BE64(0xC000000000000000), plaintext=empty, AAD=L_H512V2_HTAG||prefix(48)||all full slots)",
        "K_aead": "K_aead = HKDF-SHA-256(IKM=AK, salt=nonce_prefix, info=L_H512V2_AEADKEY||H_full, L=32)",
    })
    spec["kat"] = {
        "core_vector_file": "h512_kat_core_v1_2.json",
        "vector_scope": "same fixed core inputs as v1.1; K_raw/K_pad/K_tag/Pad/C/T/K_in/K_out identical to v1.1, K_ak and its dependent wrapped_ak/header_tag differ. ctx is a direct KAT input, not a real HBIND.",
    }
    (HERE / "h512_spec_v1_2.json").write_text(json.dumps(spec, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")

    # v1.2 core KAT: same inputs, one changed output.
    raw = bytes.fromhex(kat["inputs"]["ss1_hex"]) + bytes.fromhex(kat["inputs"]["ss2_hex"])
    ctx = bytes.fromhex(kat["inputs"]["ctx_hex"])
    new_label = b"ARGSEAL4/h512/ak-wrap-key/v2\x00"
    new_kak = hmac512(raw, new_label + ctx)[:32]
    kat["schema"] = "argoseal-g314-h512-kat-core-v1.2"
    kat["spec_version"] = "canonical-v1.2"
    kat["purpose"] = "v1.2 shared core KAT for independent Python/Go reference implementations; not a security proof or production-format KAT."
    kat["label_profile"] = "L_H512V2_* /v2 envelope/AK labels; L_H512_PADKEY/TAGKEY/PAD/TAG stay /v1"
    kat["vector_scope"] = "same fixed core inputs as v1.1. K_raw, K_pad, K_tag, Pad, C, T, K_in, K_out are byte-identical to v1.1; K_ak differs. ctx is a direct KAT input, not asserted to be a real HBIND. wrapped_ak/header_tag need AK/nonce_prefix/slots and are outside this core KAT."
    kat["expected_outputs"]["K_ak_hex"] = new_kak.hex()
    kat["comparison_to_v1_1"] = {
        "same_inputs": True,
        "unchanged_outputs": ["K_raw_hex", "K_pad_hex", "K_tag_hex", "Pad_hex", "C_hex", "T_hex", "K_in_hex", "K_out_hex"],
        "changed_outputs": ["K_ak_hex"],
        "reason": "K_ak changes from HMAC-SHA256(K_raw,L_AK||ctx) to Trunc32(HMAC-SHA512(K_raw,L_AK_v2||ctx)); envelope/AK labels use /v2, shared core KDF labels remain /v1.",
        "old_K_ak_hex": "da13f12c275878d25177a3854dea70ac767495f209f95b27ee1987ffe80499ad",
        "new_K_ak_hex": new_kak.hex(),
    }
    (HERE / "h512_kat_core_v1_2.json").write_text(json.dumps(kat, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    print("wrote h512_spec_v1_2.json and h512_kat_core_v1_2.json at", time.strftime("%Y-%m-%dT%H:%M:%S%z"))


if __name__ == "__main__":
    main()
