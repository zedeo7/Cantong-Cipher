#!/usr/bin/env python3
"""Compare the independent KAT with published result-only artifacts.

This reads JSON outputs only. It never imports or executes any G3.11 or
G3.12 reference/checker script, and this comparison is not used to produce the
independent vector.
"""
from __future__ import annotations

import json
from pathlib import Path


HERE = Path(__file__).resolve().parent
REVIEW = HERE.parent


def load(path):
    return json.loads(path.read_text(encoding="utf-8"))


def main():
    ours = load(HERE / "h512_kat_v1.json")
    core_path = REVIEW / "g312_spec" / "h512_kat_core_v1_1.json"
    result = {"our_kat_sha256": __import__("hashlib").sha256((HERE / "h512_kat_v1.json").read_bytes()).hexdigest()}
    if core_path.exists():
        core = load(core_path)
        mine = {
            "ss1_hex": ours["inputs"]["ss1"]["hex"],
            "ss2_hex": ours["inputs"]["ss2"]["hex"],
            "ctx_hex": ours["inputs"]["ctx"]["hex"],
            "slot_nonce_hex": ours["inputs"]["nonce"]["hex"],
            "X_hex": ours["X"]["hex"],
        }
        expected = {
            name + "_hex": ours[name]["hex"]
            for name in ("K_raw", "K_pad", "K_tag", "K_ak", "Pad", "C", "T", "K_in", "K_out")
        }
        result["canonical_v1_1_core"] = {
            "source": "g312_spec/h512_kat_core_v1_1.json",
            "schema": core.get("schema"),
            "spec_version": core.get("spec_version"),
            "inputs_match": {k: core["inputs"].get(k) == v for k, v in mine.items()},
            "outputs_match": {k: core["expected_outputs"].get(k) == v for k, v in expected.items()},
            "all_inputs_match": all(core["inputs"].get(k) == v for k, v in mine.items()),
            "all_outputs_match": all(core["expected_outputs"].get(k) == v for k, v in expected.items()),
        }
    else:
        result["canonical_v1_1_core"] = {"present": False}

    toy_path = REVIEW / "g311_h512" / "g311_h512_toy_results.json"
    if toy_path.exists():
        toy = load(toy_path)
        labels = {
            "PADKEY": "H_L_PADKEY", "TAGKEY": "H_L_TAGKEY", "AK": "H_L_AK",
            "PAD": "H_L_PAD", "TAG": "H_L_TAG",
        }
        result["g311_t1_toy"] = {
            "source": "g311_h512/g311_h512_toy_results.json",
            "schema": toy.get("schema"),
            "labels_match": {name: toy["labels_hex"].get(key) == ours["labels"][name]["hex"]
                             for name, key in labels.items()},
            "comparable_kind": "labels only; toy_n8/toy_n12 use truncated toy parameters n=8/12, N=256/4096, not byte-level K_pad/T vectors",
            "toy_n8": {"n": toy["toy_n8"]["n"], "N": toy["toy_n8"]["N"], "k_bits_per_ss": toy["toy_n8"]["k_bits_per_ss"], "X_bits": toy["toy_n8"]["X_bits"]},
            "toy_n12": {"n": toy["toy_n12"]["n"], "N": toy["toy_n12"]["N"], "k_bits_per_ss": toy["toy_n12"]["k_bits_per_ss"], "X_bits": toy["toy_n12"]["X_bits"]},
        }
    env_path = REVIEW / "g311_envelope" / "h512_envelope_toy_results.json"
    if env_path.exists():
        env = load(env_path)
        v = env["vector_draft"]
        x = v["inputs"]["xseed_hex"]
        result["g311_envelope_toy"] = {
            "source": "g311_envelope/h512_envelope_toy_results.json",
            "schema": env.get("schema"),
            "draft_vector_name": v.get("name"),
            "different_inputs": x != ours["X"]["hex"],
            "k_in_is_x_prefix": v.get("k_in_n1_hex") == x[:128],
            "k_out_is_x_suffix": v.get("k_out_n1_hex") == x[128:],
            "published_fields": [k for k in v if k.endswith("_hex")],
            "note": "different probabilistic inputs; no K_raw/K_pad/K_tag/K_ak bytes and no finite-field toy K_pad/T to compare. Only interface identities are compared.",
        }
    print(json.dumps(result, ensure_ascii=False, indent=2))
    (HERE / "comparison_results.json").write_bytes((json.dumps(result, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))


if __name__ == "__main__":
    main()
