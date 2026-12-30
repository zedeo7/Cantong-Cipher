#!/usr/bin/env python3
"""Read result JSON only: compare independent v1.2 KAT with T2 core and v1.1.

Does not import or run any reference/check script.
"""
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
REVIEW = HERE.parent


def load(p):
    return json.loads(Path(p).read_text(encoding="utf-8"))


def main():
    ours = load(HERE / "h512_kat_v12.json")
    core = load(REVIEW / "g314_spec" / "h512_kat_core_v1_2.json")
    inputs = {
        "ss1_hex": ours["inputs"]["ss1"]["hex"],
        "ss2_hex": ours["inputs"]["ss2"]["hex"],
        "ctx_hex": ours["inputs"]["ctx"]["hex"],
        "slot_nonce_hex": ours["inputs"]["nonce"]["hex"],
        "X_hex": ours["X"]["hex"],
    }
    outputs = {k + "_hex": ours[k]["hex"] for k in ("K_raw", "K_pad", "K_tag", "K_ak", "Pad", "C", "T", "K_in", "K_out")}
    out = {
        "our_v12_kat": "h512_kat_v12.json",
        "T2_core_schema": core.get("schema"),
        "T2_label_profile": core.get("label_profile"),
        "inputs_match": {k: core["inputs"].get(k) == v for k, v in inputs.items()},
        "outputs_match": {k: core["expected_outputs"].get(k) == v for k, v in outputs.items()},
        "all_inputs_match": all(core["inputs"].get(k) == v for k, v in inputs.items()),
        "all_outputs_match": all(core["expected_outputs"].get(k) == v for k, v in outputs.items()),
        "labels_match_final_spec": {},
    }
    spec = load(REVIEW / "g314_spec" / "h512_spec_v1_2.json")
    by_name = {x["name"]: x["hex"] for x in spec["labels"]}
    names = {"PADKEY": "L_H512_PADKEY", "TAGKEY": "L_H512_TAGKEY", "AK": "L_H512V2_AK", "PAD": "L_H512_PAD", "TAG": "L_H512_TAG"}
    out["labels_match_final_spec"] = {n: ours["labels"][n]["hex"] == by_name.get(k) for n, k in names.items()}
    old_path = REVIEW / "g312_pyref" / "h512_kat_v1.json"
    if old_path.exists():
        old = load(old_path)
        out["compared_with_v11_result_json"] = {
            k: (ours[k]["hex"] == old[k]["hex"]) for k in ("K_raw", "K_pad", "K_tag", "K_ak", "Pad", "C", "T", "K_in", "K_out")
        }
        out["v11_K_ak_hex"] = old["K_ak"]["hex"]
    print(json.dumps(out, ensure_ascii=False, indent=2))
    (HERE / "comparison_results.json").write_bytes((json.dumps(out, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))


if __name__ == "__main__":
    main()
