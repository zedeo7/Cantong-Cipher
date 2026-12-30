#!/usr/bin/env python3
"""Mechanical G3.11 H512 consistency/hash/rerun audit. Reads others; writes own JSON only."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
REV = HERE.parent


def sha(p: Path):
    return hashlib.sha256(p.read_bytes()).hexdigest()


def diff(a, b, path=""):
    out = []
    if type(a) != type(b):
        return [(path, type(a).__name__, type(b).__name__)]
    if isinstance(a, dict):
        for k in sorted(set(a) | set(b)):
            if k not in a or k not in b:
                out.append((path + "/" + k, "missing", "missing"))
            else:
                out += diff(a[k], b[k], path + "/" + k)
    elif isinstance(a, list):
        if len(a) != len(b):
            out.append((path + "/length", len(a), len(b)))
        else:
            for i, (x, y) in enumerate(zip(a, b)):
                out += diff(x, y, path + "/" + str(i))
    elif a != b:
        out.append((path, a, b))
    return out


files = {
    "t1": "G3.11_H512.md", "env": "G3.11_H512_ENVELOPE.md",
    "rt": "G3.11_H512_REDTEAM.md", "cmp": "G3.11_H512_COMPARISON.md",
    "t1_py": "g311_h512/g311_h512_toy.py", "t1_json": "g311_h512/g311_h512_toy_results.json",
    "t1_log": "g311_h512/g311_h512_toy.log",
    "env_py": "g311_envelope/h512_envelope_toy.py", "env_json": "g311_envelope/h512_envelope_toy_results.json",
    "env_log": "g311_envelope/h512_envelope_toy_run.log",
    "rt_py": "g311_redteam/g311_redteam_toy.py", "rt_json": "g311_redteam/g311_redteam_toy_results.json",
    "rt_log": "g311_redteam/g311_redteam_toy.log",
    "cmp_py": "g311_compare/g311_h512_toy.py", "cmp_json": "g311_compare/g311_h512_toy_results.json",
    "cmp_log": "g311_compare/g311_h512_toy.log",
}
hashes = {k: sha(REV / v) for k, v in files.items()}
texts = {k: (REV / files[k]).read_text(encoding="utf-8") for k in ("t1", "env", "rt", "cmp")}

published = {
    "t1_py": "e2812f77b0c476676efa5ca5ce9049300e24d545e270942cfe463719805bccb9",
    "t1_json": "90074673927213e5e14e9547873859d71bd977751e160f6c5498f0b8a521bdf7",
    "t1_log": "404228b4fde67ad914c507312c682538dd42589f41d23a6cd9502ac738f5b0db",
    "env_py": "6cea5c4ad52b689e06fc4848c074bacff3c48790cc6b50a9259a495b204908ea",
    "env_json": "0ff12801f651ad354ced95698e84a59bc460441d8f80e2b6b615003d3de98afc",
    "env_log": "6954762c80a5153d14f1f661e73248e07c91adfe70d0f21425d1fac3cdad96ca",
    "rt_py": "dd1cf5c3a3c4ef68eda38473c5f9a55e7955ab7e709b9a78f4460efb993e0ee8",
    "rt_json": "27dcd17ec3d161b0134aec1dff923de88de50185213f76c39255e845036e9a4d",
    "rt_log": "3376f6ea0969b3d920151d27decef06a74c33f95701d264d1ce41492c9012e1b",
    "cmp_py": "3187f50008668248cbb9c79b53d4b7dc0c688a171adc7fdc72b3825dc75a67fd",
    "cmp_json": "c389ffa3fce5a1bd5d2ce6ac89a048877a934033e7afeafece14e40895bbd50d",
    "cmp_log": "a37e2a3b8b055b10606dabd3d4dae9bc42e68ab89a61138140b6a1088bbc89c9",
}
hash_checks = {k: {"published": v, "current": hashes[k], "match": v == hashes[k]} for k, v in published.items()}

t1 = json.loads((REV / files["t1_json"]).read_text(encoding="utf-8"))
t1_new = json.loads((HERE / "h512_results.json").read_text(encoding="utf-8"))
env = json.loads((REV / files["env_json"]).read_text(encoding="utf-8"))
env_new = json.loads((HERE / "h512_envelope_toy_results.json").read_text(encoding="utf-8"))
rt = json.loads((REV / files["rt_json"]).read_text(encoding="utf-8"))
rt_new = json.loads((HERE / "g311_redteam_toy_results.json").read_text(encoding="utf-8"))
cmp_ = json.loads((REV / files["cmp_json"]).read_text(encoding="utf-8"))
cmp_new = json.loads((HERE / "compare_results.json").read_text(encoding="utf-8"))
report = {
    "hashes": hashes,
    "published_toy_hash_checks": hash_checks,
    "redteam_review_snapshot_vs_current": {
        "t1_reviewed": "f2cf6d913a33d4fa2830916bf1979693a36c9ed221b4cb3e1005082c879d434f",
        "t1_current": hashes["t1"],
        "env_reviewed": "23dd343cf683321119cff8173607f91a1602aa9d06b2c758b6f6470e6c08a8fb",
        "env_current": hashes["env"],
        "cmp_reviewed": "a1e6f36280a6cbc37516074d51137a6ad34dd6bbb37cfa37dbadc1f9f30744b6",
        "cmp_current": hashes["cmp"],
        "t1_matches": hashes["t1"] == "f2cf6d913a33d4fa2830916bf1979693a36c9ed221b4cb3e1005082c879d434f",
        "env_matches": hashes["env"] == "23dd343cf683321119cff8173607f91a1602aa9d06b2c758b6f6470e6c08a8fb",
        "cmp_matches": hashes["cmp"] == "a1e6f36280a6cbc37516074d51137a6ad34dd6bbb37cfa37dbadc1f9f30744b6",
    },
    "rerun_diffs": {
        "t1_only": diff(t1, t1_new),
        "env_only": diff(env, env_new),
        "rt_exact_equal": rt == rt_new,
        "cmp_only": diff(cmp_, cmp_new),
        "env_vector_exact_equal": env["vector_draft"] == env_new["vector_draft"],
        "cmp_results_equal": cmp_["results"] == cmp_new["results"],
    },
    "text_checks": {
        "t1_says_scaled_pair_image_0_632_0_468": ("0.632N" in texts["t1"] and "0.468N" in texts["t1"]),
        "t1_explicitly_names_two_conventions": ("K_raw-pair 像口径" in texts["t1"] and ("直接枚举 K_pad 字符串口径" in texts["t1"] or "直接枚举K_pad字符串口径" in texts["t1"])),
        "t1_scaled_valid_3_156_2_750": ("3.1563" in texts["t1"] and "2.7500" in texts["t1"]),
        "t1_current_tag_only_Kraw_fixed": ("tag-valid（只属于K_raw-pair枚举）" in texts["t1"] and "任意K_pad字符串超集不知道关联K_raw" in texts["t1"].replace(" ", "")),
        "t1_claims_direct_Kpad_superset_valid_1_plus_Poisson": ("直接K_pad字符串超集全扫预期约" in texts["t1"] and "Poisson" in texts["t1"]),
        "rt_has_old_phrase_and_adds_Ktag_collision_to3": ("valid pair 期望约 `1+Poisson(1)`" in texts["rt"] and "K_tag 碰撞使 valid pair 约3" in texts["rt"]),
        "rt_review_hashes_differ_from_current": (hashes["t1"] != "f2cf6d913a33d4fa2830916bf1979693a36c9ed221b4cb3e1005082c879d434f"),
        "cmp_stale_says_T1_T3_not_yet_seen": ("T1–T3 本轮尚未在 `review/` 出现" in texts["cmp"] and "T1–T3 的公式/信封/红队与 T5 独立复核尚未见" in texts["cmp"]),
        "cmp_still_says_strictly_better_DP2": ("严格优于 DP2" in texts["cmp"]),
        "cmp_still_says_tag_valid_expected_about_2": ("有效候选期望仍约 2" in texts["cmp"]),
        "cmp_current_says_valid_pair_about3_distinct2": ("valid pair 期望约 3" in texts["cmp"] and "distinct valid K_pad/X 期望约 2" in texts["cmp"]),
        "cmp_stale_status_marked_historical": ("撰写时快照/历史标记，非当前状态" in texts["cmp"]),
        "cmp_has_updated_0_468": ("0.468N" in texts["cmp"]),
        "cmp_lacks_0_22_intersection": ("0.22N" not in texts["cmp"]),
        "cmp_stored_note_lacks_current_script_clarification": ("direct K_pad-string enumeration would give" not in cmp_["note"]),
        "cmp_script_contains_current_clarification": ("direct K_pad-string " in (REV / files["cmp_py"]).read_text(encoding="utf-8") and "enumeration would give" in (REV / files["cmp_py"]).read_text(encoding="utf-8")),
    },
    "t1_scaled_summary": {k: t1["toy_pair_image_" + k]["summary"] for k in ("n8", "n12")},
    "t4_avg_by_n": {str(r["n_bits"]): r["avg"] for r in cmp_["results"]},
}
(HERE / "audit_docs_toys.json").write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
print(json.dumps(report, indent=2, ensure_ascii=False))
