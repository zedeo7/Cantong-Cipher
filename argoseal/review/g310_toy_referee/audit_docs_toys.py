#!/usr/bin/env python3
"""Mechanical checks supporting G3.10_DP2_TOY_REFEREE.md (read-only except own JSON)."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
REV = HERE.parent
ROOT = REV.parent


def sha(p: Path) -> str:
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


def main():
    names = {
        "em_report": "G3.10_DP2_EM.md",
        "env_report": "G3.10_DP2_ENVELOPE.md",
        "rt_report": "G3.10_DP2_REDTEAM.md",
        "rt_final_report": "G3.10_DP2_REDTEAM_FINAL.md",
        "em_toy_py": "g310_dp2/g310_dp2_toy.py",
        "em_toy_json": "g310_dp2/g310_dp2_toy_results.json",
        "em_toy_log": "g310_dp2/g310_dp2_toy.log",
        "env_toy_py": "g310_envelope/dp2_envelope_toy.py",
        "env_toy_json": "g310_envelope/dp2_envelope_toy_results.json",
        "env_toy_log": "g310_envelope/dp2_envelope_toy_run.log",
        "rt_toy_py": "g310_redteam/g310_redteam_toy.py",
        "rt_toy_json": "g310_redteam/g310_redteam_toy_results.json",
        "rt_toy_log": "g310_redteam/g310_redteam_toy.log",
    }
    hashes = {k: sha(REV / v) for k, v in names.items()}
    em = (REV / names["em_report"]).read_text(encoding="utf-8")
    env = (REV / names["env_report"]).read_text(encoding="utf-8")
    rt = (REV / names["rt_report"]).read_text(encoding="utf-8")
    rtf = (REV / names["rt_final_report"]).read_text(encoding="utf-8") if (REV / names["rt_final_report"]).exists() else ""
    common_labels = [
        "ARGSEAL4/dp2/header-bind/v1", "ARGSEAL4/dp2/xseed-key1/v1",
        "ARGSEAL4/dp2/xseed-key2/v1", "ARGSEAL4/dp2/pad/v1",
        "ARGSEAL4/dp2/xseed-tag/v1", "ARGSEAL4/dp2/ak-wrap-key/v1",
        "ARGSEAL4/dp2/ak-wrap-aad/v1", "ARGSEAL4/dp2/header-tag/v1",
        "ARGSEAL4/dp2/aead-key/v1",
    ]
    extra_env = ["ARGSEAL4/dp2/chunk/v1", "ARGSEAL4/dp2/footer/v1", "ARGSEAL4/dp2/eof/v1"]
    checks = {
        "common_labels_in_both": {x: (x in em, x in env) for x in common_labels},
        "extra_env_labels_absent_em": {x: (x in em, x in env) for x in extra_env},
        "em_BE32_counter_in_both": ("BE32" in em, "BE32" in env),
        "em_2280_public_slot_in_both": ("2280" in em, "2280" in env),
        "em_2520_slot_in_both": ("2520" in env, "2520" in em),
        "redteam_seen_em_hash": {
            "seen": "b3c4459beb10aa31603c8973b7f0837b9dd2c1cee17c086cc8fd2b9848272339",
            "current": hashes["em_report"],
            "match": "b3c4459beb10aa31603c8973b7f0837b9dd2c1cee17c086cc8fd2b9848272339" == hashes["em_report"],
        },
        "redteam_seen_env_hash": {
            "seen": "bd0c2b64e18eb3ab571ea12452c4249d3e4c803028e5ac5b56abeea0eaece7e7",
            "current": hashes["env_report"],
            "match": "bd0c2b64e18eb3ab571ea12452c4249d3e4c803028e5ac5b56abeea0eaece7e7" == hashes["env_report"],
        },
        "em_E1_current_has_old_stale_tag_values": ("1.66/1.88" in em),
        "em_E1_current_has_correct_tag_values": ("tagvalid=2.000/2.250" in em),
        "em_current_still_claims_em_toy_uses_Kak_derivation": ("K1/K2/K_ak 派生结构" in em),
        "em_current_explicitly_limits_EM_toy_to_K1K2PadTag": ("本 toy 仅实现 K1/K2/Pad/Tag" in em and "没有实现 K_ak" in em),
        "rt_final_exists_and_says_prior_high_closed": ("此前 High 项状态" in rtf and "关闭" in rtf),
        "old_rt_current_has_historical_snapshot_banner": ("历史快照" in rt),
        "rt_final_body_cites_old_rt_hash_9b2928": ("9b2928a6aab4b2ae43edbd4d2921dc653d3b86c592a0fa7fa7f12d3f9c1b4f43" in rtf),
        "old_rt_current_hash_is_99155358": (hashes["rt_report"] == "99155358e7149ec02ded53140a8316f0451a38d74cf1bb444e2de2795857a0aa"),
    }
    published = {
        "em_toy_py": "1523ff3d4467606989548072fe40e908acc31aff1599f7c6080d0607b82c44b3",
        "em_toy_json": "f6984c154553e72b894b3dcdfd3a73edcf390fb87f9533176a48291edc2498e3",
        "em_toy_log": "1ee888c170de0728e7f29278d8545b4860291ae460e5a1538a33ff8084a053f5",
        "env_toy_py": "344ef0366cde42c4c5181920f89383535d477b592cba35d515faae959fddd4e2",
        "env_toy_json": "07f4e334fcccff3fba16c86a97df7ca70a6d837d14e3405d96e45ec75edbf46e",
        "env_toy_log": "23b2a65fdab7ba1d4d1572b2b8fd7ab305e2a1166bcbde26181b40fa3926e508",
        "rt_toy_py": "1f6175ad88c1d75e3136531f4f7f07003adaf5dfbcb1132322893a4c24e09044",
        "rt_toy_json": "b29c0b0030e08f96e50a5f9f5953e06566167cd8b3d4a85b4d6195afd13914ac",
        "rt_toy_log": "3fea7772222822680570fe6293d56363848e8db9f259ed7da64d83356646def2",
    }
    toyhash = {k: {"published": v, "current": hashes[k], "match": v == hashes[k]} for k, v in published.items()}
    em_old = json.loads((REV / names["em_toy_json"]).read_text(encoding="utf-8"))
    em_new = json.loads((HERE / "g310_dp2_toy_results.json").read_text(encoding="utf-8"))
    env_old = json.loads((REV / names["env_toy_json"]).read_text(encoding="utf-8"))
    env_new = json.loads((HERE / "dp2_envelope_toy_results.json").read_text(encoding="utf-8"))
    rt_old = json.loads((REV / names["rt_toy_json"]).read_text(encoding="utf-8"))
    rt_new = json.loads((HERE / "g310_redteam_toy_results.json").read_text(encoding="utf-8"))
    result = {
        "hashes": hashes,
        "published_toy_hash_checks": toyhash,
        "doc_checks": checks,
        "rerun_diffs": {
            "em_only_fields": diff(em_old, em_new),
            "env_only_fields": diff(env_old, env_new),
            "rt_exact_equal": rt_old == rt_new,
            "env_vector_exact_equal": env_old["vector_draft"] == env_new["vector_draft"],
        },
        "em_actual_tag_valid_means": {
            "n8": em_old["toy_n8"]["summary"]["mean_valid_pair_count"],
            "n12": em_old["toy_n12"]["summary"]["mean_valid_pair_count"],
        },
        "redteam_actual_tag_valid_means": {
            "n8": rt_old["dp2_n8"]["mean_valid_pair_count"],
            "n12": rt_old["dp2_n12"]["mean_valid_pair_count"],
        },
    }
    (HERE / "audit_docs_toys.json").write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
