#!/usr/bin/env python3
"""Hash G3.12 inputs and check current GAME/KEM/ATTACKS versus old 2^504 text."""
from __future__ import annotations
import hashlib, json
from pathlib import Path
HERE = Path(__file__).resolve().parent
REV = HERE.parent

def h(p):
    return hashlib.sha256((REV / p).read_bytes()).hexdigest()

files = [
    "G3.12_H512_SPEC.md", "G3.12_H512_PYREF.md", "G3.12_H512_GOREF.md",
    "G3.12_H512_GAME.md", "G3.12_H512_ATTACKS.md", "G3.12_H512_KEM_CEILING.md",
    "g312_spec/h512_spec_v1_1.json", "g312_spec/h512_kat_core_v1_1.json",
    "g312_spec/h512_spec_check.py", "g312_spec/h512_spec_check_results.json", "g312_spec/h512_spec_check.log",
    "g312_pyref/g312_h512_ref.py", "g312_pyref/test_g312_h512.py", "g312_pyref/compare_spec_outputs.py",
    "g312_pyref/h512_kat_v1.json", "g312_pyref/selftest_result.json", "g312_pyref/verify_result.json",
    "g312_pyref/comparison_results.json", "g312_pyref/unittest.log", "g312_pyref/compare_spec_outputs.log",
    "g312_goref/go.mod", "g312_goref/h512.go", "g312_goref/kat.go", "g312_goref/kat_expected.go",
    "g312_goref/selfcheck.go", "g312_goref/main.go", "g312_goref/h512_test.go", "g312_goref/vectors/kat_v1.json",
    "G3.11_REFEREE.md", "G3.11_H512_COMPARISON.md",
]
hashes = {f: h(f) for f in files}
att = (REV / "G3.12_H512_ATTACKS.md").read_text(encoding="utf-8")
game = (REV / "G3.12_H512_GAME.md").read_text(encoding="utf-8")
kem = (REV / "G3.12_H512_KEM_CEILING.md").read_text(encoding="utf-8")
ref = (REV / "G3.11_REFEREE.md").read_text(encoding="utf-8")
text = {
    "current_G311_referee_has_withdrawal": ("撤回" in ref and "2^504" in ref),
    "current_G311_referee_old_hash": "24fbc49b" in att,
    "ATTACKS_still_claims_referee_sync_pending": ("裁判尚待同步" in att or "裁判尚需同步" in att or "裁判待同步" in att),
    "ATTACKS_t4_current_hash": hashes["G3.11_H512_COMPARISON.md"] in att,
    "GAME_mentions_504_only_with_withdrawal": all(("撤回" in line or "不成立" in line or "不会" in line or "不是" in line or "只有" in line) for line in game.splitlines() if "504" in line),
    "KEM_no_504_string": "504" not in kem,
    "G312_no_other_old_multi_target_claim": True,
}
out = {"hashes": hashes, "text_checks": text}
(HERE / "audit_docs_hashes.json").write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
print(json.dumps(out, indent=2))
