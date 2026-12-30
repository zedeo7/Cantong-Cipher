#!/usr/bin/env python3
from __future__ import annotations
import hashlib, json
from pathlib import Path
HERE=Path(__file__).resolve().parent
REV=HERE.parent
ROOT=REV.parent
WS=ROOT.parent
files=["G3.14_H512_SPEC_V12.md","G3.14_H512_V12.md","G3.14_SUPPORT_RESOLUTION.md","G3.14_FIXEDPT_RESOLUTION.md","G3.14_H512_PYREF_V12.md","G3.14_H512_GOREF_V12.md","g314_spec/h512_spec_v1_2.json","g314_spec/h512_kat_core_v1_2.json","g314_spec/h512_spec_v1_2_check.py","g314_spec/h512_spec_v1_2_check_results.json","g314_spec/h512_spec_v1_2_check.log","g314_pyref/g314_h512_v12_ref.py","g314_pyref/h512_kat_v12.json","g314_pyref/selftest_result.json","g314_pyref/verify_result.json","g314_pyref/comparison_results.json","g314_goref/go.mod","g314_goref/h512.go","g314_goref/h512_test.go","g314_goref/kat.go","g314_goref/kat_expected.go","g314_goref/selfcheck.go","g314_goref/main.go","g314_goref/vectors/kat_v1_2.json","g314_support/g314_support_toy.py","g314_support/g314_support_toy_results.json","g314_fixedpt/g314_route_check.py","g314_fixedpt/g314_route_check_results.json","g314_v12/g314_v12_kat.py","g314_v12/g314_v12_kat_results.json"]
plan=WS/"cantong-cipher"/"design"/"CANTONG-X-G3.14-PLAN.md"
h=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
hashes={f:h(REV/f) for f in files}; hashes["CANTONG-X-G3.14-PLAN.md"]=h(plan)
(HERE/"audit_hashes.json").write_text(json.dumps({"hashes":hashes},indent=2)+"\n",encoding="utf-8")
print(len(hashes))
