#!/usr/bin/env python3
"""G3 automated analysis 05: consistency checks for the models and witnesses.

- compares t64_model.py full-round functions against review/t64lab/t64v2_ref.py
  on the KAT input and 32 random inputs;
- re-evaluates the r=1 SAT witness from ex02_differential_result.json in pure
  Python and confirms its output Hamming weight;
- confirms the rev.1 P_T(0) value quoted in review/A2_T64_2_VALIDATION.md;
- checks invertibility of all reduced-round functions used (r=1,2,4,6,20).
"""
from __future__ import annotations

import importlib.util
import json
import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import t64_model as m

ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
spec = importlib.util.spec_from_file_location("ref", os.path.join(ROOT, "review", "t64lab", "t64v2_ref.py"))
ref = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ref)

rng = random.Random(0xC0FFEE)
samples = [bytes(range(64))] + [rng.randbytes(64) for _ in range(32)]
checks = {
    "c20_full_matches_ref": all(m.c20_rounds(x, 20) == ref.c20(x) for x in samples),
    "lam_matches_ref": all(m.lam(x) == ref.lam(x) for x in samples),
    "c20c_full_matches_ref": all(m.c20c_rounds(x, 20) == ref.c20c(x) for x in samples),
    "p_t_full_matches_ref": all(m.p_t_rounds(x, 20) == ref.p_t(x) for x in samples),
    "inverse_round_trips_r_1_2_4_6_20": all(
        m.p_t_rounds_inv(m.p_t_rounds(x, r), r) == x and m.c20c_rounds_inv(m.c20c_rounds(x, r), r) == x
        for r in (1, 2, 4, 6, 20) for x in samples[:8]
    ),
    "rev1_p_t_zero_matches_validation_report": m.p_t_rounds(bytes(64), 20).hex() ==
        "696e15b8b41d8ca93948d13fac9c0b3a927ca99c70c600fa71d8e48524200297140b59535dcb1996c65f5637b8ed7b94cac516894cc0735de0ca06df95afd45c",
}

res_path = os.path.join(HERE, "ex02_differential_result.json")
if os.path.exists(res_path):
    data = json.load(open(res_path, encoding="utf-8"))
    sat = next(e for e in data["results"] if e["rounds"] == 1 and e["result"] == "SAT")
    xw = [int(v, 16) for v in sat["model_input_x"]]
    ow = [int(v, 16) for v in sat["model_output_xor_words"]]
    x = m.words_to_bytes(xw)
    dx = bytearray(64)
    dx[4 * sat["input_delta_word"]:4 * sat["input_delta_word"] + 4] = int(sat["input_delta_hex"], 16).to_bytes(4, "little")
    x2 = bytes(a ^ b for a, b in zip(x, dx))
    got = m.words_to_bytes([a ^ b for a, b in zip(m.bytes_to_words(m.c20_rounds(x, 1)), m.bytes_to_words(m.c20_rounds(x2, 1)))])
    gotw = m.bytes_to_words(got)
    checks["r1_sat_witness_reproduced"] = gotw == ow
    checks["r1_sat_witness_hamming_weight"] = sum(bin(v).count("1") for v in gotw)
    checks["r1_sat_witness_weight_equals_13"] = checks["r1_sat_witness_hamming_weight"] == 13
    checks["r1_witness_input_hex"] = x.hex()
    checks["r1_witness_output_xor_hex"] = got.hex()

out = {"script": os.path.basename(__file__), "checks": checks,
       "all_boolean_checks_pass": all(v is True for k, v in checks.items() if isinstance(v, bool))}
print(json.dumps(out, indent=2, ensure_ascii=False))
with open(os.path.join(HERE, "ex05_consistency_verify_result.json"), "w", encoding="utf-8", newline="\n") as f:
    json.dump(out, f, indent=2, ensure_ascii=False)
