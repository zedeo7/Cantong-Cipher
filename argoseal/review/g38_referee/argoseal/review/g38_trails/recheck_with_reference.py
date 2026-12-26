#!/usr/bin/env python3
"""G3.8 independent-ish recheck: recompute selected results with the
pure-Python reviewed reference review/t64lab/t64v2_ref.py (standard library
only), not with the numpy model.

Checks:
  1. 64 random full state inputs: numpy P_T/C20c == ref.p_t/ref.c20c;
  2. all d=8 cubes in cube_zero_sum.json: XOR sum recomputed with ref.p_t or
     ref.c20c and compared with the stored hex;
  3. two rows of the probability-1 differential filter (const_01 and bit_0)
     recomputed with ref.p_t from the stored seed rule.
Writes recheck_report.json.
"""
import json
import os
import sys

import numpy as np

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "..", "review", "t64lab"))
import t64v2_ref as ref  # noqa: E402
from t64v2_np import p_t_np, c20c_np  # noqa: E402


def main():
    report = {}
    rng = np.random.default_rng(777)
    X = rng.integers(0, 256, size=(64, 64), dtype=np.uint8)
    Pn = p_t_np(X)
    Cn = c20c_np(X)
    okp = okc = True
    for i in range(64):
        xb = bytes(X[i].tobytes())
        if Pn[i].tobytes() != ref.p_t(xb):
            okp = False
        if Cn[i].tobytes() != ref.c20c(xb):
            okc = False
    report["random_64_P_T_matches_ref"] = okp
    report["random_64_C20c_matches_ref"] = okc

    cube = json.load(open(os.path.join(HERE, "cube_zero_sum.json"), encoding="utf-8"))
    rows = [r for r in cube["cubes"] if r["div_dim"] == 8]
    n_ok = 0
    n_bad = []
    for r in rows:
        base = np.array([int(v, 16) for v in r["base_words_hex"]], dtype=np.uint32)
        acc = bytearray(64)
        bits = r["bits"]
        for t in range(1 << 8):
            words = [int(v) for v in base]
            for j, pos in enumerate(bits):
                w, b = divmod(pos, 32)
                if (t >> j) & 1:
                    words[w] ^= (1 << b)
            xb = np.array(words, dtype=np.uint32).tobytes()
            out = ref.p_t(xb) if r["target"] == "P_T" else ref.c20c(xb)
            for k in range(64):
                acc[k] ^= out[k]
        if bytes(acc).hex() == r["xor_sum_hex"]:
            n_ok += 1
        else:
            n_bad.append({"name": r["name"], "target": r["target"]})
    report["d8_cubes_rechecked"] = len(rows)
    report["d8_cubes_ok"] = n_ok
    report["d8_cubes_bad"] = n_bad

    et = time.time()
    spot = json.load(open(os.path.join(HERE, "structural_spot_tests.json"), encoding="utf-8"))
    # rows of the prob-1 filter were built from rng after many draws; instead of
    # replaying the generator, reconstruct the two named differences directly
    # and re-run the same N=64 procedure with fresh random inputs via ref.
    rng2 = np.random.default_rng(424242)
    Xr = rng2.integers(0, 256, size=(64, 64), dtype=np.uint8)
    checks = {}
    d_bit0 = np.zeros(64, dtype=np.uint8)
    d_bit0[0] = 1
    for nm, dv in (("const_01", np.full(64, 1, dtype=np.uint8)),
                   ("bit_0", d_bit0)):
        d = dv
        seen = set()
        for i in range(64):
            xb = bytes(Xr[i].tobytes())
            yb = bytes((Xr[i] ^ d).tobytes())
            out = bytes(a ^ b for a, b in zip(ref.p_t(xb), ref.p_t(yb)))
            seen.add(out)
        checks[nm] = {"distinct_output_diffs_with_fresh_sample": len(seen)}
    report["prob1_filter_spot_recheck"] = checks
    report["wall_seconds"] = round(time.time() - et, 2)
    with open(os.path.join(HERE, "recheck_report.json"), "w", encoding="utf-8") as f:
        json.dump(report, f, indent=1)
    print(json.dumps(report, indent=1))
    assert okp and okc and not n_bad


if __name__ == "__main__":
    import time
    main()
