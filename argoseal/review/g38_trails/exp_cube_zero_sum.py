#!/usr/bin/env python3
"""G3.8 E2: empirical full 20-round integral / cube zero-sum tests on P_T.

For a d-dimensional cube (all 2^d values of d chosen input bits, other bits
fixed at a random base) compute
    S = XOR_{v in cube} P_T(v)   (512-bit)
and count balanced output bits (S_i = 0).  For a Boolean function of degree
< d every output coordinate is balanced on the cube; for a random-looking
function each S_i is an independent fair coin, so #balanced ~ Bin(512,1/2).
All tests are on the real T64-2 rev.1 P_T (20 rounds per C20c, two C20c calls
and Lambda in between).  This is EMPIRICAL: a non-zero sum proves nothing in
general except that this particular cube is not balanced; a zero sum in a
d<degree cube would be a distinguisher candidate and would be re-checked.

Output: cube_zero_sum.json (full sums for every tested cube).
"""
import json
import os
import sys
import time

import numpy as np

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from t64v2_np import p_t_np, c20c_np, RC0, RC1, selftest  # noqa: E402

CHUNK = 1 << 15


def cube_sum(target, bits, base, chunk=CHUNK):
    d = len(bits)
    total = 1 << d
    acc = np.zeros(64, dtype=np.uint8)
    for start in range(0, total, chunk):
        idx = np.arange(start, min(total, start + chunk), dtype=np.uint64)
        words = np.empty((len(idx), 16), dtype=np.uint32)
        for w in range(16):
            words[:, w] = base[w]
        for j, pos in enumerate(bits):
            w, b = divmod(pos, 32)
            words[:, w] ^= (((idx >> np.uint64(j)) & np.uint64(1)).astype(np.uint32) << np.uint32(b))
        X = words.view("<u4").view(np.uint8).reshape(len(idx), 64)
        out = target(np.ascontiguousarray(X))
        acc ^= np.bitwise_xor.reduce(out, axis=0)
    wordsum = acc.view("<u4")
    nz_bits = int(sum(int(v).bit_count() for v in wordsum))
    return {
        "xor_sum_hex": bytes(acc.tobytes()).hex(),
        "xor_sum_nonzero_bits": nz_bits,
        "balanced_output_bits": 512 - nz_bits,
        "zero_word_count": int(sum(1 for v in wordsum if int(v) == 0)),
        "all_zero": nz_bits == 0,
    }


def make_shapes():
    shapes = []
    for d in (8, 12, 16, 20):
        shapes.append((f"contig_low_w0_d{d}", list(range(d))))
        shapes.append((f"contig_high_w0_d{d}", list(range(32 - d, 32))))
    shapes.append(("one_byte_w1_d8", list(range(32, 40))))
    shapes.append(("two_bytes_2words_d16", list(range(0, 8)) + list(range(32, 40))))
    for b in (0, 7, 31):
        shapes.append((f"onebit_all16words_b{b}_d16", [32 * w + b for w in range(16)]))
    shapes.append(("onebit_16words_plus4_d20", [32 * w for w in range(16)] + [1, 2, 3, 4]))
    return shapes


def main():
    t0 = time.time()
    checks = selftest(verbose=False)
    assert all(checks.values()), checks
    rng = np.random.default_rng(20261226)
    out = {"schema": "g38-cube-zero-sum-v1", "rounds": 20, "target": "P_T rev.1",
           "model_selftest": checks, "cubes": []}
    # base values: random; fixed bit positions vary
    shapes = make_shapes()
    # add random-support cubes with three seeds for d=8,12,16
    for d in (8, 12, 16, 20):
        for s in range(3):
            r2 = np.random.default_rng(1000 + 100 * d + s)
            pos = sorted(int(v) for v in r2.choice(512, size=d, replace=False))
            shapes.append((f"random_d{d}_s{s}", pos))
    for name, bits in shapes:
        d = len(bits)
        base = rng.integers(0, 2**32, size=16, dtype=np.uint32)
        for tgt_name, tgt in (("P_T", p_t_np), ("C20c_only", c20c_np)):
            t1 = time.time()
            r = cube_sum(tgt, bits, base)
            r.update({"name": name, "div_dim": d, "target": tgt_name,
                      "bits": bits, "base_words_hex": [hex(int(v)) for v in base],
                      "seconds": round(time.time() - t1, 3)})
            out["cubes"].append(r)
            print(f"{tgt_name:10s} {name:28s} d={d:2d} bal={r['balanced_output_bits']:3d} "
                  f"nz={r['xor_sum_nonzero_bits']:3d} zero={r['all_zero']} {r['seconds']}s", flush=True)
    # summary per target
    for tgt in ("P_T", "C20c_only"):
        rows = [r for r in out["cubes"] if r["target"] == tgt]
        bal = np.array([r["balanced_output_bits"] for r in rows], dtype=float)
        n = len(rows)
        out[f"summary_{tgt}"] = {
            "cubes": n, "total_P_evals": int(sum(1 << r["div_dim"] for r in rows)),
            "all_zero_cubes": int(sum(r["all_zero"] for r in rows)),
            "balanced_mean": float(bal.mean()), "balanced_null_mean": 256.0,
            "balanced_null_sd": float(np.sqrt(128.0)),
            "max_abs_z_single": float(np.max(np.abs(bal - 256.0) / np.sqrt(128.0)))}
        out[f"summary_{tgt}_n_cubes"] = n
    out["wall_seconds"] = round(time.time() - t0, 2)
    out["notes"] = [
        "For a random function balanced count ~ Binomial(512, 1/2): mean 256 sd 11.31.",
        "Single-cube |z| (balanced bits) and the maximum over all cubes are both reported; "
        "there is no multiplicity correction claim (an exploratory negative).",
        "Any all_zero or |z|>5 cube would need re-verification against the Go reference.",
    ]
    with open(os.path.join(HERE, "cube_zero_sum.json"), "w", encoding="utf-8") as f:
        json.dump(out, f, indent=1)
    print("summary P_T:", json.dumps(out["summary_P_T"], indent=1))
    print("summary C20c_only:", json.dumps(out["summary_C20c_only"], indent=1))
    print("wall", out["wall_seconds"])


if __name__ == "__main__":
    main()
