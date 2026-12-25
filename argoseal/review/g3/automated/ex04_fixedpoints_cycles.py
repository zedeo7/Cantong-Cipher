#!/usr/bin/env python3
"""G3 automated analysis 04: structured low-weight fixed-point enumeration and
short-cycle sampling for reduced and full-round P_T / C20c.

The enumeration is EXHAUSTIVE only over the explicitly listed structured input
set S (~16.6k states).  It is NOT an exhaustive search over 2^512 states and
cannot prove "no fixed point".  Cycle iteration is a small deterministic sample.
"""
from __future__ import annotations

import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import t64_model as m


def build_structured():
    S = {}
    S[bytes(64)] = "zero"
    S[bytes([0xFF]) * 64] = "all_ff"
    S[bytes(range(64))] = "ascending_00_to_3f"
    S[bytes([0xA5]) * 64] = "a5_repeated"
    for v in range(1, 256):
        S[bytes([v]) * 64] = f"uniform_byte_{v:02x}"
    for pos in range(64):
        for v in range(1, 256):
            b = bytearray(64)
            b[pos] = v
            S[bytes(b)] = f"single_byte_pos{pos}_val{v:02x}"
    for wi in range(16):
        for v in (1, 0x80000000, 0xFFFFFFFF):
            b = bytearray(64)
            b[4 * wi:4 * wi + 4] = v.to_bytes(4, "little")
            S[bytes(b)] = f"single_word{wi}_val{v:08x}"
    return S


def main():
    t0 = time.time()
    S = build_structured()
    keys = list(S.keys())
    ks = set(keys)
    results = {}
    for rounds in (1, 2, 4, 6, 20):
        for name, fn in (("C20c", lambda x, r=rounds: m.c20c_rounds(x, r)),
                         ("P_T", lambda x, r=rounds: m.p_t_rounds(x, r))):
            t1 = time.time()
            outs = {}
            fixed = []
            for x in keys:
                y = fn(x)
                outs[x] = y
                if y == x:
                    fixed.append({"input_hex": x.hex(), "label": S[x]})
            two = []
            seen = set()
            for x, y in outs.items():
                if y != x and y in ks and outs[y] == x and (x, y) not in seen:
                    two.append({"x_hex": x.hex(), "y_hex": y.hex(), "x_label": S[x], "y_label": S[y]})
                    seen.add((x, y))
                    seen.add((y, x))
            results.setdefault(f"r={rounds}", {})[name] = {
                "inputs_checked": len(keys),
                "fixed_points_found": len(fixed),
                "fixed_point_witnesses": fixed[:5],
                "2_cycles_with_both_points_in_S": len(two),
                "two_cycle_witnesses": two[:5],
                "elapsed_seconds": round(time.time() - t1, 3),
            }
        print(f"enumeration r={rounds} done at {time.time()-t0:.1f}s", flush=True)

    # short-cycle iteration for P_T^r from a few seeds
    seeds = {
        "zero": bytes(64),
        "all_ff": bytes([0xFF]) * 64,
        "ascending": bytes(range(64)),
        "single_byte_pos0_val01": bytes([1]) + bytes(63),
        "single_word0_val1": (1).to_bytes(4, "little") + bytes(60),
    }
    cycles = {}
    for rounds in (1, 2, 4, 6, 20):
        cap = 1000 if rounds == 20 else 2000
        fn = lambda x, r=rounds: m.p_t_rounds(x, r)
        for sname, x0 in seeds.items():
            x = x0
            hit = None
            for t in range(1, cap + 1):
                x = fn(x)
                if x == x0:
                    hit = {"cycle_length": t, "preperiod": 0}
                    break
            cycles.setdefault(f"r={rounds}", {})[sname] = hit if hit else {"cycle_length": None, "cap": cap, "note": "no return to seed within cap"}
        print(f"cycle iteration r={rounds} done at {time.time()-t0:.1f}s", flush=True)

    res = {
        "script": os.path.basename(__file__),
        "solver_used": False,
        "structured_input_set": {
            "size": len(keys),
            "components": ["zero, all_ff, ascending, a5", "uniform byte 0x01..0xff", "all single-nonzero-byte positions/values (64*255)", "single-nonzero-word values {1,0x80000000,0xffffffff} at 16 word positions"],
            "warning": "not exhaustive over 512-bit inputs; absence of a fixed point here proves nothing for unrestricted P_T",
        },
        "fixed_points_and_two_cycles": results,
        "short_cycle_iteration_P_T": {
            "seeds": list(seeds.keys()),
            "warning": "iteration is deterministic but from 5 seeds only; cap is far below expected random-permutation cycle length (~2^255); 'no return' is not evidence of absence",
            "results": cycles,
        },
        "elapsed_seconds": round(time.time() - t0, 3),
    }
    print(json.dumps(res, indent=2, ensure_ascii=False))
    with open(os.path.join(HERE, "ex04_fixedpoints_cycles_result.json"), "w", encoding="utf-8", newline="\n") as f:
        json.dump(res, f, indent=2, ensure_ascii=False)


if __name__ == "__main__":
    main()
