#!/usr/bin/env python3
"""G3 referee: replay the authors' saved SMT2 instances and the SAT witness.

- parses review/g3/automated/diff_r1_W12_unsat.smt2 and diff_r1_W13_sat.smt2
  with z3 and checks them independently of ex02_differential.py;
- replays diff_r2_W1_retry_unsat.smt2 (timeout 200 s, reported 63 s at author);
- validates the SAT witness from ex05 with the referee's own C20 (r=1) code.

Writes referee_z3_result.json next to this script.
"""
from __future__ import annotations

import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
AUTO = os.path.join(HERE, "..", "automated")
sys.path.insert(0, os.path.join(HERE, "..", "_pydeps"))
import z3  # noqa: E402
import referee_verify as rv  # noqa: E402

DELTA_WORD = 0x80000000
DELTA_BYTES = (0).to_bytes(4, "little")[:3] + b"\x80"


def f_col_layer(x: bytes) -> bytes:
    import struct
    w = list(struct.unpack("<16I", x))
    for a, b, c, d in rv.COL:
        w[a], w[b], w[c], w[d] = rv.qr(w[a], w[b], w[c], w[d])
    return struct.pack("<16I", *w)


def replay(name: str, timeout_ms: int | None = None):
    path = os.path.join(AUTO, name)
    t0 = time.time()
    # z3.parse_smt2_file fails on this non-ASCII workspace path (file access
    # error in the C API), so read the text in Python and parse it as a string.
    text = open(path, encoding="utf-8").read()
    if "(check-sat)" in text:
        text = text.replace("(check-sat)", "")
    assertions = z3.parse_smt2_string(text)
    s = z3.Solver()
    if timeout_ms is not None:
        s.set(timeout=timeout_ms)
    s.add(assertions)
    res = s.check()
    dt = round(time.time() - t0, 3)
    verdict = "SAT" if res == z3.sat else ("UNSAT" if res == z3.unsat else "UNKNOWN")
    out = {"file": name, "verdict": verdict, "elapsed_seconds": dt, "timeout_ms": timeout_ms}
    if res == z3.sat:
        m = s.model()
        words = []
        for i in range(16):
            v = m.eval(z3.BitVec(f"x{i}", 32), model_completion=True)
            words.append(v.as_long())
        x = b"".join(w.to_bytes(4, "little") for w in words)
        dx = b"".join((w ^ (DELTA_WORD if i == 0 else 0)).to_bytes(4, "little") for i, w in enumerate(words))
        y = f_col_layer(x)
        y2 = f_col_layer(dx)
        diff = bytes(a ^ b for a, b in zip(y, y2))
        out["model_x_hex"] = x.hex()
        out["model_diff_hex"] = diff.hex()
        out["model_diff_bit_weight_referee"] = sum(bin(b).count("1") for b in diff)
        out["model_diff_word_weight"] = sum(1 for b in diff if b)
    return out


def main():
    out = {"z3_version": z3.get_version_string()}
    t0 = time.time()

    # 1. r=1 W<=12 UNSAT (fast at author)
    out["r1_W12"] = replay("diff_r1_W12_unsat.smt2", timeout_ms=120000)
    # 2. r=1 W<=13 SAT, and validate the model with the referee's own code
    out["r1_W13"] = replay("diff_r1_W13_sat.smt2", timeout_ms=120000)
    # 3. reported r=2 W<=1 UNSAT retry
    out["r2_W1"] = replay("diff_r2_W1_retry_unsat.smt2", timeout_ms=200000)

    # 4. validate the ex05 witness independently
    w = bytes.fromhex("b882c59f00000000000000000000000008800333000000000000000000000000188181200000000000000000000000003af08624000000000000000000000000")
    dw = bytes.fromhex("00000080000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000")
    y = f_col_layer(w)
    y2 = f_col_layer(bytes(a ^ b for a, b in zip(w, dw)))
    out["ex05_witness"] = {
        "input_hex": w.hex(),
        "diff_input_hex": dw.hex(),
        "delta_matches_word0_bit31": dw == bytes(3) + b"\x80" + bytes(60),
        "output_xor_hex": bytes(a ^ b for a, b in zip(y, y2)).hex(),
        "output_hamming_weight": sum(bin(b).count("1") for b in bytes(a ^ b for a, b in zip(y, y2))),
    }
    out["total_elapsed_seconds"] = round(time.time() - t0, 2)
    p = os.path.join(HERE, "referee_z3_result.json")
    with open(p, "w", encoding="utf-8", newline="\n") as f:
        json.dump(out, f, indent=2, ensure_ascii=False)
    print(json.dumps(out, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
