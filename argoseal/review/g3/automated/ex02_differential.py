#!/usr/bin/env python3
"""G3 automated analysis 02: Z3 bit-vector XOR-differential feasibility search.

What is modelled
----------------
For r "single rounds" (r=1 is the 4-QR column layer; r=2 is one full ChaCha
double round) we build the exact 512-bit ARX circuit f_r (modular 32-bit
additions, XORs, rotations) twice: x and x xor Delta, where Delta is a FIXED
single-bit input difference (word 0, bit 31; all other words zero).  The output
XOR difference is f_r(x) xor f_r(x xor Delta).  For a bound W we ask Z3:

    SAT?   exists x :  HammingWeight(f_r(x) xor f_r(x xor Delta)) <= W

SAT gives an explicit input pair (x, x xor Delta) and an upper bound on the
minimum output weight for this fixed Delta.  UNSAT proves that NO input pair
with this fixed input difference has output weight <= W.  unknown is reported
as unknown, not as UNSAT.

Inputs, solver, timeouts and results are all fixed below.  The search is only
for a fixed single-bit input difference and only for reduced r; nothing here is
a statement about full 20-round C20/C20c/P_T.  A full-round result would not
follow from these reduced-round results either way.

z3 is an analysis-only dependency (review/g3/_pydeps, z3 5.5.0).
"""
from __future__ import annotations

import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "_pydeps"))
import t64_model as m  # noqa: E402
import z3  # noqa: E402

INWORD, INBIT = 0, 31
DELTA = 1 << INBIT


def zqr(w, a, b, c, d):
    A = w[a] + w[b]
    D = z3.RotateLeft(w[d] ^ A, 16)
    C = w[c] + D
    B = z3.RotateLeft(w[b] ^ C, 12)
    A = A + B
    D = z3.RotateLeft(D ^ A, 8)
    C = C + D
    B = z3.RotateLeft(B ^ C, 7)
    w[a] = A
    w[b] = B
    w[c] = C
    w[d] = D


def zrounds(w, rounds):
    for i in range(rounds):
        for a, b, c, d in (m.COL_QR if i % 2 == 0 else m.DIAG_QR):
            zqr(w, a, b, c, d)


def weight(vals):
    bits = []
    for v in vals:
        bits += [z3.Extract(i, i, v) == 1 for i in range(32)]
    return z3.Sum([z3.If(b, 1, 0) for b in bits])


def build(rounds):
    x = [z3.BitVec(f"x{i}", 32) for i in range(16)]
    d = [z3.BitVecVal(0, 32) for _ in range(16)]
    d[INWORD] = z3.BitVecVal(DELTA, 32)
    w1 = list(x)
    w2 = [x[i] ^ d[i] for i in range(16)]
    zrounds(w1, rounds)
    zrounds(w2, rounds)
    od = [w1[i] ^ w2[i] for i in range(16)]
    return x, od


def stats_dict(s):
    st = s.statistics()
    keys = ["max_memory", "memory", "num allocs", "num clauses", "mk clause", "conflicts",
            "decisions", "propagations", "restarts", "time"]
    out = {}
    for k in keys:
        try:
            out[k] = st.get_key_value(k)
        except Exception:
            pass
    return out


def hex_model(model, exprs, complete=False):
    vals = []
    for e in exprs:
        try:
            v = model.eval(e, model_completion=complete)
            vals.append(hex(v.as_long()))
        except Exception:
            vals.append(None)
    return vals


def main():
    outdir = HERE
    timeout_plan = {
        # r -> list of (W, timeout_ms)
        1: [(1, 60000), (2, 60000), (4, 60000), (8, 60000)] + [(W, 60000) for W in range(9, 17)],
        2: [(1, 60000), (2, 20000), (4, 20000), (8, 20000)],
        4: [(1, 20000)],
        6: [(1, 20000)],
    }
    results = []
    t_all = time.time()
    for rounds, plan in timeout_plan.items():
        x, od = build(rounds)
        s = z3.Solver()
        s.set("random_seed", 0)
        wgt = weight(od)
        stop = False
        for W, timeout_ms in plan:
            if stop:
                break
            s.set(timeout=timeout_ms)
            s.push()
            s.add(wgt <= W)
            t0 = time.time()
            res = s.check()
            dt = round(time.time() - t0, 3)
            verdict = "SAT" if res == z3.sat else ("UNSAT" if res == z3.unsat else "UNKNOWN")
            entry = {
                "rounds": rounds, "input_delta_word": INWORD, "input_delta_bit": INBIT,
                "input_delta_hex": "0x%08x" % DELTA, "other_input_delta_words": "zero",
                "output_hamming_bound_W": W, "timeout_ms": timeout_ms,
                "result": verdict, "elapsed_seconds": dt,
                "solver": "z3 " + z3.get_version_string(),
            }
            if res == z3.sat:
                mod = s.model()
                entry["model_output_xor_words"] = hex_model(mod, od)
                entry["model_input_x"] = hex_model(mod, x, complete=True)
                entry["model_output_xor_weight"] = sum(bin(int(v, 16)).count("1") for v in entry["model_output_xor_words"])
                smt = s.to_smt2()
                p = os.path.join(outdir, f"diff_r{rounds}_W{W}_sat.smt2")
                with open(p, "w", encoding="utf-8", newline="\n") as f:
                    f.write(smt)
                entry["smt2_file"] = os.path.basename(p)
                entry["solver_statistics"] = stats_dict(s)
            elif res == z3.unsat:
                p = os.path.join(outdir, f"diff_r{rounds}_W{W}_unsat.smt2")
                with open(p, "w", encoding="utf-8", newline="\n") as f:
                    f.write(s.to_smt2())
                entry["smt2_file"] = os.path.basename(p)
                entry["solver_statistics"] = stats_dict(s)
            else:
                entry["solver_statistics"] = stats_dict(s)
            s.pop()
            entry["z3_variables"] = 16  # x0..x15 BitVec(32); Delta is a constant
            entry["z3_variable_bits"] = 512
            entry["z3_assertions_in_this_push"] = 1
            entry["circuit"] = {"word_bits": 32, "qr_per_state": 4 * rounds, "additions_total": 32 * rounds,
                                "rotations_total": 32 * rounds, "xor_ops_total": 32 * rounds}
            results.append(entry)
            print(f"[r={rounds} W<={W} t<= {timeout_ms}ms] {verdict} in {dt}s", flush=True)
            if res == z3.sat:
                stop = True  # ascending W: first SAT is the exact minimum for this Delta
            elif res == z3.unknown and rounds >= 2 and W >= 2:
                # do not burn the whole budget on a broader unknown at higher W
                if W >= 4:
                    stop = True
    summary = {
        "script": os.path.basename(__file__),
        "solver": "z3 " + z3.get_version_string(),
        "python": sys.version.split()[0],
        "input_model": {
            "description": "R_r = first r single rounds of C20 (r=1: 4 column QRs; r=2: one double round = 8 QRs).",
            "false": "R_20 is C20. P_T and C20c are NOT modelled in this script.",
            "fixed_input_xor_difference": f"word[{INWORD}] = 0x{DELTA:08x}, all other 15 words = 0",
            "output_difference": "f_r(x) xor f_r(x xor Delta), Hamming weight over 512 bits",
        },
        "results": results,
        "exact_minimum_for_fixed_delta_by_r": {
            "r1": "see first SAT in ascending sequence after the last UNSAT bound (if no UNKNOWN intervenes)",
            "r2": "if W=1 UNSAT and all larger tested are UNKNOWN, only the lower bound 'output weight >= 2' is proven",
        },
        "total_elapsed_seconds": round(time.time() - t_all, 3),
        "limits": [
            "Fixed single-bit input difference only; no search over other input differences.",
            "Reduced rounds only (r<=6 attempted); no 20-round result and no extrapolation.",
            "SAT = existence of one input pair (characteristic at the start/end), not a probability bound or trail probability.",
            "UNSAT = no such input pair exists for the fixed Delta and the stated weight bound only.",
            "UNKNOWN = solver timeout, not a proof.",
            "Bit-vector model is over the raw C20 round circuit (no RC masks needed: fixed-input XOR difference through C20 is unaffected by public input/output XOR masks).",
        ],
    }
    print(json.dumps(summary, indent=2, ensure_ascii=False))
    with open(os.path.join(outdir, "ex02_differential_result.json"), "w", encoding="utf-8", newline="\n") as f:
        json.dump(summary, f, indent=2, ensure_ascii=False)


if __name__ == "__main__":
    main()
