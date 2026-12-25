#!/usr/bin/env python3
"""Sanity check: fix x to the known 32-bit witness and solve the model at K=32/K=31.

K=32 must be SAT and the extracted x/y weights must be 22+10=32.
K=31 with the same fixed x must be UNSAT.
This tests that the model + redundancies + cube encoding accept a real witness
and that the atmost-K encoding rejects its weight-32 solution at K=31.
"""
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.abspath(os.path.join(HERE, "..", "_pydeps")))
sys.path.insert(0, os.path.abspath(os.path.join(HERE, "..", "branch_independent", "_deps")))
sys.path.insert(0, os.path.abspath(os.path.join(HERE, "..", "bit_milp2")))
sys.path.insert(0, os.path.abspath(os.path.join(HERE, "..", "bit")))
for p in (os.path.join(HERE, "..", "_pydeps"), os.path.join(HERE, "..", "branch_independent", "_deps")):
    try:
        os.add_dll_directory(os.path.abspath(p))
    except Exception:
        pass
import g36_model as GM
import spec_lambda as SPEC
import bit_model as BM
import pycryptosat

XHEX = "080e00020000000000000000000000000e0a02000000000000000000000000000002080e00000000000000000000000002000e0a000000000000000000000000"
xb = list(bytes.fromhex(XHEX))
assert len(xb) == 64
y = SPEC.lam(xb)
assert BM.lam(xb) == y
print("witness weights", SPEC.bit_weight(xb), SPEC.bit_weight(y))


def run(K, limit=120.0):
    t0 = time.time()
    cube = {"w0": xb[0].bit_count(), "s": SPEC.byte_weight(xb), "t": SPEC.byte_weight(y)}
    m = GM.build(K=K, cube=cube, line6=True, byte20=True, card="cardnetwrk", tseitin=False)
    s = pycryptosat.Solver(threads=1, verbose=0)
    for x in m["xors"]:
        s.add_xor_clause(list(x), False)
    for c in m["clauses"]:
        s.add_clause(c)
    # fix x bits
    for i in range(64):
        for k in range(8):
            v = GM.var_b(0, i, k)
            s.add_clause([v if (xb[i] >> k) & 1 else -v])
    sat, sol = s.solve(time_limit=limit)
    dt = time.time() - t0
    res = {"K": K, "cube": cube, "result": "SAT" if sat else ("UNSAT" if sat is False else "UNKNOWN"),
           "s": round(dt, 3), "nvars": m["nvars"], "nclauses": len(m["clauses"]), "nxor": len(m["xors"])}
    if sat:
        # verify extracted x and y (layer0 and layer3)
        xe = []
        for i in range(64):
            v = 0
            for k in range(8):
                if sol[GM.var_b(0, i, k)]:
                    v |= 1 << k
            xe.append(v)
        ye = []
        for i in range(64):
            v = 0
            for k in range(8):
                if sol[GM.var_b(3, i, k)]:
                    v |= 1 << k
            ye.append(v)
        res.update({"x_matches_witness": xe == xb,
                    "y_layer3_matches_SPEC_layers": ye == SPEC.lam_layers(xb)[3],
                    "wt_bit_x": SPEC.bit_weight(xe), "wt_bit_y": SPEC.bit_weight(ye),
                    "sum_bit": SPEC.bit_weight(xe) + SPEC.bit_weight(ye)})
        res["pass"] = bool(res["x_matches_witness"] and res["y_layer3_matches_SPEC_layers"]
                           and res["sum_bit"] <= K)
    else:
        res["pass"] = (sat is False) if K == 31 else False
    return res


out = {"witness_x_hex": XHEX, "witness_y_hex": bytes(y).hex(), "runs": []}
for K in (32, 31):
    r = run(K)
    out["runs"].append(r)
    print(json.dumps(r), flush=True)
out["pass"] = all(r["pass"] for r in out["runs"])
with open(os.path.join(HERE, "fixed_witness_sanity.json"), "w", encoding="utf-8") as f:
    json.dump(out, f, indent=2)
print("PASS", out["pass"])
