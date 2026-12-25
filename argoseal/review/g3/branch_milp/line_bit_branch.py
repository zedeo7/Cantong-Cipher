#!/usr/bin/env python3
"""Exact bit-level branch number of one 4-byte AES MDS line.

d_line = min over nonzero v in GF(256)^4 of popcount(v)+popcount(M v).
The minimum total is K only if a vector with total K exists and no vector with
total <= K-1 exists.  A vector with total <= K-1 has popcount(v) <= K-2
(since Mv != 0), so it suffices to enumerate all inputs of bit weight
w = 1..K-2.  We enumerate all C(32,w) inputs exactly (numpy vectorised) and
verify the result by recomputing the best witness with the scalar gf_mul code
in b_byte_milp (which is independent of this file's table construction path).

If the loop stops at w=W_MAX without best<=W_MAX+1, the result is a lower
bound d_line >= W_MAX+1 plus the best witness found (upper bound).
"""
import itertools, json, os, sys, time
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import numpy as np
import b_byte_milp as B

M = B.M
# multiplication table from the scalar reference gf_mul
mul = np.zeros((256, 256), dtype=np.uint8)
for a in range(256):
    for b in range(256):
        mul[a, b] = B.gf_mul(a, b)
PC = np.array([bin(x).count("1") for x in range(256)], dtype=np.uint8)


def run(WMAX=6):
    best = 10 ** 9
    witness = None
    log = []
    t0 = time.time()
    for w in range(1, WMAX + 1):
        combos = np.array(list(itertools.combinations(range(32), w)), dtype=np.int16)
        N = combos.shape[0]
        x = np.zeros((N, 4), dtype=np.uint8)
        rows = np.arange(N)[:, None]
        x[rows, combos // 8] |= (1 << (combos % 8)).astype(np.uint8)
        y = np.zeros((N, 4), dtype=np.uint8)
        for r in range(4):
            acc = np.zeros(N, dtype=np.uint8)
            for c in range(4):
                acc ^= mul[M[r][c], x[:, c]]
            y[:, r] = acc
        tw = PC[y].sum(axis=1)
        total = tw + w
        j = int(np.argmin(total))
        m = int(total[j])
        log.append({"w": w, "enumerated": int(N), "min_total_at_w": m,
                    "overall_best": min(best, m), "elapsed_s": round(time.time() - t0, 2)})
        print(log[-1], flush=True)
        if m < best:
            best = m
            witness = ([int(v) for v in x[j]], [int(v) for v in y[j]])
        # all vectors with total < w+1 would have input weight <= w, enumerated now
        if best <= w + 1:
            return {"d_line": best, "proved": True, "max_input_weight_enumerated": w,
                    "witness_x": witness[0], "witness_Mx": witness[1], "log": log,
                    "elapsed_s": time.time() - t0}
    return {"d_line_lower_bound": best, "proved": False,
            "max_input_weight_enumerated": WMAX, "witness_x": witness[0] if witness else None,
            "witness_Mx": witness[1] if witness else None, "log": log,
            "elapsed_s": time.time() - t0}


if __name__ == "__main__":
    WMAX = int(sys.argv[1]) if len(sys.argv) > 1 else 6
    res = run(WMAX)
    # scalar independent recheck of the witness
    if res.get("witness_x"):
        xv = res["witness_x"]; yv = res["witness_Mx"]
        ycheck = [0, 0, 0, 0]
        for r in range(4):
            a = 0
            for c in range(4):
                a ^= B.gf_mul(M[r][c], xv[c])
            ycheck[r] = a
        res["witness_recheck_ok"] = ycheck == yv
        res["witness_bit_weight"] = int(sum(int(PC[v]) for v in xv) + sum(int(PC[v]) for v in yv))
    print(json.dumps({k: v for k, v in res.items() if k != "log"}, indent=2))
    with open(os.path.join(HERE, f"line_bit_branch_W{WMAX}.json"), "w", encoding="utf-8") as f:
        json.dump(res, f, indent=2)
