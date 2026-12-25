#!/usr/bin/env python3
"""Max-weight single trail search for a TOY ChaCha-like quarter round.

TOY ONLY: word width w=4 (not 32), 4-word state (not 16), the ChaCha
quarter-round rotation amounts reduced mod w (16->0, 12->0, 8->0, 7->3),
and the same quarter round iterated on the 4-word state (not the real
column/diagonal schedule).  This is a sanity check of the 'add exact
modular-addition DDT weights and do max-product DP over trails' method,
NOT a result about ChaCha, C20c or P_T.  No extrapolation is made.

For every nonzero 4-word input XOR difference we compute, over all
sequences of intermediate XOR differences, the maximum product of the
per-addition differential probabilities (the standard 'trail weight').
The answer is sum of -log2(DDT) along the best trail.  This is the maximum
single-trail probability, not the exact differential probability (which
would sum over trails).
"""
import json
import math
import os
import time


def build_ddt(w):
    N = 1 << w
    mask = N - 1
    table = {}
    for a in range(N):
        for b in range(N):
            counts = [0] * N
            for x in range(N):
                for y in range(N):
                    z = (x + y) & mask
                    zp = ((x ^ a) + (y ^ b)) & mask
                    counts[z ^ zp] += 1
            tot = N * N
            table[(a, b)] = [(g, -math.log2(c / tot))
                             for g, c in enumerate(counts) if c]
    return table


def rotl(x, r, w, mask):
    r %= w
    if r == 0:
        return x
    return ((x << r) | (x >> (w - r))) & mask


def main():
    t0 = time.time()
    w = 4
    mask = (1 << w) - 1
    ddt = build_ddt(w)
    nstates = 1 << (4 * w)

    def unpack(st):
        return (st & mask, (st >> w) & mask, (st >> (2 * w)) & mask,
                (st >> (3 * w)) & mask)

    def pack(a, b, c, d):
        return a | (b << w) | (c << (2 * w)) | (d << (3 * w))

    def step(dp, kind):
        nd = {}
        if kind == "add_ab":
            for st, cost in dp.items():
                a, b, c, d = unpack(st)
                base = pack(0, b, c, d)
                for g, wgt in ddt[(a, b)]:
                    ns = base | g
                    nc = cost + wgt
                    if nc < nd.get(ns, 1e300):
                        nd[ns] = nc
        elif kind == "xor_d_a_rot":
            for st, cost in dp.items():
                a, b, c, d = unpack(st)
                ns = pack(a, b, c, rotl(d ^ a, 16, w, mask))
                if cost < nd.get(ns, 1e300):
                    nd[ns] = cost
        elif kind == "add_cd":
            for st, cost in dp.items():
                a, b, c, d = unpack(st)
                base = pack(a, b, 0, d)
                for g, wgt in ddt[(c, d)]:
                    ns = base | (g << (2 * w))
                    nc = cost + wgt
                    if nc < nd.get(ns, 1e300):
                        nd[ns] = nc
        elif kind == "xor_b_c_rot":
            for st, cost in dp.items():
                a, b, c, d = unpack(st)
                ns = pack(a, rotl(b ^ c, 12, w, mask), c, d)
                if cost < nd.get(ns, 1e300):
                    nd[ns] = cost
        elif kind == "add_ab2":
            for st, cost in dp.items():
                a, b, c, d = unpack(st)
                base = pack(0, b, c, d)
                for g, wgt in ddt[(a, b)]:
                    ns = base | g
                    nc = cost + wgt
                    if nc < nd.get(ns, 1e300):
                        nd[ns] = nc
        elif kind == "xor_d_a_rot8":
            for st, cost in dp.items():
                a, b, c, d = unpack(st)
                ns = pack(a, b, c, rotl(d ^ a, 8, w, mask))
                if cost < nd.get(ns, 1e300):
                    nd[ns] = cost
        elif kind == "add_cd2":
            for st, cost in dp.items():
                a, b, c, d = unpack(st)
                base = pack(a, b, 0, d)
                for g, wgt in ddt[(c, d)]:
                    ns = base | (g << (2 * w))
                    nc = cost + wgt
                    if nc < nd.get(ns, 1e300):
                        nd[ns] = nc
        elif kind == "xor_b_c_rot7":
            for st, cost in dp.items():
                a, b, c, d = unpack(st)
                ns = pack(a, rotl(b ^ c, 7, w, mask), c, d)
                if cost < nd.get(ns, 1e300):
                    nd[ns] = cost
        else:
            raise ValueError(kind)
        return nd

    kinds = ["add_ab", "xor_d_a_rot", "add_cd", "xor_b_c_rot",
             "add_ab2", "xor_d_a_rot8", "add_cd2", "xor_b_c_rot7"]

    # all nonzero input differences start at cost 0
    dp = {st: 0.0 for st in range(1, nstates)}
    out = []
    for nqr in range(1, 5):
        for kind in kinds:
            dp = step(dp, kind)
        best = min((c for st, c in dp.items() if st != 0), default=None)
        witness = None
        for st, c in dp.items():
            if st != 0 and c == best:
                witness = unpack(st)
                break
        out.append({
            "num_quarter_rounds_iterated": nqr,
            "max_trail_probability_log2": -best,
            "max_trail_probability": 2.0 ** (-best),
            "witness_final_diff_a_b_c_d": witness,
            "num_states_reached": len(dp),
        })
        print(f"after {nqr} toy QR(s): best trail -log2 p = {best}", flush=True)

    res = {
        "toy": True,
        "w": w,
        "state_words": 4,
        "rotations_used_mod_w": [16 % w, 12 % w, 8 % w, 7 % w],
        "note": ("TOY: w=4, 4-word state, one repeated quarter-round; "
                 "maximum single-trail probability only; NOT ChaCha/C20c/P_T."),
        "results": out,
        "elapsed_s": round(time.time() - t0, 2),
    }
    dst = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                       "toy_chacha_trail_dp.json")
    with open(dst, "w", encoding="utf-8") as f:
        json.dump(res, f, indent=1)
    print(json.dumps(res, indent=1))


if __name__ == "__main__":
    main()
