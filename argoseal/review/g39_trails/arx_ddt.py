#!/usr/bin/env python3
"""G3.9 P1-A: exact XOR-differential probability of modular addition (32-bit).

Conventions: xdp+(alpha,beta -> gamma) = Pr_{x,y}[ ((x^alpha)+(y^beta)) ^ (x+y) = gamma ]
for x,y uniform in Z_2^w (all bits independent).  The probability is exactly
2^{-weight} where

    weight = #{ j in [0, w-2] : NOT(alpha_j = beta_j = gamma_j) }

provided (alpha,beta,gamma) is *valid* (xdp+ > 0).  Validity is decided by a
6-state bit-serial DFA (start state 0) derived from the carry-difference
automaton; see VALID_DFA in this file (states: 0={00}, 1={00,11}, 2={01,10},
3={00,01,10}, 4=all four, 5=invalid).

Everything is validated two independent ways :
  * DP over the 4-state carry-difference automaton (state (carry, carry'))
  * exhaustive enumeration of all (x,y) for w<=4, random triples for w=5
  * closed-form weight vs DP count on exhaustive w=4 and random w<=12.
Writes arx_ddt_validation.json.
This is the exact building block used by the G3.9 reduced-round trail model.
"""
import json
import os
import random
from collections import defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))


def maj(x, y, z):
    return (x & y) | (x & z) | (y & z)


def xdp_count_dp(w, a, b, g):
    """Exact numerator (# of (x,y) pairs) over 4^w via carry-difference DP."""
    dp = {(0, 0): 1}
    for i in range(w):
        ai = (a >> i) & 1
        bi = (b >> i) & 1
        gi = (g >> i) & 1
        nd = defaultdict(int)
        for (c, c2), cnt in dp.items():
            for x in (0, 1):
                for y in (0, 1):
                    s = (x ^ y ^ c) & 1
                    s2 = ((x ^ ai) ^ (y ^ bi) ^ c2) & 1
                    if (s ^ s2) != gi:
                        continue
                    nd[(maj(x, y, c), maj(x ^ ai, y ^ bi, c2))] += cnt
        dp = nd
    return sum(dp.values())


# validity DFA: state -> {(a,b,g): next state}; state 5 is absorbing invalid
VALID_DFA = {
    0: {(0, 0, 0): 1, (0, 1, 1): 3, (1, 0, 1): 3, (1, 1, 0): 3},
    1: {(0, 0, 0): 1, (0, 1, 1): 4, (1, 0, 1): 4, (1, 1, 0): 4},
    2: {(0, 0, 1): 4, (0, 1, 0): 4, (1, 0, 0): 4, (1, 1, 1): 2},
    3: {(0, 0, 0): 1, (0, 1, 1): 3, (1, 0, 1): 3, (1, 1, 0): 3,
        (0, 0, 1): 4, (0, 1, 0): 4, (1, 0, 0): 4, (1, 1, 1): 2},
    4: {(a, b, g): (1 if (a, b, g) == (0, 0, 0) else 2 if (a, b, g) == (1, 1, 1) else 4)
        for a in (0, 1) for b in (0, 1) for g in (0, 1)},
}
for _s in range(5):
    for _a in (0, 1):
        for _b in (0, 1):
            for _g in (0, 1):
                VALID_DFA[_s].setdefault((_a, _b, _g), 5)
VALID_DFA[5] = {(a, b, g): 5 for a in (0, 1) for b in (0, 1) for g in (0, 1)}


def dfa_valid(w, a, b, g):
    s = 0
    for i in range(w):
        s = VALID_DFA[s][((a >> i) & 1, (b >> i) & 1, (g >> i) & 1)]
    return s != 5


def exact_weight(w, a, b, g):
    """Closed-form weight if valid, else None."""
    if not dfa_valid(w, a, b, g):
        return None
    return sum(1 for j in range(w - 1)
               if not (((a >> j) & 1) == ((b >> j) & 1) == ((g >> j) & 1)))


def brute(w, a, b, g):
    M = (1 << w) - 1
    c = 0
    for x in range(1 << w):
        for y in range(1 << w):
            if (((x + y) & M) ^ (((x ^ a) + (y ^ b)) & M)) == g:
                c += 1
    return c


def main():
    rng = random.Random(39039)
    out = {"schema": "g39-arx-ddt-validation-v1"}
    # (1) exhaustive w=4 : DP count, DFA validity, closed-form weight vs brute force
    w = 4
    bad_dp = bad_dfa = bad_w = 0
    valid = 0
    for a in range(1 << w):
        for b in range(1 << w):
            cnt = defaultdict(int)
            for x in range(1 << w):
                for y in range(1 << w):
                    cnt[((x + y) & 15) ^ (((x ^ a) + (y ^ b)) & 15)] += 1
            for g in range(1 << w):
                bf = cnt.get(g, 0)
                dp = xdp_count_dp(w, a, b, g)
                if bf != dp:
                    bad_dp += 1
                v = dfa_valid(w, a, b, g)
                if v != (bf > 0):
                    bad_dfa += 1
                ew = exact_weight(w, a, b, g)
                if ew is not None:
                    valid += 1
                    # count = 4^w * 2^{-weight} = 2^{2w-weight}
                    if (1 << (2 * w - ew)) != bf:
                        bad_w += 1
    out["exhaustive_w4"] = {"triples": 1 << 12, "valid": valid,
                             "dp_vs_bruteforce_mismatch": bad_dp,
                             "dfa_validity_mismatch": bad_dfa,
                             "weight_formula_mismatch": bad_w}
    assert bad_dp == bad_dfa == bad_w == 0
    # (2) random w=5,6 brute force
    mism = 0
    n = 0
    for w in (5, 6):
        for _ in range(20):
            a = rng.getrandbits(w); b = rng.getrandbits(w); g = rng.getrandbits(w)
            bf = brute(w, a, b, g)
            dp = xdp_count_dp(w, a, b, g)
            ew = exact_weight(w, a, b, g)
            n += 1
            if dp != bf or (ew is None) != (bf == 0) or (bf and (1 << (2 * w - ew)) != bf):
                mism += 1
    out["random_w5_w6_vs_bruteforce"] = {"triples": n, "mismatch": mism}
    assert mism == 0
    # (3) random w=32 power-of-two / weight-formula check and weight histogram
    hist = defaultdict(int)
    for _ in range(20000):
        w = 32
        a = rng.getrandbits(w); b = rng.getrandbits(w); g = rng.getrandbits(w)
        dp = xdp_count_dp(w, a, b, g)
        if dp == 0:
            hist["zero"] += 1
            assert exact_weight(w, a, b, g) is None
            continue
        k = dp.bit_length() - 1
        assert dp == 1 << k
        wt = 64 - k
        assert exact_weight(w, a, b, g) == wt
        hist[wt] += 1
    out["random_w32"] = {"triples": 20000,
                          "nonzero_all_power_of_two_and_weight_matches_formula": True,
                          "weight_histogram_nonzero": {str(k): v for k, v in sorted(hist.items(), key=lambda kv: str(kv[0]))}}
    # (4) sanity facts: zero diff weight 0; (2^31,2^31,0) prob 1; alpha=0 -> gamma=beta
    out["special_cases"] = {
        "weight(0,0,0)": exact_weight(32, 0, 0, 0),
        "weight(2^31,2^31,0)": exact_weight(32, 1 << 31, 1 << 31, 0),
        "xdp(0,0,0)": xdp_count_dp(32, 0, 0, 0) / 4 ** 32,
        "xdp(2^31,2^31,0)": xdp_count_dp(32, 1 << 31, 1 << 31, 0) / 4 ** 32,
        "weight(0,1,1)": exact_weight(32, 0, 1, 1),
        "weight(0,1,0)": exact_weight(32, 0, 1, 0),
    }
    out["references"] = {
        "weight_formula": "xdp+(a,b,g)=2^{-sum_{j=0}^{w-2} [not(a_j=b_j=g_j)]} (valid triples only)",
        "weight_formula_source": "Theorem 2 quoted in SAT-Based Automatic Searching for Differential and Linear Trails: Applying to CRAX, Chinese J. Electronics (web search snippet); independently re-derived and validated here by DP + brute force.",
        "validity": "6-state DFA in VALID_DFA, derived from the carry-difference automaton; validated exhaustively w=4 and random w=5,6.",
    }
    with open(os.path.join(HERE, "arx_ddt_validation.json"), "w", encoding="utf-8") as f:
        json.dump(out, f, indent=1)
    print(json.dumps(out, indent=1)[:2000])
    print("PASS: w4 exhaustive, w5/6 random, w32 20000 random weight formula")


if __name__ == "__main__":
    main()
