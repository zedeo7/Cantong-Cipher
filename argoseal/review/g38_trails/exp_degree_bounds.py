#!/usr/bin/env python3
"""G3.8 E1: sound algebraic-degree upper-bound propagation through C20 / P_T.

Model.  For every of the 512 state bits keep an integer d meaning: every
monomial of the ANF of that bit (as a Boolean polynomial in the 512 input
bits) has degree <= d.  Initially d=1 for all input bits (constants would be 0).
Rules (all sound upper bounds):
  XOR / rotate / any GF(2)-linear map: max over the contributing bits;
  z = x + y (mod 2^32), bit i of z = x_i ^ y_i ^ carry_i,
      carry_0 = 0,
      carry_{i+1} = x_i y_i ^ x_i carry_i ^ y_i carry_i  (majority of 3 bits),
      so d(z_i) <= max(d(x_i), d(y_i), d(carry_i)) and
         d(carry_{i+1}) <= max(d(x_i)+d(y_i), d(x_i)+d(carry_i),
                               d(y_i)+d(carry_i)).
Products add degrees, sums take the maximum.  All bounds are capped at 512
(there are only 512 input variables).
Composition: for Boolean polynomials deg(f o g) <= deg(f)*deg(g).  Lambda is
GF(2)-linear (degree 1) and C20c = (XOR RC1) o C20 o (XOR RC0) has the same
degree as C20, so deg(P_T) <= min(512, D_20^2) where D_20 is the below bound.

Output: review/g38_trails/degree_bounds.json.  This is a *sound upper bound*
computation, not a search and not a distinguisher; its negative value is
that the bound saturates and therefore gives no integral/cube distinguisher
beyond the recorded rounds.
"""
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
CAP = 512


def rot_bits(d, n):
    # rotating the word left by n maps input bit position i -> (i+n) mod 32
    out = [0] * 32
    for i in range(32):
        out[(i + n) % 32] = d[i]
    return out


def xor_bits(a, b):
    return [max(x, y) for x, y in zip(a, b)]


def add_bits(x, y):
    out = [0] * 32
    c = 0
    for i in range(32):
        out[i] = min(CAP, max(x[i], y[i], c))
        c = min(CAP, max(x[i] + y[i], x[i] + c, y[i] + c))
    return out


def qr_deg(a, b, c, d):
    a = add_bits(a, b)
    d = rot_bits(xor_bits(d, a), 16)
    c = add_bits(c, d)
    b = rot_bits(xor_bits(b, c), 12)
    a = add_bits(a, b)
    d = rot_bits(xor_bits(d, a), 8)
    c = add_bits(c, d)
    b = rot_bits(xor_bits(b, c), 7)
    return a, b, c, d


def toy_check():
    """w=4, one column (16 input bits): exact ANF degree vs the same bound.

    The 32-bit QR rotations reduced mod 4 are (16,12,8,7) -> (0,0,0,3).
    """
    import numpy as np

    W = 4
    M = 0xF

    def addw(a, b):
        return (a + b) & M

    def rotw(x, n):
        n %= W
        if n == 0:
            return x
        return ((x << n) | (x >> (W - n))) & M

    def qrw(a, b, c, d):
        a = addw(a, b); d = rotw(d ^ a, 16)
        c = addw(c, d); b = rotw(b ^ c, 12)
        a = addw(a, b); d = rotw(d ^ a, 8)
        c = addw(c, d); b = rotw(b ^ c, 7)
        return a, b, c, d

    def rotb(x, n):
        return [x[(i - n) % W] for i in range(W)]

    def xorb(x, y):
        return [max(u, v) for u, v in zip(x, y)]

    def addb(x, y):
        res = [0] * W
        cy = 0
        for i in range(W):
            res[i] = max(x[i], y[i], cy)
            cy = min(16, max(x[i] + y[i], x[i] + cy, y[i] + cy))
        return res

    idx = np.arange(1 << 16, dtype=np.uint32)
    w = [((idx >> (4 * i)) & M).astype(np.uint8).copy() for i in range(4)]
    degs = np.array([bin(k).count("1") for k in range(1 << 16)], dtype=np.uint8)
    wb = [[1] * W for _ in range(4)]
    rows = []
    for it in range(1, 4):
        w = list(qrw(*w))
        exact = []
        for word in w:
            for bit in range(W):
                f = ((word >> bit) & 1).astype(np.uint8).copy()
                for i in range(16):
                    step = 1 << i
                    g = f.reshape(-1, 2, step)
                    g[:, 1, :] ^= g[:, 0, :]
                    f = g.reshape(-1)
                exact.append(int(degs[f.astype(bool)].max()) if f.any() else 0)
        a, b, c, d = wb
        a = addb(a, b); d = rotb(xorb(d, a), 16)
        c = addb(c, d); b = rotb(xorb(b, c), 12)
        a = addb(a, b); d = rotb(xorb(d, a), 8)
        c = addb(c, d); b = rotb(xorb(b, c), 7)
        wb = [a, b, c, d]
        bound = [v for word in wb for v in word]
        rows.append({"qr_iterations": it, "max_exact_ANF_degree": max(exact),
                     "max_upper_bound": max(bound),
                     "pointwise_exact_le_bound": bool(all(e <= bnd for e, bnd in zip(exact, bound))),
                     "exact_degrees": exact, "bounds": bound})
    return rows


def main():
    # one word: all 32 bits start degree 1; all 16 words symmetric
    w = [[1] * 32 for _ in range(16)]
    rows = []
    for rnd in range(1, 21):
        # column round
        for i in range(4):
            w[i], w[i + 4], w[i + 8], w[i + 12] = qr_deg(w[i], w[i + 4], w[i + 8], w[i + 12])
        # diagonal round
        for i in range(4):
            a, b, c, d = i, 4 + ((i + 1) & 3), 8 + ((i + 2) & 3), 12 + ((i + 3) & 3)
            w[a], w[b], w[c], w[d] = qr_deg(w[a], w[b], w[c], w[d])
        mx = max(max(x) for x in w)
        rows.append({"round": rnd, "max_bit_degree_upper_bound": mx,
                     "min_bit_degree_upper_bound": min(min(x) for x in w),
                     "nonzero_bits_hitting_cap": sum(1 for x in w for v in x if v >= CAP)})
    D = rows[-1]["max_bit_degree_upper_bound"]
    comp = min(CAP, D * D)
    out = {
        "schema": "g38-degree-bounds-v1",
        "claim_type": "sound upper bound (proof by induction on the circuit; not solver-certified, no external certificate)",
        "object": "C20 (20-round raw ChaCha permutation), and P_T = C20c o Lambda o C20c",
        "rules": ["XOR/rotate/linear: max", "addition carry majority recurrence, products add degrees",
                  "deg(f o g) <= deg(f)*deg(g)", "cap at 512 variables"],
        "c20_rounds": rows,
        "C20_degree_upper_bound_at_20": D,
        "P_T_degree_upper_bound_via_composition": comp,
        "saturation_round_for_C20": next((r["round"] for r in rows if r["max_bit_degree_upper_bound"] >= CAP), None),
        "conclusion": ("The bound reaches 512 at round %s; from then on it is the trivial bound. "
                       "For 20 rounds it yields no cube/integral distinguisher (a balanced cube "
                       "is guaranteed only for dimension > degree). P_T composition is also trivial." %
                       next((r["round"] for r in rows if r["max_bit_degree_upper_bound"] >= CAP), None)),
        "toy_w4_validation": toy_check(),
        "limitations": ["upper bound, actual degree may be lower;",
                        "no division-property / monomial-prediction refinement was run;",
                        "constants XORed into words do not change degree bounds."],
    }
    path = os.path.join(HERE, "degree_bounds.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=1)
    print(json.dumps(out["c20_rounds"], indent=1))
    print("P_T composition bound:", comp, "| saturation round:", out["saturation_round_for_C20"])


if __name__ == "__main__":
    main()
