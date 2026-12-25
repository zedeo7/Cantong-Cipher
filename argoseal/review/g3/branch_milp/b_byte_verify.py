#!/usr/bin/env python3
"""Independent GF(256) recomputation of the B_byte witness and of the activity relaxation.

This file re-implements GF(256) arithmetic and Lambda from SPEC section 5 (AES MDS
matrix [[2,3,1,1],[1,2,3,1],[1,1,2,3],[3,1,1,2]] over GF(2^8)/0x11B followed by
sigma(n)=(5n+17) mod 64), without importing any other analyst's code or solver.
It then 1) recomputes the byte witness, 2) checks that its activity pattern obeys
the *correct* sequential line relaxation (48 line constraints), and 3) checks the
HiGHS optimal activity pattern from b_byte_freeopt.json against the same
specification-level constraints.
"""
import json, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))


def gf_mul(a, b):
    r = 0
    for _ in range(8):
        if b & 1:
            r ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return r


def gf_inv(a):
    assert a != 0
    r = 1
    for _ in range(254):
        r = gf_mul(r, a)
    return r


M = [[2, 3, 1, 1], [1, 2, 3, 1], [1, 1, 2, 3], [3, 1, 1, 2]]


def ids(mode, line):
    if mode == 0:
        return [16 * n + 4 * (line >> 2) + (line & 3) for n in range(4)]
    if mode == 1:
        return [16 * (line >> 2) + 4 * n + (line & 3) for n in range(4)]
    return [16 * (line >> 2) + 4 * (line & 3) + n for n in range(4)]


def apply_mode(state, mode):
    out = [0] * 64
    for line in range(16):
        ii = ids(mode, line)
        v = [state[i] for i in ii]
        for r in range(4):
            acc = 0
            for c in range(4):
                acc ^= gf_mul(M[r][c], v[c])
            out[ii[r]] = acc
    return out


def sigma(state):
    out = [0] * 64
    for n in range(64):
        out[(5 * n + 17) % 64] = state[n]
    return out


def lam(state):
    s = list(state)
    for mode in range(3):
        s = apply_mode(s, mode)
    return sigma(s)


def verify_activity(layers, z):
    """Check the 48-line relaxation conditions. layers: list of 4 lists of 64 0/1."""
    bad = []
    for l in range(3):
        for q in range(16):
            ii = ids(l, q)
            s = sum(layers[l][i] for i in ii)
            t = sum(layers[l + 1][i] for i in ii)
            zz = z[l][q]
            if zz != (1 if s > 0 else 0):
                bad.append([l, q, "z!=OR(in)", s, t, zz])
            if zz == 0 and t != 0:
                bad.append([l, q, "z=0 but out nonzero", s, t, zz])
            if zz == 1 and s + t < 5:
                bad.append([l, q, "MDS s+t<5", s, t, zz])
    return {"ok": not bad, "bad": bad}


def pattern_from_state(layers):
    a = [[1 if b else 0 for b in L] for L in layers]
    z = []
    for l in range(3):
        z.append([1 if any(a[l][i] for i in ids(l, q)) else 0 for q in range(16)])
    return a, z


def main():
    out = {}
    x = list(bytes.fromhex("0e090d0b" + "00" * 60))
    L = [x]
    for mode in range(3):
        L.append(apply_mode(L[-1], mode))
    y = sigma(L[-1])
    assert y == lam(x)
    L[3] = y  # layer 3 is after sigma
    a, z = pattern_from_state(L)
    out["witness"] = {
        "x_hex": bytes(x).hex(), "y_hex": bytes(y).hex(),
        "layer_byte_weights": [sum(1 for b in t if b) for t in L],
        "wt_byte_x": sum(1 for b in x if b), "wt_byte_y": sum(1 for b in y if b),
        "sum_byte": sum(1 for b in x if b) + sum(1 for b in y if b),
        "wt_bit_x": sum(bin(b).count("1") for b in x),
        "wt_bit_y": sum(bin(b).count("1") for b in y),
        "sum_bit": sum(bin(b).count("1") for b in x) + sum(bin(b).count("1") for b in y),
        "activity_satisfies_correct_48_line_relaxation": verify_activity(a, z),
        "layer_patterns": ["".join(map(str, row)) for row in a],
    }
    # independent control: the over-constrained G3.2 CNF (all 9 layer-mode blocks)
    # must reject the witness (sanity for the historical error).
    violations = 0
    for l in range(3):
        for mode in range(3):
            for q in range(16):
                ii = ids(mode, q)
                s = sum(a[l][i] for i in ii)
                t = sum(a[l + 1][i] for i in ii)
                if not ((s == 0 and t == 0) or (s > 0 and s + t >= 5)):
                    violations += 1
    out["witness"]["overconstrained_144_block_violations"] = violations

    # check the HiGHS optimal relaxation pattern
    p = os.path.join(HERE, "b_byte_freeopt.json")
    if os.path.exists(p):
        d = json.load(open(p, encoding="utf-8"))
        a2 = [[int(c) for c in row] for row in d["pattern_bits"]]
        z2 = [[int(c) for c in row] for row in d["z_bits"]]
        out["highs_opt_pattern"] = {
            "layer_weights": [sum(r) for r in a2],
            "objective": sum(a2[0]) + sum(a2[3]),
            "activity_satisfies_correct_48_line_relaxation": verify_activity(a2, z2),
            "is_byte_realisation_checked": False,
        }
    print(json.dumps(out, indent=2))
    with open(os.path.join(HERE, "b_byte_verify.json"), "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2)


if __name__ == "__main__":
    main()
