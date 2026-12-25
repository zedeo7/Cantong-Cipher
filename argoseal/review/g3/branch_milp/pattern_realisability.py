#!/usr/bin/env python3
"""Is a byte activity pattern returned by the relaxation MILP realisable by an actual x?

Given a pattern a[0..3] (64 bits each) we ask for x in GF(2)^512 such that
layer l bits = A_l x (A_0=I, A_1=mode0, A_2=mode1 mode0, A_3=Lambda) have
*exactly* the prescribed supports.  The zero conditions are homogeneous GF(2)
linear equations, so their solution set is a nullspace N; the prescribed
one-conditions (an active byte's 8 bits are not all zero) are then checked by
enumerating N (if small) or sampled.  A GF(2) nullspace is computed with a
pure-Python bitmask Gaussian elimination (independent of the MILP solver).
"""
import json, os, sys, itertools

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(ROOT, "review", "g3", "_pydeps"))
import numpy as np
import b_bit_milp as B


def stage_matrices():
    """A[l]: 512x512 bit matrix mapping x bits to layer l bits (l=0..3)."""
    mats = [np.eye(512, dtype=np.int8)]
    cur = np.eye(512, dtype=np.int8)
    for l in range(1, 4):
        M = np.zeros((512, 512), dtype=np.int8)
        # apply stage l to each unit vector
        for i in range(512):
            x = [0] * 64
            x[i // 8] = 1 << (i % 8)
            from b_byte_milp import mode_apply, sigma_apply
            s = x
            # rebuild from scratch for clarity: apply modes 0..l-1
            for md in range(l):
                s = mode_apply(s, md)
            if l == 3:
                s = sigma_apply(s)
            bits = B.bits_from_bytes(s)
            for j in range(512):
                if bits[j]:
                    M[j, i] = 1
        mats.append(M)
    return mats


def gf2_nullspace(rows, n=512):
    """rows: list of int bitmasks (bit i = coefficient of x_i). Return basis list of ints."""
    pivots = {}  # col -> row mask (with that col as leading highest/lowest)
    for r in rows:
        while r:
            c = r.bit_length() - 1
            if c in pivots:
                r ^= pivots[c]
            else:
                pivots[c] = r
                break
    # back-substitute: reduce each pivot row so that its other pivot columns vanish
    pivcols = sorted(pivots, reverse=True)
    for c in pivcols:
        r = pivots[c]
        for d in pivcols:
            if d != c and ((r >> d) & 1):
                r ^= pivots[d]
        pivots[c] = r
    free = [i for i in range(n) if i not in pivots]
    basis = []
    for f in free:
        v = 1 << f
        for c, r in pivots.items():
            if (r >> f) & 1:
                v |= 1 << c
        basis.append(v)
    return basis


def check_pattern(pattern_bits, mats, max_enum=1 << 22):
    a = [[int(c) for c in row] for row in pattern_bits]
    rows = []
    for l in range(4):
        A = mats[l]
        for i in range(64):
            if a[l][i] == 0:
                for b in range(8):
                    j = 8 * i + b
                    mask = 0
                    for k in range(512):
                        if A[j, k]:
                            mask |= 1 << k
                    rows.append(mask)
    basis = gf2_nullspace(rows, 512)
    d = len(basis)
    res = {"pattern_layer_weights": [sum(r) for r in a], "nullspace_dim": d,
           "nullspace_basis_hex": [hex(v) for v in basis[:20]], "max_enum": max_enum}
    if d == 0:
        res["realisable"] = False
        res["reason"] = "nullspace {0}: only x=0 fits the prescribed zero positions"
        return res, None
    if d > 22:
        res["realisable"] = None
        res["reason"] = "nullspace too large for enumeration"
        return res, None
    # enumerate all nullspace vectors; test whether every active byte is nonzero
    import random
    rng = random.Random(7)
    active_bits = []
    for l in range(4):
        A = mats[l]
        for i in range(64):
            if a[l][i] == 1:
                # list of (bit index j within byte) rows as masks over x
                masks = []
                for b in range(8):
                    j = 8 * i + b
                    m = 0
                    for k in range(512):
                        if A[j, k]:
                            m |= 1 << k
                    masks.append(m)
                active_bits.append(masks)
    # Gray-code enumeration of the span (for d <= 22)
    cur = 0
    found = None
    total = 1 << d
    for t in range(total):
        if t:
            # increment gray code
            g = t ^ (t >> 1)
            # compute vector for g cheaply: recompute xor of basis
            cur = 0
            gg = g
            idx = 0
            while gg:
                if gg & 1:
                    cur ^= basis[idx]
                gg >>= 1
                idx += 1
        ok = True
        for masks in active_bits:
            for m in masks:
                if (cur & m).bit_count() & 1:
                    break
            else:
                ok = False
                break
        if ok:
            found = cur
            break
    res["enumerated"] = total
    res["realisable"] = found is not None
    if found is not None:
        xb = [(found >> i) & 1 for i in range(512)]
        bytesx = B.bytes_from_bits(xb)
        res["x_hex"] = bytes(bytesx).hex()
    return res, found


def main():
    out = {}
    mats = stage_matrices()
    for name in ("b_byte_freeopt.json",):
        p = os.path.join(HERE, name)
        if not os.path.exists(p):
            continue
        d = json.load(open(p, encoding="utf-8"))
        r, found = check_pattern(d["pattern_bits"], mats)
        out[name] = r
        # also verify the found x's actual activity equals pattern
        if found is not None:
            xb = [(found >> i) & 1 for i in range(512)]
            xs = B.bytes_from_bits(xb)
            ys = B.lambda_apply(xs)
            out[name]["actual_wt"] = [sum(1 for b in xs if b), sum(1 for b in ys if b)]
            out[name]["actual_x_hex"] = bytes(xs).hex()
            out[name]["actual_y_hex"] = bytes(ys).hex()
            out[name]["actual_bit_weights"] = [sum(bin(b).count("1") for b in xs), sum(bin(b).count("1") for b in ys)]
    print(json.dumps(out, indent=2))
    with open(os.path.join(HERE, "pattern_realisability.json"), "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2)


if __name__ == "__main__":
    main()
