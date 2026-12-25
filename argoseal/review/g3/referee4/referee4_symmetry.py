# -*- coding: utf-8 -*-
"""Independent G3.4 referee check of the orbit-span theorem and certificates.

This file intentionally does not import any analyst implementation.  GF(2^8),
the 4x4x4 MDS layer, the byte permutation, C20/C20c and P_T are rebuilt from
docs/SPEC-A2.md section 5 and docs/SPEC-T1.md section 5.  The output is written
only below review/g3/referee4/.
"""
from __future__ import annotations

import hashlib
import json
import random
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
OUT = {}
T0 = time.time()


def gf_mul(a: int, b: int) -> int:
    r = 0
    for _ in range(8):
        if b & 1:
            r ^= a
        carry = a & 0x80
        a = (a << 1) & 0xFF
        if carry:
            a ^= 0x1B
        b >>= 1
    return r


M = [[2, 3, 1, 1], [1, 2, 3, 1], [1, 1, 2, 3], [3, 1, 1, 2]]
MI = [[14, 11, 13, 9], [9, 14, 11, 13], [13, 9, 14, 11], [11, 13, 9, 14]]
GF = [[gf_mul(a, b) for b in range(256)] for a in range(256)]


def mds_modes(s: list[int], mat: list[list[int]], modes: range) -> list[int]:
    # flat[16*i+4*j+k], with i,j,k in Z/4Z.  At a mode, contract that axis
    # while keeping the other two coordinates fixed, exactly as in the spec.
    cur = s
    for mode in modes:
        nxt = cur.copy()
        for i in range(4):
            for j in range(4):
                for k in range(4):
                    # The row index is the output coordinate of the
                    # contracted axis.
                    row = (i, j, k)[mode]
                    acc = 0
                    for lam in range(4):
                        if mode == 0:
                            inp = 16 * lam + 4 * j + k
                        elif mode == 1:
                            inp = 16 * i + 4 * lam + k
                        else:
                            inp = 16 * i + 4 * j + lam
                        acc ^= GF[mat[row][lam]][cur[inp]]
                    nxt[16 * i + 4 * j + k] = acc
        cur = nxt
    return cur


def lam(x: list[int]) -> list[int]:
    y = mds_modes(x, M, range(3))
    z = [0] * 64
    for n in range(64):
        z[(5 * n + 17) % 64] = y[n]
    return z


def lam_inv(y: list[int]) -> list[int]:
    x = [0] * 64
    for n in range(64):
        x[n] = y[(5 * n + 17) % 64]
    return mds_modes(x, MI, range(2, -1, -1))


MASK = 0xFFFFFFFF


def rotl(x: int, r: int) -> int:
    return ((x << r) | (x >> (32 - r))) & MASK


def rotr(x: int, r: int) -> int:
    return ((x >> r) | (x << (32 - r))) & MASK


def qr(a, b, c, d):
    a = (a + b) & MASK
    d = rotl(d ^ a, 16)
    c = (c + d) & MASK
    b = rotl(b ^ c, 12)
    a = (a + b) & MASK
    d = rotl(d ^ a, 8)
    c = (c + d) & MASK
    b = rotl(b ^ c, 7)
    return a, b, c, d


def qr_inv(a, b, c, d):
    b = rotr(b, 7) ^ c
    c = (c - d) & MASK
    d = rotr(d, 8) ^ a
    a = (a - b) & MASK
    b = rotr(b, 12) ^ c
    c = (c - d) & MASK
    d = rotr(d, 16) ^ a
    a = (a - b) & MASK
    return a, b, c, d


COL = [(0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15)]
DIA = [(0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14)]


def to_words(x: list[int]) -> list[int]:
    return [int.from_bytes(bytes(x[4 * i:4 * i + 4]), "little") for i in range(16)]


def from_words(w: list[int]) -> list[int]:
    return list(b"".join(int(v & MASK).to_bytes(4, "little") for v in w))


def c20(x: list[int]) -> list[int]:
    w = to_words(x)
    for _ in range(10):
        for a, b, c, d in COL:
            w[a], w[b], w[c], w[d] = qr(w[a], w[b], w[c], w[d])
        for a, b, c, d in DIA:
            w[a], w[b], w[c], w[d] = qr(w[a], w[b], w[c], w[d])
    return from_words(w)


def c20_inv(y: list[int]) -> list[int]:
    w = to_words(y)
    for _ in range(10):
        for a, b, c, d in DIA:
            w[a], w[b], w[c], w[d] = qr_inv(w[a], w[b], w[c], w[d])
        for a, b, c, d in COL:
            w[a], w[b], w[c], w[d] = qr_inv(w[a], w[b], w[c], w[d])
    return from_words(w)


def bxor(a: list[int], b: list[int]) -> list[int]:
    return [x ^ y for x, y in zip(a, b)]


RC = hashlib.shake_256(
    b"ARGSEAL3/tensor64-v2/perm-const/v1" + b"\x00"
).digest(128)
RC0, RC1 = list(RC[:64]), list(RC[64:])


def c20c(x: list[int]) -> list[int]:
    return bxor(c20(bxor(x, RC0)), RC1)


def c20c_inv(y: list[int]) -> list[int]:
    return bxor(c20_inv(bxor(y, RC1)), RC0)


def pt(x: list[int]) -> list[int]:
    return c20c(lam(c20c(x)))


def pt_inv(y: list[int]) -> list[int]:
    return c20c_inv(lam_inv(c20c_inv(y)))


def hx(x: list[int]) -> str:
    return bytes(x).hex()


def unhex(s: str) -> list[int]:
    return list(bytes.fromhex(s))


def rank_columns(vecs: list[int], nbits: int, high: bool = True) -> tuple[int, list[int]]:
    """Rank of columns by elimination on the bit-coordinate side.

    high=True pivots on the highest coordinate; high=False pivots on the
    lowest.  Both must return the same rank and the earliest full-rank prefix
    must be the same.
    """
    basis: dict[int, int] = {}
    first = -1
    for idx, v in enumerate(vecs):
        while v:
            b = v.bit_length() - 1 if high else (v & -v).bit_length() - 1
            if b in basis:
                v ^= basis[b]
            else:
                basis[b] = v
                break
        if len(basis) == nbits and first < 0:
            first = idx
    return len(basis), first


def check_spec_and_orbit():
    vectors = json.loads((ROOT / "docs/vectors-a2-t64.json").read_text(encoding="utf-8"))
    alg = vectors["algorithm"]
    res = {
        "rc0_matches_vector": hx(RC0) == alg["c20c"]["rc0_hex"],
        "rc1_matches_vector": hx(RC1) == alg["c20c"]["rc1_hex"],
        "vector_checks": [],
    }
    for v in vectors["public_permutation_vectors"]:
        x = unhex(v["input_hex"])
        yc20 = c20(x)
        yc20c = c20c(x)
        ylam = lam(yc20c)
        yp = pt(x)
        res["vector_checks"].append({
            "name": v["name"],
            "c20_raw_ok": hx(yc20) == v["c20_raw_output_hex"],
            "c20c_ok": hx(yc20c) == v["c20c_output_hex"],
            "lambda_ok": hx(ylam) == v["lambda_of_c20c_output_hex"],
            "p_t_ok": hx(yp) == v["p_t_output_hex"],
            "c20c_inv_ok": hx(c20c_inv(yc20c)) == v["input_hex"],
            "p_t_inv_ok": hx(pt_inv(yp)) == v["input_hex"],
        })
    kat = vectors["kat"]
    kx = unhex(kat["input_hex"])
    res["kat_p_t_ok"] = hx(pt(kx)) == kat["p_t_output_hex"]
    res["kat_p_t_inv_ok"] = hx(pt_inv(unhex(kat["p_t_output_hex"]))) == kat["input_hex"]

    rng = random.Random(3401)
    samples = [[rng.randrange(256) for _ in range(64)] for _ in range(32)] + [
        [0] * 64, [255] * 64, list(range(64))
    ]
    res["roundtrip"] = {
        "c20": sum(hx(c20(c20_inv(x))) == hx(x) == hx(c20_inv(c20(x))) for x in samples),
        "c20c": sum(hx(c20c(c20c_inv(x))) == hx(x) == hx(c20c_inv(c20c(x))) for x in samples),
        "lambda": sum(hx(lam(lam_inv(x))) == hx(x) == hx(lam_inv(lam(x))) for x in samples),
        "p_t": sum(hx(pt(pt_inv(x))) == hx(x) == hx(pt_inv(pt(x))) for x in samples),
        "count": len(samples),
        "all_ok": all([
            all(c20(c20_inv(x)) == x and c20_inv(c20(x)) == x for x in samples),
            all(c20c(c20c_inv(x)) == x and c20c_inv(c20c(x)) == x for x in samples),
            all(lam(lam_inv(x)) == x and lam_inv(lam(x)) == x for x in samples),
            all(pt(pt_inv(x)) == x and pt_inv(pt(x)) == x for x in samples),
        ]),
    }

    saved = json.loads(
        (ROOT / "review/g3/symmetry3/orbit_span_cert_results.json").read_text(encoding="utf-8")
    )["certificates"]
    res["orbits"] = {}
    hs = {"C20c": c20c, "P_T": pt, "C20c_inverse": c20c_inv, "P_T_inverse": pt_inv}
    for name, h in hs.items():
        x = [0] * 64
        vecs: list[int] = []
        edges_ok = True
        saved_points = [int.from_bytes(bytes.fromhex(s), "little") for s in saved[name]["orbit_hex"]]
        for k in range(1024):
            vi = int.from_bytes(bytes(x), "little")
            vecs.append(vi)
            if len(vecs) <= len(saved_points):
                edges_ok = edges_ok and vi == saved_points[len(vecs) - 1]
            nx = h(x)
            if k + 1 < len(saved_points):
                edges_ok = edges_ok and int.from_bytes(bytes(nx), "little") == saved_points[k + 1]
            x = nx
            if len(vecs) == len(saved_points):
                break
        # The prefix needed for the theorem is complete at this point.
        rh, fh = rank_columns(vecs, 512, high=True)
        rl, fl = rank_columns(vecs, 512, high=False)
        res["orbits"][name] = {
            "saved_points": len(saved_points),
            "regenerated_prefix": len(vecs),
            "every_point_and_edge_matches_saved_certificate": edges_ok,
            "rank_high_pivot": rh,
            "first_full_rank_index_high": fh,
            "rank_low_pivot": rl,
            "first_full_rank_index_low": fl,
        }
    return res


def check_affine_toy():
    n, N = 3, 8
    h = [(x + 1) % N for x in range(N)]
    orbit, x = [], 0
    while x not in orbit:
        orbit.append(x)
        x = h[x]
    L = (1, 6, 4)  # images of 1,2,4

    def lin(cols, x):
        y = 0
        for i, c in enumerate(cols):
            if (x >> i) & 1:
                y ^= c
        return y

    comm = [cols for cols in __import__("itertools").product(range(N), repeat=n)
            if all(lin(cols, h[x]) == h[lin(cols, x)] for x in range(N))]
    A = lambda x: lin(L, x) ^ 2
    return {
        "h": h,
        "zero_orbit": orbit,
        "zero_orbit_rank": rank_columns(orbit, 3)[0],
        "enumerated_linear_commutant_size": len(comm),
        "L_images_1_2_4": list(L),
        "translation": 2,
        "A_is_bijection": len({A(x) for x in range(N)}) == N,
        "A_commutes_all_x": all(A(h[x]) == h[A(x)] for x in range(N)),
        "L_is_not_identity": L != (1, 2, 4),
    }


def gaussian(n: int, k: int, q: int = 2) -> int:
    if k < 0 or k > n:
        return 0
    a, b = 1, 1
    for i in range(k):
        a *= q ** (n - i) - 1
        b *= q ** (k - i) - 1
    return a // b


def count_modules(m: int, r: int, q: int = 2) -> int:
    # Independent implementation of Birkhoff/Hall's sum over mu<=lambda,
    # lambda=(m^r), with lambda'_i=r and mu'_i nonincreasing.
    # F_i(c)=sum over mu'_i=c,...,mu'_{m} of alpha.
    f = {0: 1}
    for i in range(m, 0, -1):
        g = {}
        for c in range(r + 1):
            g[c] = sum(q ** (d * (r - c)) * gaussian(r - d, c - d, q) * f.get(d, 0)
                       for d in range(c + 1))
        f = g
    return sum(f.values())


def brute_invariant_subspaces(m: int, r: int) -> int:
    """Enumerate all subspaces of F_2^(mr) in RREF and count N-stability."""
    from itertools import combinations, product
    n = m * r

    def Nop(x: int) -> int:
        y = 0
        for a in range(r):
            for j in range(m - 1):
                if (x >> (a * m + j)) & 1:
                    y ^= 1 << (a * m + j + 1)
        return y

    cnt = 1  # zero subspace
    for k in range(1, n + 1):
        for piv in combinations(range(n), k):
            slots = [(i, col) for i, p in enumerate(piv)
                     for col in range(p + 1, n) if col not in piv]
            for bits in product([0, 1], repeat=len(slots)):
                rows = [1 << p for p in piv]
                for b, (i, col) in zip(bits, slots):
                    rows[i] |= b << col
                # A basis spans a stable space iff every basis vector maps in.
                elems = {0}
                for rv in rows:
                    elems |= {e ^ rv for e in list(elems)}
                if all(Nop(e) in elems for e in elems):
                    cnt += 1
    return cnt


def check_counts():
    res = {
        "small_m1": {str(n): {"formula": count_modules(1, n),
                               "known_Gaussian": sum(gaussian(n, k) for k in range(n + 1))}
                     for n in range(1, 5)},
        "m3_r2_formula": count_modules(3, 2),
        "m3_r2_brute": brute_invariant_subspaces(3, 2),
        "subspaces_of_Fix": sum(gaussian(8, k) for k in range(9)),
    }
    res["m3_r2_match"] = res["m3_r2_formula"] == res["m3_r2_brute"]
    cnt = count_modules(64, 8)
    saved = json.loads((ROOT / "review/g3/symmetry3/lambda_invariant_subspace_count_results.json").read_text(encoding="utf-8"))
    res["m64_r8_digits"] = len(str(cnt))
    res["m64_r8_count"] = str(cnt)
    res["matches_saved_count"] = cnt == saved["lambda_GF2_invariant_subspace_count"]
    return res


def check_witness():
    xh = "080e00020000000000000000000000000e0a02000000000000000000000000000002080e00000000000000000000000002000e0a000000000000000000000000"
    yh = "00000000000000000000000006000200040000000000000000000000000000000000060002000400000000000000000000000000000000000200020000000000"
    x, y = unhex(xh), unhex(yh)
    yy = lam(x)
    wt = lambda b: sum(v.bit_count() for v in b)
    return {
        "y_matches_lambda": hx(yy) == yh,
        "wt_bit_x": wt(x), "wt_bit_y": wt(y), "wt_bit_sum": wt(x) + wt(y),
        "wt_byte_x": sum(v != 0 for v in x),
        "wt_byte_y": sum(v != 0 for v in y),
        "wt_byte_sum": sum(v != 0 for v in x) + sum(v != 0 for v in y),
        "x_byte0_active": x[0] != 0,
    }


def check_nilpotent_module():
    """Check that N=Lambda+I has Jordan type (64^8), i.e. V is R^8."""
    def vint(x):
        return int.from_bytes(bytes(x), "little")

    # columns of N
    ncols = []
    for i in range(512):
        e = [0] * 64
        e[i // 8] = 1 << (i % 8)
        z = bxor(lam(e), e)
        ncols.append(vint(z))
    cols = [1 << i for i in range(512)]
    ranks = []
    for k in range(65):
        rk, _ = rank_columns(cols, 512, high=True)
        ranks.append(rk)
        if k == 64:
            break
        nxt = []
        for v in cols:
            out, z = 0, v
            while z:
                lb = z & -z
                out ^= ncols[lb.bit_length() - 1]
                z ^= lb
            nxt.append(out)
        cols = nxt
    return {
        "N_equals_Lambda_plus_I": True,
        "rank_N_powers_k0_to_k64": ranks,
        "expected_8_times_64_minus_k": [8 * (64 - k) for k in range(65)],
        "jordan_type_64_to_the_8": ranks == [8 * (64 - k) for k in range(65)],
        "N_to_64_is_zero": all(v == 0 for v in cols),
    }


if __name__ == "__main__":
    OUT["meta"] = {"started_utc": time.time(), "python": __import__("sys").version}
    OUT["spec_kat_orbits"] = check_spec_and_orbit()
    OUT["affine_toy"] = check_affine_toy()
    OUT["witness32"] = check_witness()
    OUT["subspace_counts"] = check_counts()
    OUT["nilpotent_module"] = check_nilpotent_module()
    OUT["meta"]["seconds"] = time.time() - T0
    (HERE / "referee4_symmetry_results.json").write_text(
        json.dumps(OUT, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    print(json.dumps(OUT, ensure_ascii=False, indent=2))
