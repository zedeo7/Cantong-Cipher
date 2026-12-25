# -*- coding: utf-8 -*-
"""Small-dimension counterexample to the tempting reduction:
   '{h: 0-orbit spans, C_lin(h)={I}} => affine centralizer is trivial/translations'.

For n=3, V=F2^3, h(x)=x+1 mod 8 (an 8-cycle, so span(orbit(0))=V, hence by the
orbit-span theorem C_lin(h)={I}).  The affine map A(x)=L x XOR 2 with
L(e0)=e0, L(e1)=e1+e2, L(e2)=e2 commutes with h, and L != I.
So C_aff(h) is not reducible to translations, and in particular the 512-bit
question about affine maps commuting with C20c/P_T is a genuinely larger OPEN
problem.  This is a dimension-3 structural example, NOT an example for T64-2.
"""
import itertools, json, time
from pathlib import Path

HERE = Path(__file__).resolve().parent


def apply_lin(cols, x):
    y = 0
    for i, c in enumerate(cols):
        if (x >> i) & 1:
            y ^= c
    return y


def main():
    n = 3
    N = 1 << n
    h = [(x + 1) % N for x in range(N)]          # x -> x+1 mod 8, one 8-cycle
    L = (0b001, 0b110, 0b100)                      # image of 1,2,4
    a = 0b010

    def A(x):
        return apply_lin(L, x) ^ a

    def orbit():
        o = [0]; x = 0
        while True:
            x = h[x]
            if x == 0:
                break
            o.append(x)
        return o

    def rank(vs):
        piv = {}
        for v in vs:
            x = v
            while x:
                b = x.bit_length() - 1
                if b in piv:
                    x ^= piv[b]
                else:
                    piv[b] = x
                    break
        return len(piv)

    # all linear maps commuting with h
    lin_comm = []
    for imgs in itertools.product(range(N), repeat=n):
        if all(apply_lin(imgs, h[x]) == h[apply_lin(imgs, x)] for x in range(N)):
            lin_comm.append(imgs)

    orbit0 = orbit()
    rec = {
        "n": n, "h_as_list": h, "orbit_of_0": orbit0,
        "orbit_size": len(orbit0), "orbit_rank": rank(orbit0),
        "linear_commutant_of_h": ["".join(format(c, "03b") for c in cols) for cols in lin_comm],
        "linear_commutant_size": len(lin_comm),
        "affine_map_L_images_of_1_2_4": list(L), "affine_translation_a": a,
        "affine_map_is_invertible": len({A(x) for x in range(N)}) == N,
        "affine_map_commutes_with_h_all_x": all(A(h[x]) == h[A(x)] for x in range(N)),
        "L_is_not_identity": L != (1, 2, 4),
        "conclusion": ("C_lin(h)={I} and orbit(0) spans V, yet an affine map with "
                       "nontrivial linear part (and nonzero translation) commutes with h; "
                       "the 'affine centralizer reduces to translations' claim is false."),
    }
    assert rec["linear_commutant_size"] == 1
    assert rec["orbit_rank"] == n
    assert rec["affine_map_commutes_with_h_all_x"]
    (HERE / "affine_small_counterexample_results.json").write_text(
        json.dumps(rec, ensure_ascii=False, indent=1), encoding="utf-8")
    print(json.dumps(rec, ensure_ascii=False, indent=1))


if __name__ == "__main__":
    main()
