# -*- coding: utf-8 -*-
"""Check the a=0 (linear) candidate for A P_T A^{-1}=P_T^{-1}.

If invertible linear L satisfies L P_T L^{-1}=P_T^{-1}, then
L(P_T^i(0))=P_T^{-i}(0) for every i.  In particular the images under L of
any basis selected from the forward 0-orbit must be linearly independent.

We select a forward-orbit basis greedily, compute the inverse-orbit images of
that basis, and report their rank.  Rank < 512 proves that the only linear map
consistent with the orbit mapping is singular; hence no invertible linear
reverser exists.  (This is an exact finite linear-algebra certificate.)
"""
import json
import time
from pathlib import Path

import t64_affine_ref as ref

HERE = Path(__file__).resolve().parent


def rank_and_first_dependence(points):
    piv = {}
    first_dep = None
    basis_indices = []
    for i, v in enumerate(points):
        original = v
        while v:
            b = v.bit_length() - 1
            if b in piv:
                v ^= piv[b]
            else:
                piv[b] = v
                basis_indices.append(i)
                break
        if v == 0:
            # i=0 is the zero vector; ignore it as an orbit dependence.
            if i > 0 and first_dep is None:
                first_dep = i
    return len(piv), first_dep, basis_indices


def rank_ints(vectors):
    piv = {}
    for v in vectors:
        while v:
            b = v.bit_length() - 1
            if b in piv:
                v ^= piv[b]
            else:
                piv[b] = v
                break
    return len(piv)


def orbit(h, n):
    out = []
    x = [0] * 64
    for _ in range(n):
        out.append(ref.to_int(x))
        x = h(x)
    return out


def main():
    t0 = time.time()
    fw = orbit(ref.pt, 530)
    iv = orbit(ref.ptinv, 530)
    rf, depf, bf = rank_and_first_dependence(fw)
    ri, depi, bi = rank_and_first_dependence(iv)
    # The greedy forward basis is the first 512 independent forward points.
    assert len(bf) == rf == 512, (len(bf), rf)
    # Images of that forward basis under the only orbit-consistent linear map:
    # forward point x_i must go to inverse point x_{-i}.
    images = [iv[i] for i in bf]
    rimg = rank_ints(images)
    out = {
        "meta": {
            "script": "review/g38_affine/linear_reverser_zero_check.py",
            "python": __import__("sys").version,
            "target": "A(x)=Lx (a=0), L linear, A P_T A^{-1}=P_T^{-1}",
            "started_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        },
        "forward_orbit": {"points": len(fw), "rank": rf, "first_dependence_index": depf,
                          "basis_indices": bf},
        "inverse_orbit": {"points": len(iv), "rank": ri, "first_dependence_index": depi,
                          "basis_indices": bi},
        "images_of_forward_basis_under_orbit_map": {
            "image_indices": bf, "rank": rimg, "expected_if_invertible": 512,
            "deficiency": 512 - rimg,
        },
        "conclusion": ("No invertible linear L can map P_T^i(0) to P_T^{-i}(0) for all i: "
                       "images of a forward-orbit basis have rank %d < 512. Therefore there is "
                       "no linear (a=0 affine) reverser A P_T A^{-1}=P_T^{-1}." % rimg),
        "pass": rimg < 512,
        "elapsed_seconds": round(time.time() - t0, 3),
    }
    (HERE / "linear_reverser_zero_results.json").write_text(
        json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0 if out["pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
