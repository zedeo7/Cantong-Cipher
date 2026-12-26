# -*- coding: utf-8 -*-
"""Certificate: the 0-orbit of h^2 spans V for h=C20c and h=P_T.

Consequence (proved in G3.8): neither h nor P_T can preserve or swap the
two sides of any affine hyperplane of F_2^512.  In particular there is no
nonconstant affine Boolean function f with f(h(x))=f(x) or f(h(x))=f(x)+1.
"""
import json
import time
from pathlib import Path

import t64_affine_ref as ref


class F2Basis:
    def __init__(self, n=512):
        self.n = n
        self.pivot = {}
        self.rank = 0
        self.pivots = []

    def reduce(self, v):
        while v:
            b = v.bit_length() - 1
            q = self.pivot.get(b)
            if q is None:
                break
            v ^= q
        return v

    def add(self, v, source):
        r = self.reduce(v)
        if not r:
            return False
        b = r.bit_length() - 1
        self.pivot[b] = r
        self.rank += 1
        self.pivots.append({"pivot_bit": b, "orbit_index": source})
        return True


def rank_int(vecs, n=512):
    b = F2Basis(n)
    for i, v in enumerate(vecs):
        b.add(v, i)
    return b.rank


def certify(name, h):
    b = F2Basis(512)
    x = [0] * 64
    points = []
    ranks = []
    reached = None
    for k in range(2000):
        xv = ref.to_int(x)
        points.append(xv)
        b.add(xv, k)
        ranks.append(b.rank)
        if b.rank == 512:
            reached = k
            break
        x = h(h(x))
    independent_rank = rank_int(points)
    return {
        "name": name,
        "iterated_map": name + "^2",
        "orbit_elements_used": len(points),
        "h_squared_steps_iterated": len(points) - 1,
        "equivalent_h_steps": 2 * (len(points) - 1),
        "span_rank_over_F2": b.rank,
        "rank_reached_512_at_h_squared_orbit_index": reached,
        "rank_history": ranks,
        "independent_rank_recomputed_from_saved_vectors": independent_rank,
        "orbit_hex": [v.to_bytes(64, "little").hex() for v in points],
    }


def main():
    started = time.time()
    out = {
        "meta": {
            "script": "review/g38_affine/orbit_hyperplane_cert.py",
            "python": __import__("sys").version,
            "started_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "source_sha256": {
                "review/g38_affine/t64_affine_ref.py": ref.file_sha256(Path(__file__).parent / "t64_affine_ref.py"),
                "t64_2.go": ref.file_sha256(ref.ROOT / "t64_2.go"),
                "docs/SPEC-A2.md": ref.file_sha256(ref.ROOT / "docs" / "SPEC-A2.md"),
            },
        },
        "selftest": ref.selftest(),
        "certificates": {},
        "theorem_text": (
            "If the 0-orbit of h^2 spans V and W<=V is a codim-1 linear subspace, then no coset of W "
            "is mapped to either side of a partition {a+W,(a+W)^c} equivariantly: h cannot preserve "
            "or swap an affine hyperplane partition."
        ),
    }
    out["certificates"]["C20c"] = certify("C20c", ref.c20c)
    out["certificates"]["P_T"] = certify("P_T", ref.pt)
    out["elapsed_seconds"] = round(time.time() - started, 3)
    out["all_independent_ranks_512"] = all(
        c["span_rank_over_F2"] == c["independent_rank_recomputed_from_saved_vectors"] == 512
        for c in out["certificates"].values())
    path = Path(__file__).parent / "orbit_hyperplane_results.json"
    path.write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({k: {kk: vv for kk, vv in v.items() if kk != "orbit_hex" and kk != "rank_history"}
                      for k, v in out["certificates"].items()}, ensure_ascii=False, indent=2))
    print("all_independent_ranks_512", out["all_independent_ranks_512"], "elapsed", out["elapsed_seconds"])


if __name__ == "__main__":
    main()
