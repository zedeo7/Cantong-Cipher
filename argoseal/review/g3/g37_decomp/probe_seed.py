"""Probe: replay the G3.6 final master and inspect all layer projections."""
from __future__ import annotations
import json
import time
from pathlib import Path
from strong_lib import (HERE, G36, Master, LayeredOracle, TRANSLATIONS,
                        translate_support, all_layer_subsets)


def main():
    merged = json.loads((G36 / "merged_cuts.json").read_text())
    print("merged", len(merged), flush=True)
    m = Master(threads=8)
    for S, U, kind in merged:
        m.add_support_cut({0: S, 3: U})
    st, info, sup = m.solve(120)
    print("seed replay", st, info.objective_function_value,
          getattr(info, "mip_dual_bound", None), sup, flush=True)
    if sup is None:
        return
    o = LayeredOracle()
    t = time.time()
    for layers in all_layer_subsets():
        t0 = time.time()
        dim, basis = o.subspace(layers, sup)
        row = {"layers": layers, "dims": [len(x) for x in sup],
               "dim": dim, "rank_time": round(time.time() - t0, 4)}
        if dim and (0 in layers and 3 in layers) and dim <= 22:
            w, bx, ex = o.min_weight(0, 3, basis, stop_at=30, cap_enum=22)
            row["minw03"] = w
            row["exhaustive"] = ex
        print(row, flush=True)
    print("total analysis", round(time.time() - t, 2), flush=True)
    # Orbit sizes of the returned profile under simultaneous translation.
    for layers in all_layer_subsets():
        orbit = set()
        for p in TRANSLATIONS:
            orbit.add(tuple(translate_support(sup[l], p) for l in layers))
        print("orbit", layers, len(orbit), flush=True)


if __name__ == "__main__":
    main()
