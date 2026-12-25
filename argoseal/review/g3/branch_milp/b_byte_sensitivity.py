#!/usr/bin/env python3
"""Sensitivity of the B_byte activity-MILP infeasibility at K=19 to solver settings."""
import json, os, sys, time
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import b_byte_milp as B
import highspy

runs = [
    ("K19_seed7_1thread", dict(K=19, threads=1, seed=7, presolve=None, time_limit=300.0)),
    ("K19_presolve_off", dict(K=19, threads=1, seed=0, presolve="off", time_limit=300.0)),
]
out = {}
for tag, kw in runs:
    t0 = time.time()
    h, rows = B.build(K=kw["K"], fix0=True, threads=kw["threads"], time_limit=kw["time_limit"])
    if kw["presolve"] is not None:
        h.setOptionValue("presolve", kw["presolve"])
    h.setOptionValue("random_seed", kw["seed"])
    h.run()
    info = h.getInfo()
    dt = time.time() - t0
    st = h.modelStatusToString(h.getModelStatus())
    out[tag] = {"status": st, "objective": info.objective_function_value,
                "dual_bound": info.mip_dual_bound, "gap": info.mip_gap,
                "nodes": info.mip_node_count, "time_s": dt,
                "threads": kw["threads"], "seed": kw["seed"], "presolve": kw["presolve"],
                "model": "same as b_byte_milp.build(K=19, fix0=True)"}
    print(tag, out[tag], flush=True)
with open(os.path.join(HERE, "b_byte_sensitivity.json"), "w", encoding="utf-8") as f:
    json.dump(out, f, indent=2)
