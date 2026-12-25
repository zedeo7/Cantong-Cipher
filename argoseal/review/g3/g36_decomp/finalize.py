"""Reconstruct final run states from the JSONL logs (after the runs are stopped).

The master_benders.py checkpoints every 25 iterations; the JSONL log has one
record per iteration and is flushed on every write.  After the runs were
stopped at the lead's request (~11 min wall, after the 10-minute minimum) this
script rebuilds the exact cut list of every run from its JSONL log, writes
run_X_state.json back, and then merge_analyze.py is rerun.
"""
from __future__ import annotations

import json
from pathlib import Path

HERE = Path(__file__).resolve().parent


def kind_of(rec):
    r = rec["result"]
    if r == "rank_zero_cut":
        return "rank_zero"
    if r == "minweight_cut":
        return f"minw_{rec['minw']}"
    if r == "OPEN_dim_gt_dmax":
        return "OPEN"
    return None


def rebuild(tag):
    cuts = []
    iters = 0
    elapsed = 0.0
    kinds = {}
    open_pairs = []
    last = None
    for line in open(HERE / f"{tag}.jsonl", encoding="utf-8"):
        rec = json.loads(line)
        if rec.get("event") != "iter":
            continue
        iters = rec["it"]
        elapsed = rec["t"]
        last = rec.get("result")
        k = kind_of(rec)
        if k is not None:
            cuts.append([rec["S"], rec["U"], k])
            kinds[k.split("_")[0] if k.startswith("minw") else k] = \
                kinds.get(k.split("_")[0] if k.startswith("minw") else k, 0) + 1
            if k == "OPEN":
                open_pairs.append({"S": rec["S"], "U": rec["U"], "dim": rec["dim"]})
        else:
            kinds[str(rec.get("result"))] = kinds.get(str(rec.get("result")), 0) + 1
    st = {"tag": tag, "iters": iters, "elapsed_s": elapsed, "cuts": cuts,
          "kinds": kinds, "open_pairs": open_pairs,
          "final": "STOPPED_BY_LEAD" if last not in ("MASTER_INFEASIBLE", "WITNESS") else last,
          "last_result": last}
    (HERE / f"{tag}_state.json").write_text(json.dumps(st), encoding="utf-8")
    return st


if __name__ == "__main__":
    for tag in ("run_A", "run_B", "run_C"):
        st = rebuild(tag)
        print(tag, "iters", st["iters"], "elapsed", st["elapsed_s"],
              "cuts", len(st["cuts"]), "kinds", st["kinds"], "last", st["last_result"])
