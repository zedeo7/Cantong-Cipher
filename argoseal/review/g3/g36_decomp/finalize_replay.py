"""Rebuild the EXACT final cut list (including symmetry-image rows) of run_A/B/C
from their JSONL logs, replaying the deterministic add_cut logic of
master_benders.py, and verify per-iteration cuts_added counts against the log.

Run after the runs were stopped (lead request, ~827 s wall, >10 min each).
Writes run_X_state.json (final), then merge_analyze.py must be rerun.
"""
from __future__ import annotations

import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
import master_benders as MB  # noqa: E402

SYM_MAX = {"run_A": 8, "run_B": 16, "run_C": 0}
SYM = {"run_A": True, "run_B": True, "run_C": False}


def kind_of(rec):
    r = rec["result"]
    if r == "rank_zero_cut":
        return "rank_zero"
    if r == "minweight_cut":
        return f"minw_{rec['minw']}"
    if r == "OPEN_dim_gt_dmax":
        return "OPEN_d>dmax"
    return None


def rebuild(tag):
    cuts = []
    seen = set()
    kinds = {}
    open_pairs = []
    iters = 0
    mismatch = 0
    for line in open(HERE / f"{tag}.jsonl", encoding="utf-8"):
        rec = json.loads(line)
        if rec.get("event") != "iter":
            continue
        iters = rec["it"]
        kind = kind_of(rec)
        if kind is None:
            continue
        S, U = rec["S"], rec["U"]
        added = 0

        def add_raw(S_, U_, k_):
            nonlocal added
            key = (tuple(S_), tuple(U_))
            if key in seen:
                return False
            seen.add(key)
            cuts.append([list(S_), list(U_), k_])
            added += 1
            return True

        add_raw(S, U, kind)
        if SYM[tag]:
            for p in MB.TRANSLATIONS[1:]:
                if added >= SYM_MAX[tag]:
                    break
                add_raw(MB.translate_set(S, p), MB.translate_set(U, p), kind + "_sym")
        if added != rec.get("cuts_added"):
            mismatch += 1
        kinds[kind.split("_")[0] if kind.startswith("minw") else kind] = \
            kinds.get(kind.split("_")[0] if kind.startswith("minw") else kind, 0) + 1
        if kind.startswith("OPEN"):
            open_pairs.append({"S": S, "U": U, "dim": rec.get("dim")})
    st = {"tag": tag, "iters": iters, "cuts": cuts, "kinds": kinds,
          "open_pairs": open_pairs, "final": "STOPPED_BY_LEAD",
          "cuts_added_mismatches": mismatch}
    (HERE / f"{tag}_state.json").write_text(json.dumps(st), encoding="utf-8")
    return st


if __name__ == "__main__":
    for tag in ("run_A", "run_B", "run_C"):
        st = rebuild(tag)
        print(tag, "iters", st["iters"], "cut rows", len(st["cuts"]),
              "kinds(iter)", st["kinds"], "mismatch", st["cuts_added_mismatches"])
