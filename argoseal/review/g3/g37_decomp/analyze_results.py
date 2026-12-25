"""Summarise valid v3 runs without doing any proof work."""
from __future__ import annotations
import json
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
G36 = HERE.parent / "g36_decomp"
TAGS = ["v3_cp_sym8", "v3_cp_sym16", "v3_highs_sym8"]


def key(c):
    return (tuple(c[0]), tuple(tuple(x) for x in c[1]))


def main():
    seed_raw = json.loads((G36 / "merged_cuts.json").read_text(encoding="utf-8"))
    seed_keys = {((0, 3), (tuple(S), tuple(U))) for S, U, _ in seed_raw}
    states = {t: json.loads((HERE / f"{t}_state.json").read_text()) for t in TAGS}
    logs = {}
    for t in TAGS:
        logs[t] = [json.loads(l) for l in (HERE / f"{t}.jsonl").read_text().splitlines() if l.strip()]

    out = {"runs": {}, "union": {}}
    new_sets = {}
    for t in TAGS:
        st = states[t]
        recs = [r for r in logs[t] if r.get("event") == "iter"]
        new = st["cuts"][len(seed_raw):]
        ks = {key(c) for c in new}
        new_sets[t] = ks
        base = [c for c in new if not c[2].endswith("_sym")]
        sym = [c for c in new if c[2].endswith("_sym")]
        obj_traj = []
        for r in recs:
            if r.get("objective") is not None and (not obj_traj or r["objective"] != obj_traj[-1]["objective"]):
                obj_traj.append({"it": r["it"], "t": r["t"], "objective": r["objective"],
                                 "dual_bound": r.get("dual_bound")})
        out["runs"][t] = {
            "summary_file": f"{t}_summary.json",
            "final": st.get("final"),
            "iters": st.get("iters"),
            "elapsed_s": st.get("elapsed_s"),
            "rows_total": len(st["cuts"]),
            "new_rows_state": len(new),
            "new_distinct_keys": len(ks),
            "new_base_or_sym_rows": len(base),
            "new_sym_rows": len(sym),
            "new_by_layers": dict(sorted(Counter("".join(map(str, c[0])) for c in new).items())),
            "new_by_kind_exact": dict(sorted(Counter(c[2] for c in new).items())),
            "base_by_layers": dict(sorted(Counter("".join(map(str, c[0])) for c in base).items())),
            "objective_trajectory": obj_traj,
            "max_objective_seen": max((r.get("objective") or 0 for r in recs), default=None),
            "mip_time_sum_s": round(sum(r.get("master_time", 0) for r in recs), 2),
            "first_t": recs[0].get("t") if recs else None,
            "last_t": recs[-1].get("t") if recs else None,
            "open_subsets_total": sum(len(r.get("open_subsets", [])) for r in recs),
            "witness_in_log": any(r.get("witness") for r in recs),
        }

    union = set().union(*new_sets.values())
    out["union"] = {
        "new_unique_keys": len(union),
        "overlaps": {
            "cp_sym8_cp_sym16": len(new_sets[TAGS[0]] & new_sets[TAGS[1]]),
            "cp_sym8_highs_sym8": len(new_sets[TAGS[0]] & new_sets[TAGS[2]]),
            "cp_sym16_highs_sym8": len(new_sets[TAGS[1]] & new_sets[TAGS[2]]),
            "all3": len(new_sets[TAGS[0]] & new_sets[TAGS[1]] & new_sets[TAGS[2]]),
        },
        "union_by_layers": dict(sorted(Counter("".join(map(str, k[0])) for k in union).items())),
    }
    # classify each union key by a non-sym occurrence if one exists
    all_cuts = {}
    for t in TAGS:
        for c in states[t]["cuts"][len(seed_raw):]:
            k = key(c)
            if k not in all_cuts or (all_cuts[k][2].endswith("_sym") and not c[2].endswith("_sym")):
                all_cuts[k] = c
    ucuts = list(all_cuts.values())
    out["union"]["base_or_sym"] = {
        "base": sum(not c[2].endswith("_sym") for c in ucuts),
        "sym": sum(c[2].endswith("_sym") for c in ucuts),
    }
    out["union"]["base_by_layers"] = dict(sorted(Counter(
        "".join(map(str, c[0])) for c in ucuts if not c[2].endswith("_sym")).items()))
    out["union"]["minw_hist_base"] = dict(sorted(Counter(
        c[2].replace("minw_", "") for c in ucuts
        if c[2].startswith("minw_") and not c[2].endswith("_sym")).items(),
        key=lambda kv: int(kv[0]),))
    out["seed"] = {"n": len(seed_raw), "sums": dict(sorted(Counter(
        len(S) + len(U) for S, U, _ in seed_raw).items()))}
    (HERE / "run_analysis.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
