"""Aggregate P6 run summaries into a machine-readable manifest."""
from __future__ import annotations
import glob, json, time
from pathlib import Path

HERE = Path(__file__).resolve().parent


def main():
    rows = []
    for fp in sorted(glob.glob(str(HERE / "*_summary.json"))):
        name = Path(fp).name
        if "test" in name.lower():
            continue
        try:
            d = json.load(open(fp, encoding="utf-8"))
        except Exception:
            continue
        if not isinstance(d, dict):
            continue
        typ = None
        row = {"file": name}
        if "dim_hist" in d and "phase" in d:
            typ = "support_lns"
            best = d.get("best") or {}
            row.update({k: d.get(k) for k in ("phase", "total", "dimpos", "scalar_evals", "random_evals", "seconds",
                                               "anchor", "hit")})
            row["best_f"] = best.get("f") if best else None
        elif "steps" in d and "feasible" in d:
            typ = "support_walk"
            row.update({k: d.get(k) for k in ("tag", "seed", "seconds", "steps", "feasible", "scalar_evals",
                                               "new32_orbits", "best", "hit")})
            row["best_f"] = d.get("best")
            row["scalar_evals"] = d.get("scalar_evals", 0)
        elif d.get("mode") in ("tabu", "sa"):
            typ = "subcode"
            row.update({k: d.get(k) for k in ("tag", "mode", "kind", "seed", "seconds", "iterations", "restarts",
                                               "best_f", "hit")})
        elif d.get("mode") in ("bit_sa", "bit_tabu", "byte_tabu"):
            typ = "bit_search"
            row.update({k: d.get(k) for k in ("tag", "mode", "kind", "seed", "seconds", "iterations", "restarts",
                                               "best_f", "hit")})
        elif "side" in d and "evaluated" in d:
            typ = "byte2_exhaustive"
            row.update({k: d.get(k) for k in ("side", "seconds", "evaluated", "complete", "best_f", "hit")})
        else:
            continue
        row["type"] = typ
        rows.append(row)
    # totals (sums are per-run CPU times, not wall-clock span)
    totals = {"runs": len(rows), "seconds_sum": sum(r.get("seconds", 0) or 0 for r in rows)}
    for key in ("scalar_evals", "random_evals", "iterations", "evaluated", "total", "steps", "feasible",
                "new32_orbits"):
        totals[key] = sum(r.get(key, 0) or 0 for r in rows if r.get("type") != "byte2_exhaustive" or key == "evaluated")
    totals["best_f"] = min((r.get("best_f") for r in rows if r.get("best_f") is not None), default=None)
    totals["all_hit_false"] = all(not r.get("hit", False) for r in rows)
    out = {"generated_unix": time.time(), "totals": totals, "runs": rows}
    (HERE / "aggregate_results.json").write_text(json.dumps(out, indent=2))
    for r in rows:
        print(r["type"], r.get("tag") or r.get("phase") or r.get("side") or "", r.get("best_f"), r.get("seconds"))
    print("TOTAL", json.dumps(totals))


if __name__ == "__main__":
    main()
