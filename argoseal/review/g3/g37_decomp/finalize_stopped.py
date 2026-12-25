"""Consistently close logs at the last saved checkpoint after a forced stop."""
from __future__ import annotations
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
TAGS = ["v3_cp_sym8", "v3_cp_sym16", "v3_highs_sym8"]
SEED_N = 13067
FINAL = "STOPPED_BY_LEAD_AT_LAST_CHECKPOINT"


def main():
    for tag in TAGS:
        sp = HERE / f"{tag}_state.json"
        lp = HERE / f"{tag}.jsonl"
        st = json.loads(sp.read_text(encoding="utf-8"))
        lines = lp.read_text(encoding="utf-8").splitlines()
        recs = []
        for line in lines:
            if not line.strip():
                continue
            r = json.loads(line)
            if r.get("event") == "iter" and r["it"] > st["iters"]:
                continue
            if r.get("event") == "end":
                continue
            recs.append(r)
        iters = [r for r in recs if r.get("event") == "iter"]
        assert iters[-1]["it"] == st["iters"], (tag, iters[-1]["it"], st["iters"])
        st["final"] = FINAL
        st["stopped_note"] = "forced stop by lead; cuts are exactly the last checkpoint"
        sp.write_text(json.dumps(st), encoding="utf-8")
        summary = {
            "tag": tag, "final": FINAL, "iters": st["iters"],
            "elapsed_s": st.get("elapsed_s"), "seed_rows": SEED_N,
            "rows_total": len(st["cuts"]), "new_rows": len(st["cuts"]) - SEED_N,
            "new_base_cuts": sum(st.get("kinds", {}).values()),
            "kinds": st.get("kinds", {}),
            "stopped_note": st["stopped_note"],
        }
        (HERE / f"{tag}_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
        recs.append({"event": "end", **summary})
        lp.write_text("\n".join(json.dumps(r) for r in recs) + "\n", encoding="utf-8")
        print(tag, st["iters"], len(st["cuts"]), st.get("elapsed_s"))


if __name__ == "__main__":
    main()
