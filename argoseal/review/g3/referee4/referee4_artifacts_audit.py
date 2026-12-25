# -*- coding: utf-8 -*-
"""Read-only audit of G3.4 B_bit result artifacts and report placeholders."""
import glob
import hashlib
import json
import os
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
out = {"bit2_runs": [], "milp2_runs": [], "report_placeholders": [], "restored_hashes": {}}

for p in sorted(glob.glob(str(ROOT / "review/g3/bit2/w*.json"))):
    if not os.path.basename(p).startswith(("w1_", "w2_")):
        continue
    j = json.loads(Path(p).read_text(encoding="utf-8"))
    out["bit2_runs"].append({
        "tag": j.get("tag"), "K": j.get("k"), "result": j.get("result"),
        "seconds": j.get("seconds"), "has_model": ("model" in j or "witness" in j),
    })

for tag in [
    "cpsat_layered_K31_xor_t900", "cpsat_layered_K31_lin_t900",
    "cpsat_direct_K31_lin_t900", "cms_layered_K31_card_t4",
    "cpsat_layered_K32_hint_t30", "cpsat_layered_K32_t60",
]:
    p = ROOT / "review/g3/bit_milp2" / (tag + ".json")
    if p.exists():
        j = json.loads(p.read_text(encoding="utf-8"))
        out["milp2_runs"].append({
            "tag": tag, "K": j.get("K"), "status_or_result": j.get("status", j.get("result")),
            "wall_s": j.get("wall_s", j.get("seconds")), "bytes": p.stat().st_size,
        })
    else:
        out["milp2_runs"].append({"tag": tag, "json_exists": False})

p = ROOT / "review/g3/bit_milp2/cadical_layered_K31_card_t900.json"
out["milp2_runs"].append({
    "tag": "cadical_layered_K31_card_t900", "json_exists": p.exists(),
    "log_exists": (ROOT / "review/g3/bit_milp2/cadical_layered_K31_card_t900.log").exists(),
})

txt = (ROOT / "review/G3.4_BIT_MILP.md").read_text(encoding="utf-8")
out["report_placeholders"] = [s for s in ["CMS_CARD_STATUS", "CMS_CARD_TIME", "CADICAL_CARD_STATUS", "CADICAL_CARD_TIME"] if s in txt]
out["bit2_count"] = len(out["bit2_runs"])
out["bit2_all_unknown"] = all(x["result"] == "UNKNOWN" for x in out["bit2_runs"])
out["bit2_sat_or_unsat"] = [x["tag"] for x in out["bit2_runs"] if x["result"] in ("SAT", "UNSAT")]

for rel in ["review/g3/em/em_toy_uniform.json", "review/g3/trail/add_ddt_toy.json", "review/g3/trail/toy_chacha_trail_dp.json"]:
    out["restored_hashes"][rel] = hashlib.sha256((ROOT / rel).read_bytes()).hexdigest()

(HERE / "referee4_artifacts_audit.json").write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")
print(json.dumps(out, ensure_ascii=False, indent=2))
