"""Read-only compact summary of the P4 JSON artifacts (UTF-8 output on Windows)."""
import json
import sys
from pathlib import Path

sys.stdout.reconfigure(encoding="utf-8")
HERE = Path(__file__).resolve().parent

for name in ["activity_enum_w20.json", "activity_enum_test20.json", "mds_line_types.json",
             "mds_line_types_full.json", "symmetry_group.json", "line_type_relaxation.json",
             "profile_enum.json"]:
    p = HERE / name
    if not p.exists():
        print(name, "MISSING")
        continue
    d = json.loads(p.read_text(encoding="utf-8"))
    print("\n==", name, "==")
    print("keys", list(d))
    if "patterns" in d:
        print({k: d[k] for k in d if k != "patterns"})
        for i, x in enumerate(d["patterns"]):
            print(i + 1, "s", [len(s) for s in x["supports"]],
                  "real", x["realizable"], "dim", x["dim"],
                  "info", x["info"] if (x["realizable"] or i < 8) else list(x["info"]),
                  "sum03", len(x["supports"][0]) + len(x["supports"][3]))
        if d["patterns"]:
            print("first supports", d["patterns"][0]["supports"])
    elif name == "mds_line_types_full.json":
        print({k: (len(v), min(a + b for a, b in v), max(a + b for a, b in v)) for k, v in d.items()})
    elif name == "mds_line_types.json":
        print("m", {k: v["m"] for k, v in d["m"].items()})
        print("realized", {k: (len(v), v[:12]) for k, v in d["realized_low_bit_profiles"].items()})
    elif name == "symmetry_group.json":
        print({k: v for k, v in d.items() if k != "normalized_solutions"})
        print(d["normalized_solutions"])
    elif name == "profile_enum.json":
        print({k: v for k, v in d.items() if k not in ("profiles", "n_ranges")})
        print("n_ranges entries", len(d["n_ranges"]))
        print("profile sum distribution", {s: sum(1 for p in d["profiles"] if p[0] + p[3] == s)
                                           for s in range(2, 33)})
        print("first profiles", d["profiles"][:12])
        print("last profiles", d["profiles"][-12:])
    else:
        print(json.dumps(d, ensure_ascii=False)[:8000])
