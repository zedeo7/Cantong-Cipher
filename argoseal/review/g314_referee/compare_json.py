import json
from pathlib import Path

base = Path(__file__).resolve().parent
review = base.parent
pairs = [
    ("g314_spec/h512_spec_v1_2_check_results.json", "g314_referee/g314_spec/h512_spec_v1_2_check_results.json"),
    ("g314_pyref/comparison_results.json", "g314_referee/g314_pyref/comparison_results.json"),
    ("g314_pyref/verify_result.json", "g314_referee/g314_pyref/verify_result.json"),
    ("g314_pyref/selftest_result.json", "g314_referee/g314_pyref/selftest_result.json"),
    ("g314_pyref/h512_kat_v12.json", "g314_referee/g314_pyref/h512_kat_v12.json"),
    ("g314_v12/g314_v12_kat_results.json", "g314_referee/run/deep/g314_v12_kat_results.json"),
    ("g314_support/g314_support_toy_results.json", "g314_referee/g314_support/g314_support_toy_results.json"),
    ("g314_fixedpt/g314_route_check_results.json", "g314_referee/g314_fixedpt/g314_route_check_results.json"),
]
IGNORE = {"elapsed", "elapsed_s", "elapsed_seconds", "python_version", "python", "generated_at", "timestamp", "time", "wall_seconds", "platform", "python_platform", "generated_local", "date"}


def walk(x, y, path, diffs):
    if type(x) is not type(y):
        diffs.append((path, "type", type(x).__name__, type(y).__name__))
        return
    if isinstance(x, dict):
        for k in sorted(set(x) | set(y)):
            if k in IGNORE:
                continue
            if k not in x or k not in y:
                diffs.append((path + "/" + k, "missing"))
                continue
            walk(x[k], y[k], path + "/" + k, diffs)
    elif isinstance(x, list):
        if len(x) != len(y):
            diffs.append((path, "len", len(x), len(y)))
            return
        for i, (u, v) in enumerate(zip(x, y)):
            walk(u, v, path + "/" + str(i), diffs)
    elif x != y:
        diffs.append((path, x, y))


for rel_a, rel_b in pairs:
    a = json.loads((review / rel_a).read_text(encoding="utf-8"))
    b = json.loads((base.parent / rel_b).read_text(encoding="utf-8"))
    diffs = []
    walk(a, b, "", diffs)
    print(rel_a, "diffs:", len(diffs))
    for d in diffs[:8]:
        print("   ", d)
