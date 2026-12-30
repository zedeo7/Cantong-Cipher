import json
from pathlib import Path

base = Path(__file__).resolve().parent
review = base.parent
pairs = [
    ("g313_g4/g313_image_equivalence_results.json",),
    ("g313_hmac/g313_hmac_toy_results.json",),
    ("g313_support/g313_support_toy_results.json",),
    ("g313_fixedpt/fixed_pt_counterexamples_results.json",),
    ("g313_toy/g313_toy_results.json",),
]
IGNORE = {"elapsed", "elapsed_s", "elapsed_seconds", "python_version", "python", "generated_at", "timestamp", "time", "wall_seconds", "platform"}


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


for (rel,) in pairs:
    a = json.loads((review / rel).read_text(encoding="utf-8"))
    b = json.loads((base / rel).read_text(encoding="utf-8"))
    diffs = []
    walk(a, b, "", diffs)
    print(rel, "diffs:", len(diffs))
    for d in diffs[:10]:
        print("   ", d)
