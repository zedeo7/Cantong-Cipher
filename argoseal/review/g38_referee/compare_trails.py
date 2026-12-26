import json

base = r"argoseal/review/g38_trails"
new = r"argoseal/review/g38_referee/argoseal/review/g38_trails"
for fn in ["degree_bounds.json", "cube_zero_sum.json", "structural_spot_tests.json", "recheck_report.json"]:
    a = json.load(open(base + "/" + fn))
    b = json.load(open(new + "/" + fn))
    diffs = []

    def walk(x, y, p=""):
        if type(x) != type(y):
            diffs.append((p, "type"))
            return
        if isinstance(x, dict):
            for k in set(x) | set(y):
                if k not in x or k not in y:
                    diffs.append((p + "/" + k, "missing"))
                    continue
                if k in ("wall_seconds", "elapsed_seconds", "seconds"):
                    continue
                walk(x[k], y[k], p + "/" + k)
        elif isinstance(x, list):
            if len(x) != len(y):
                diffs.append((p, "len", len(x), len(y)))
                return
            for i, (u, v) in enumerate(zip(x, y)):
                walk(u, v, p + "/" + str(i))
        elif x != y:
            diffs.append((p, x, y))

    walk(a, b)
    print(fn, "diffs:", len(diffs), diffs[:5])
