"""Enumerate byte-weight profiles (s0,s1,s2,s3) compatible with the 48 MDS line inequalities.

This is a rigorous necessary-condition enumeration: for each of the three mode transitions
there are 16 lines, each either all-zero or has (in-weight)+(out-weight) >= 5 (MDS d=5).
n_l = number of active lines in transition l satisfies
    n_l >= ceil(s_l/4), n_l >= ceil(s_{l+1}/4), n_l <= floor((s_l+s_{l+1})/5).
A profile is retained iff integers n0,n1,n2 exist. No claim that retained profiles are
realizable.
"""
import json, math
from pathlib import Path

HERE = Path(__file__).resolve().parent


def nrange(a, b):
    lo = max(math.ceil(a / 4), math.ceil(b / 4))
    hi = min(16, (a + b) // 5)
    return lo, hi


def main():
    rows = []
    for s0 in range(1, 32):
        for s3 in range(1, 32 - s0 + 1):
            for s1 in range(1, 65):
                for s2 in range(1, 65):
                    r0 = nrange(s0, s1)
                    r1 = nrange(s1, s2)
                    r2 = nrange(s2, s3)
                    if r0[0] <= r0[1] and r1[0] <= r1[1] and r2[0] <= r2[1]:
                        # record the possible n-triple ranges (they are independent)
                        rows.append({"s": [s0, s1, s2, s3], "n_ranges": [list(r0), list(r1), list(r2)]})
    by_s = {}
    for r in rows:
        by_s.setdefault(tuple(r["s"]), []).append(r["n_ranges"])
    # compact stats
    profiles = sorted(by_s.keys())
    out = {
        "description": "profiles with 1<=s0,s3, s0+s3<=31, MDS line inequalities satisfiable",
        "count_profiles": len(profiles),
        "profiles": [list(p) for p in profiles],
        "n_ranges": {",".join(map(str, p)): v[0] for p, v in by_s.items()},
        "s0_distribution": {},
        "s0s3_distribution": {},
    }
    for p in profiles:
        out["s0_distribution"][p[0]] = out["s0_distribution"].get(p[0], 0) + 1
        k = f"{p[0]}+{p[3]}"
        out["s0s3_distribution"][k] = out["s0s3_distribution"].get(k, 0) + 1
    (HERE / "profile_enum.json").write_text(json.dumps(out, indent=1), encoding="utf-8")
    print("count", len(profiles))
    print("profiles:")
    for p in profiles:
        print(p)
    print("s0s3 dist:", out["s0s3_distribution"])


if __name__ == "__main__":
    main()
