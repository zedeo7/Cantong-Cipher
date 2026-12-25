#!/usr/bin/env python3
"""Rebuild the exact CNF of a cube (same builder/defaults as g36_solve) and write DIMACS.

Used for independent DRUP checking.  The deterministic builder must reproduce
nvars/nclauses recorded in the solver's JSON; the caller checks that.
"""
import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.abspath(os.path.join(HERE, "..", "_pydeps")))
import g37_model as GM  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--K", type=int, default=31)
    ap.add_argument("--w0", type=int, default=0)
    ap.add_argument("--s", type=int, default=0)
    ap.add_argument("--t", type=int, default=0)
    ap.add_argument("--L", type=int, default=0)
    ap.add_argument("--card", default="cardnetwrk")
    ap.add_argument("--no-line6", action="store_true")
    ap.add_argument("--no-byte20", action="store_true")
    ap.add_argument("--byte-ub", action="store_true")
    ap.add_argument("--line-cuts", action="store_true")
    args = ap.parse_args()
    cube = {k: v for k, v in (("w0", args.w0), ("s", args.s), ("t", args.t), ("L", args.L)) if v}
    m = GM.build(K=args.K, cube=cube, line6=not args.no_line6, byte20=not args.no_byte20,
                 card=args.card, tseitin=True, byte_ub=args.byte_ub,
                 line_cuts=args.line_cuts)
    with open(args.out, "w", encoding="ascii", newline="\n") as f:
        f.write("p cnf %d %d\n" % (m["nvars"], len(m["clauses"])))
        for c in m["clauses"]:
            f.write(" ".join(map(str, c)) + " 0\n")
    meta = {"out": args.out, "cube": cube, "nvars": m["nvars"], "nclauses": len(m["clauses"]),
            "meta": m["meta"]}
    print(json.dumps({k: meta[k] for k in ("out", "cube", "nvars", "nclauses")}))
    with open(args.out + ".meta.json", "w") as f:
        json.dump(meta, f, indent=2)


if __name__ == "__main__":
    main()
