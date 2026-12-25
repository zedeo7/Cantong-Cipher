#!/usr/bin/env python3
"""Render Markdown/console summaries from results/matrix.csv (stdlib only)."""
import csv
import collections
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
ROWS = list(csv.DictReader((ROOT / "results" / "matrix.csv").open(encoding="utf-8")))
for r in ROWS:
    r["size"] = int(r["size"])
    r["raw_bytes"] = int(r["raw_bytes"])
    r["comp_bytes"] = int(r["comp_bytes"])
    r["ratio"] = float(r["ratio"])
    r["comp_ms"] = float(r["comp_ms"])
    r["decomp_ms"] = float(r["decomp_ms"])
    r["peak_heap_mib"] = float(r["peak_heap_mib"])

IDX = {(r["corpus"], r["size"], r["method"]): r for r in ROWS}
CORPORA = []
for r in ROWS:
    if r["corpus"] not in CORPORA:
        CORPORA.append(r["corpus"])
SIZES = sorted({r["size"] for r in ROWS})
METHODS = []
for r in ROWS:
    if r["method"] not in METHODS:
        METHODS.append(r["method"])
SINGLE = [m for m in METHODS if m in (
    "raw", "flate-6", "flate-9", "zstd-3", "zstd-9", "zstd-19",
    "brotli-6", "brotli-9", "brotli-11", "xz-0", "xz-3", "xz-6", "xz-9")]


def fmt_size(n):
    if n >= 1 << 20:
        return f"{n/(1<<20):.2f} MiB"
    if n >= 1 << 10:
        return f"{n/(1<<10):.1f} KiB"
    return f"{n} B"


def table(headers, rows):
    out = ["| " + " | ".join(headers) + " |",
           "|" + "|".join(["---"] * len(headers)) + "|"]
    for row in rows:
        out.append("| " + " | ".join(str(x) for x in row) + " |")
    return "\n".join(out)


def summary():
    print("## Aggregate over all %d corpus/size cases\n" % (len(CORPORA) * len(SIZES)))
    headers = ["method", "total comp ratio", "sum comp ms", "sum decomp ms", "max peak MiB", "wins among single"]
    out = []
    for m in METHODS:
        rs = [r for r in ROWS if r["method"] == m]
        if not rs:
            continue
        raw = sum(r["raw_bytes"] for r in rs)
        comp = sum(r["comp_bytes"] for r in rs)
        wins = 0
        if m in SINGLE:
            for c in CORPORA:
                for s in SIZES:
                    best = min(IDX[(c, s, x)]["comp_bytes"] for x in SINGLE)
                    if IDX[(c, s, m)]["comp_bytes"] == best:
                        wins += 1
        out.append([m, f"{raw/comp:.3f}x ({comp/raw:.4f})",
                    f"{sum(r['comp_ms'] for r in rs):.0f}",
                    f"{sum(r['decomp_ms'] for r in rs):.0f}",
                    f"{max(r['peak_heap_mib'] for r in rs):.1f}", wins])
    print(table(headers, out))
    print()


def ratio_table(size, methods=None, corpora=None):
    methods = methods or SINGLE
    corpora = corpora or CORPORA
    print(f"### Ratio (compressed/raw, smaller is better) at {fmt_size(size)}\n")
    headers = ["corpus"] + methods
    out = []
    for c in corpora:
        vals = [c]
        for m in methods:
            r = IDX.get((c, size, m))
            vals.append("—" if r is None else f"{r['ratio']:.4f}")
        out.append(vals)
    print(table(headers, out))
    print()


def metric_table(size, metric, methods, corpora=None, digits=1, suffix=""):
    corpora = corpora or CORPORA
    names = {"comp_ms": "compress ms", "decomp_ms": "decompress ms", "peak_heap_mib": "peak heap MiB"}
    print(f"### {names[metric]} at {fmt_size(size)}\n")
    headers = ["corpus"] + methods
    out = []
    for c in corpora:
        vals = [c]
        for m in methods:
            r = IDX.get((c, size, m))
            vals.append("—" if r is None else f"{r[metric]:.{digits}f}{suffix}")
        out.append(vals)
    print(table(headers, out))
    print()


def auto_table(size):
    print(f"### Auto portfolio / block-size comparison at {fmt_size(size)}\n")
    print("Cells: ratio / compress ms / peak MiB. `picks` = codecs chosen for auto-block-8MiB.\n")
    headers = ["corpus", "auto-whole", "block-4MiB", "block-8MiB", "block-16MiB", "zstd-19", "best single (ratio)", "picks 8MiB"]
    out = []
    for c in CORPORA:
        def cell(m):
            r = IDX.get((c, size, m))
            if not r:
                return "—"
            return f"{r['ratio']:.4f} / {r['comp_ms']:.0f} / {r['peak_heap_mib']:.0f}"
        best_m = min(SINGLE, key=lambda x: IDX[(c, size, x)]["comp_bytes"])
        picks = IDX[(c, size, "auto-block-8MiB")]["selected"]
        short = []
        for p in picks.split(" | "):
            nm = p.split(":")[0]
            if not short or short[-1] != nm:
                short.append(nm)
        out.append([c, cell("auto-whole"), cell("auto-block-4MiB"), cell("auto-block-8MiB"),
                    cell("auto-block-16MiB"), cell("zstd-19"),
                    f"{best_m} {IDX[(c,size,best_m)]['ratio']:.4f}", "+".join(short)])
    print(table(headers, out))
    print()


def peaks(size):
    methods = ["zstd-3", "zstd-9", "zstd-19", "brotli-9", "brotli-11", "xz-3", "xz-6", "xz-9",
               "auto-whole", "auto-block-8MiB"]
    metric_table(size, "peak_heap_mib", methods, digits=0)


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "summary"
    if cmd == "summary":
        summary()
    elif cmd == "ratio":
        ratio_table(int(sys.argv[2]), sys.argv[3].split(",") if len(sys.argv) > 3 else None)
    elif cmd == "time":
        metric_table(int(sys.argv[2]), "comp_ms", sys.argv[3].split(","), digits=1)
    elif cmd == "dec":
        metric_table(int(sys.argv[2]), "decomp_ms", sys.argv[3].split(","), digits=2)
    elif cmd == "peak":
        peaks(int(sys.argv[2]))
    elif cmd == "auto":
        auto_table(int(sys.argv[2]))
    else:
        raise SystemExit("usage: analyze.py summary|ratio N [m,...]|time N m,..|dec N m,..|peak N|auto N")
