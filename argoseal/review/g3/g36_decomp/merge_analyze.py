"""Merge the three G3.6 P3 Benders runs, compute coverage statistics.

Reads run_{A,B,C}_state.json (written by master_benders.py), unions all cut
rows (support-pair subcubes) and reports per-run and union statistics.
Writes merged_cuts.json / merged_stats.json.
"""
from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent


def canon(S, U):
    """Canonical representative of a support pair under the 64 simultaneous
    tensor translations (master-coordinate action)."""
    from master_benders import TRANSLATIONS, translate_set
    best = None
    for p in TRANSLATIONS:
        key = (translate_set(S, p), translate_set(U, p))
        if best is None or key < best:
            best = key
    return best


def main():
    runs = {}
    union = {}
    allrows = []
    for tag in ("run_A", "run_B", "run_C"):
        sp = HERE / f"{tag}_state.json"
        if not sp.exists():
            print("missing", sp)
            continue
        st = json.loads(sp.read_text(encoding="utf-8"))
        runs[tag] = {"iters": st.get("iters"), "elapsed_s": st.get("elapsed_s"),
                     "final": st.get("final"), "n_cut_rows": len(st["cuts"]),
                     "kinds": st.get("kinds"), "cut_stats": st.get("cut_stats"),
                     "open_pairs": len(st.get("open_pairs", []))}
        for S, U, kind in st["cuts"]:
            key = (tuple(S), tuple(U))
            if key not in union:
                union[key] = kind
            allrows.append(key)

    stats = {"runs": runs, "union_distinct_pairs": len(union),
             "total_rows_with_duplicates": len(allrows)}
    by_sum = Counter(len(S) + len(U) for S, U in union)
    by_st = Counter((len(S), len(U)) for S, U in union)
    stats["by_sum"] = {str(k): v for k, v in sorted(by_sum.items())}
    stats["by_st"] = {f"{s}+{t}": v for (s, t), v in sorted(by_st.items())}
    kinds = Counter(union.values())
    stats["union_kinds"] = dict(kinds)

    # orbit classes
    orbs = {}
    for S, U in union:
        c = canon(S, U)
        orbs.setdefault(c, 0)
        orbs[c] += 1
    stats["orbit_classes"] = len(orbs)
    osize = Counter(orbs.values())
    stats["orbit_size_distribution"] = {str(k): v for k, v in sorted(osize.items())}
    stats["pairs_covered_by_union"] = len(union)

    # Overlap between runs
    def keyset(tag):
        st = json.loads((HERE / f"{tag}_state.json").read_text(encoding="utf-8"))
        return set((tuple(S), tuple(U)) for S, U, _ in st["cuts"])
    try:
        ka, kb, kc = keyset("run_A"), keyset("run_B"), keyset("run_C")
        stats["overlap"] = {"A&B": len(ka & kb), "A&C": len(ka & kc),
                            "B&C": len(kb & kc), "A&B&C": len(ka & kb & kc)}
    except Exception as e:  # noqa: BLE001
        stats["overlap_error"] = repr(e)

    out_cuts = [[list(S), list(U), union[(S, U)]] for S, U in union]
    (HERE / "merged_cuts.json").write_text(json.dumps(out_cuts), encoding="utf-8")
    (HERE / "merged_stats.json").write_text(json.dumps(stats, indent=2), encoding="utf-8")
    print(json.dumps(stats, indent=2))


if __name__ == "__main__":
    main()
