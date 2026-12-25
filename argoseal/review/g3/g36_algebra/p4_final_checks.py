"""Small, read-only checks of P4 artifacts (no large search).

Checks the 43 recorded activity patterns, verifies their GF(256) realizability
witnesses, and exhausts the 255 nonzero scalar multiples of each witness.
Also records the known weight-32 witness profile.  Writes p4_final_checks.json.
"""
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import g36_algebra_core as core

sys.stdout.reconfigure(encoding="utf-8")
HERE = Path(__file__).resolve().parent


def layer_states(x):
    states = [list(x)]
    for mode in (0, 1, 2):
        states.append(core.mode_apply(states[-1], mode))
    return states


def support_masks(x):
    return [sorted(i for i, v in enumerate(s) if v) for s in layer_states(x)]


def main():
    assert core.selftest()
    out = {"core_selftest": True}
    w32hex = ("080e0002000000000000000000000000"
              "0e0a0200000000000000000000000000"
              "0002080e000000000000000000000000"
              "02000e0a000000000000000000000000")
    w32 = list(bytes.fromhex(w32hex))
    states = layer_states(w32)
    out["known_witness_32"] = {
        "x_hex": w32hex,
        "supports": [[i for i, v in enumerate(s) if v] for s in states],
        "byte_weights": [core.wt(s) for s in states],
        "bit_weights_layers": [core.bitwt(s) for s in states],
        "bitwt_x": core.bitwt(w32),
        "bitwt_lambda_x": core.bitwt(core.lam(w32)),
        "sum_bit": core.bitwt(w32) + core.bitwt(core.lam(w32)),
    }
    assert out["known_witness_32"]["sum_bit"] == 32

    d = json.loads((HERE / "activity_enum_w20.json").read_text(encoding="utf-8"))
    pats = d["patterns"]
    out["activity_enum_meta"] = {k: d[k] for k in d if k != "patterns"}
    out["recorded_patterns"] = len(pats)
    out["all_s0_plus_s3_eq20"] = all(
        len(p["supports"][0]) + len(p["supports"][3]) == 20 for p in pats)
    out["all_wlog_0_in_S0"] = all(0 in p["supports"][0] for p in pats)
    tuple_keys = [tuple(tuple(s) for s in p["supports"]) for p in pats]
    out["distinct_support_tuples"] = len(set(tuple_keys))
    out["realizable_patterns"] = sum(bool(p["realizable"]) for p in pats)
    out["dim_distribution"] = dict(sorted(Counter(p["dim"] for p in pats).items()))
    out["realizable_dim_distribution"] = dict(sorted(Counter(
        p["dim"] for p in pats if p["realizable"]).items()))

    observed = set(tuple_keys)
    for label, w in [("witness32", w32)]:
        key = tuple(tuple(s) for s in support_masks(w))
        out[label + "_profile_enumerated"] = key in observed

    checked = []
    min_by_pattern = []
    failures = []
    for no, p in enumerate(pats, 1):
        S = p["supports"]
        rec = {"index": no, "s": [len(s) for s in S],
               "realizable": p["realizable"], "dim": p["dim"]}
        if p["realizable"]:
            x = list(bytes.fromhex(p["info"]["x_hex"]))
            got = support_masks(x)
            ok = (got == S) and (len(x) == 64)
            rec["witness_support_ok"] = ok
            if not ok:
                failures.append(no)
            # One GF(256)-dimensional solution space: all nonzero vectors are
            # the 255 nonzero scalar multiples of this witness.
            best = None
            for c in range(1, 256):
                xc = [core.MULT[c][v] for v in x]
                if support_masks(xc) != S:
                    failures.append((no, "scalar_support", c))
                    break
                b = core.bitwt(xc) + core.bitwt(core.lam(xc))
                if best is None or b < best[0]:
                    best = (b, c, bytes(xc).hex())
            rec["scalar_orbit_size"] = 255
            rec["scalar_orbit_min_bit_sum"] = best[0]
            rec["scalar_orbit_min_scalar"] = best[1]
            rec["scalar_orbit_min_x_hex"] = best[2]
            rec["bitwt_at_stored_witness"] = core.bitwt(x) + core.bitwt(core.lam(x))
            min_by_pattern.append((best[0], no, rec["s"], best[2]))
        checked.append(rec)
    out["checked"] = checked
    out["failures"] = failures
    out["realizable_orbits_min_bit_sum_distribution"] = dict(sorted(Counter(
        rec["scalar_orbit_min_bit_sum"] for rec in checked if rec["realizable"]).items()))
    out["best_realizable_pattern_orbit"] = min(min_by_pattern) if min_by_pattern else None
    (HERE / "p4_final_checks.json").write_text(
        json.dumps(out, indent=1), encoding="utf-8")
    print(json.dumps({k: v for k, v in out.items() if k != "checked"}, indent=1))
    print("checked realizable details:")
    for rec in checked:
        if rec["realizable"]:
            print(rec["index"], rec["s"], rec["witness_support_ok"],
                  rec["scalar_orbit_min_bit_sum"], "at witness", rec["bitwt_at_stored_witness"])


if __name__ == "__main__":
    main()
