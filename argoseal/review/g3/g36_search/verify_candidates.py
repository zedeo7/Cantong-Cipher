"""Independent recheck of every P6 best candidate / any claimed <32 hit.

Checks the P6 model (independent_spec) and, for the top candidates, the two
earlier independent SPEC implementations as a third/fourth opinion.  Only
reads other branches; writes verification_*.json in this directory.
"""
from __future__ import annotations
import glob, importlib.util, json, sys
from pathlib import Path
import independent_spec as S

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent.parent


def load_mod(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def check_with_old(xb, yb):
    out = {}
    try:
        bm = load_mod("old_bit_model_g33", HERE.parent / "bit/bit_model.py")
        out["g33_bit_model"] = (bm.lam(xb) == yb)
    except Exception as e:
        out["g33_bit_model"] = f"error: {e}"
    try:
        li = load_mod("old_lambda_independent_g32", HERE.parent / "branch_independent/lambda_independent.py")
        out["branch_independent"] = (li.lam(xb) == yb)
    except Exception as e:
        out["branch_independent"] = f"error: {e}"
    return out


def verify_record(d, check_old=False):
    xb = list(bytes.fromhex(d["x_hex"]))
    yb = list(bytes.fromhex(d["y_hex"]))
    x = int.from_bytes(bytes(xb), "little")
    y_from_spec = S.lam_mask(x)
    y_bytes = S.lam_bytes(xb)
    y_supplied = int.from_bytes(bytes(yb), "little")
    wt_x, wt_y = x.bit_count(), y_supplied.bit_count()
    res = {
        "x_hex": d["x_hex"], "y_hex": d["y_hex"],
        "spec_bytes_recomputed_equal": y_bytes == yb,
        "spec_mask_recomputed_equal": y_from_spec == y_supplied,
        "wt_bit_x": wt_x, "wt_bit_y": wt_y, "sum_bit": wt_x + wt_y,
        "wt_byte_x": sum(1 for a in xb if a), "wt_byte_y": sum(1 for a in yb if a),
        "byte_sum": sum(1 for a in xb if a) + sum(1 for a in yb if a),
        "x_byte0_nonzero": xb[0] != 0, "ok": (y_bytes == yb and y_from_spec == y_supplied and wt_x + wt_y == d.get("f", wt_x + wt_y) and wt_x > 0),
    }
    if check_old:
        res["old_implementations"] = check_with_old(xb, yb)
    return res


if __name__ == "__main__":
    files = sorted(set(glob.glob(str(HERE / "*_best.json")) + glob.glob(str(HERE / "HIT*.json"))))
    rows = []
    for fp in files:
        try:
            if "test" in Path(fp).name.lower():
                continue
            d = json.load(open(fp, encoding="utf-8"))
            if "x_hex" not in d or "y_hex" not in d:
                continue
            if int.from_bytes(bytes.fromhex(d["x_hex"]), "little") != 0:
                rows.append((d.get("f", 10**9), fp, d))
        except Exception as e:
            print("skip", fp, e)
    rows.sort(key=lambda t: (t[0], t[1]))
    verified = []
    for i, (f, fp, d) in enumerate(rows):
        check_old = i < 8        # top candidates get the two old implementations too
        r = verify_record(d, check_old=check_old)
        r["source_file"] = fp
        verified.append(r)
        print(Path(fp).name, "sum", r["sum_bit"], "wt", r["wt_bit_x"], r["wt_bit_y"],
              "bytes", r["wt_byte_x"], r["wt_byte_y"], "ok", r["ok"], r.get("old_implementations", ""))
    best = min((r["sum_bit"] for r in verified), default=None)
    out = {"n_candidates": len(verified), "best_sum_bit": best, "any_below_32": bool(best is not None and best < 32),
           "all_top_recomputed_ok": all(r["ok"] for r in verified[:8]), "candidates": verified}
    (HERE / "verification_candidates.json").write_text(json.dumps(out, indent=2))
    print("SUMMARY", {k: out[k] for k in out if k != "candidates"})
