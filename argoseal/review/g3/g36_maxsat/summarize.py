#!/usr/bin/env python3
"""Collect G3.6 P2 main-wave results into runs_summary.json and a Markdown table."""
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent

STATIC = {
    "p2_h1e_g3": ("layered_H1E.wcnf", "g3", False, False, 0),
    "p2_h1e_g3_adapt": ("layered_H1E.wcnf", "g3", True, False, 0),
    "p2_h1e_g42_adapt_minz": ("layered_H1E.wcnf", "glucose42", True, True, 0),
    "p2_h1e_cadical195": ("layered_H1E.wcnf", "cadical195", False, False, 0),
    "p2_h0_g3_adapt": ("layered_H0.wcnf", "g3", True, False, 0),
    "p2_h0_cadical195": ("layered_H0.wcnf", "cadical195", False, False, 0),
    "p2_flate_g3_adapt": ("flat_D0E.wcnf", "g3", True, False, 0),
    "p2_h1e_g3_trim1": ("layered_H1E.wcnf", "g3", False, False, 1),
}


def load_progress(tag):
    p = HERE / (tag + ".progress.jsonl")
    recs = []
    if p.exists():
        for line in p.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line:
                try:
                    recs.append(json.loads(line))
                except Exception:
                    pass
    return recs


def summarize_rc2(tag):
    try:
        r = json.loads((HERE / (tag + ".result.json")).read_text(encoding="utf-8"))
    except Exception:
        r = {}
    recs = load_progress(tag)
    cores = [x for x in recs if x.get("type") == "core"]
    ticks = [x for x in recs if x.get("type") == "tick"]
    status = r.get("status")
    if status in (None, "STARTED"):
        status = "KILLED_BY_LAUNCHER"
    out = {"tag": tag, "solver": r.get("solver"), "wcnf": Path(r.get("wcnf", "")).name,
           "adapt": r.get("adapt"), "minz": r.get("minz"), "trim": r.get("trim"),
           "status": status,
           "lb": r.get("lb") if r.get("lb") is not None else (cores[-1]["lb"] if cores else None),
           "iterations": r.get("iterations") if r.get("iterations") is not None else len(cores),
           "wall_s": r.get("wall_s") if r.get("wall_s") is not None else
                     (round(recs[-1]["t"], 1) if recs else None),
           "timer_fired": any(x.get("type") == "timer_fire" for x in recs),
           "n_cores_recorded": len(cores),
           "first_core_t": cores[0]["t"] if cores else None,
           "last_core_t": cores[-1]["t"] if cores else None,
           "max_core_len": max((c.get("core_len", 0) for c in cores), default=None),
           "lb_at_last_core": cores[-1]["lb"] if cores else None,
           "last_tick_t": ticks[-1]["t"] if ticks else None,
           "last_tick_lb": ticks[-1]["lb"] if ticks else None,
           "optimum": r.get("optimum"), "sum_bit": r.get("sum_bit"),
           "x_hex": r.get("x_hex")}
    if tag in STATIC:
        w, sv, ad, mz, tr = STATIC[tag]
        out.update({"wcnf": w, "solver": sv, "adapt": ad, "minz": mz, "trim": tr})
    if r.get("last_model"):
        out["last_model"] = r["last_model"]
    # compact LB trajectory (lb, t) for selected milestone iterations
    out["lb_trajectory"] = [[c["lb"], c["t"]] for c in cores]
    return out


def summarize_dec(tag):
    r = json.loads((HERE / (tag + ".result.json")).read_text(encoding="utf-8"))
    st = r.get("status")
    if st == "STARTED":
        st = "KILLED_BY_LAUNCHER"
    out = {"tag": tag, "solver": r.get("solver"), "cnf": Path(r.get("cnf", "")).name,
           "status": st, "wall_s": r.get("wall_s"),
           "solver_time_s": r.get("solver_time_s"), "sum_bit": r.get("sum_bit"),
           "wt_x": r.get("wt_x"), "wt_y": r.get("wt_y"), "x_hex": r.get("x_hex"),
           "with_proof": r.get("with_proof"), "proof_bytes": r.get("proof_bytes")}
    return out


def main():
    s = {"rc2": [], "decision": []}
    for p in sorted(HERE.glob("p2_h*.result.json")) + sorted(HERE.glob("p2_flat*.result.json")):
        if p.name.endswith(".result.json"):
            s["rc2"].append(summarize_rc2(p.name[:-len(".result.json")]))
    for p in sorted(HERE.glob("p2_dec_*.result.json")):
        s["decision"].append(summarize_dec(p.name[:-len(".result.json")]))
    (HERE / "runs_summary.json").write_text(json.dumps(s, indent=2), encoding="utf-8")

    lines = ["| tag | solver | status | lb | iters | wall s | max core | last core t |",
             "|---|---|---|---:|---:|---:|---:|---:|"]
    for x in s["rc2"]:
        lines.append("| %s | %s | %s | %s | %s | %s | %s | %s |" % (
            x["tag"], x["solver"], x["status"], x["lb"], x["iterations"], x["wall_s"],
            x["max_core_len"], x["last_core_t"]))
    lines += ["", "| decision tag | solver | status | wall s | sum_bit |", "|---|---|---|---:|---:|"]
    for x in s["decision"]:
        lines.append("| %s | %s | %s | %s | %s |" % (x["tag"], x["solver"], x["status"],
                                                     x["wall_s"], x["sum_bit"]))
    md = "\n".join(lines) + "\n"
    (HERE / "runs_summary.md").write_text(md, encoding="utf-8")
    print(md)


if __name__ == "__main__":
    main()
