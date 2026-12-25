#!/usr/bin/env python3
"""Compare this writer's K19 CNF builder with referee2's corrected builder."""
import importlib.util
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(ROOT, "review", "g3", "_pydeps"))
import activity_solver

refpath = os.path.join(ROOT, "review", "g3", "referee2", "corrected_activity_cnf.py")
spec = importlib.util.spec_from_file_location("referee2_corrected", refpath)
ref = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ref)

ours, ourtop, meta = activity_solver.build(19, "totalizer", True)
theirs, theirtop = ref.build(19)
out = {
    "ours_vars": ourtop,
    "referee_vars": theirtop,
    "ours_clauses": len(ours),
    "referee_clauses": len(theirs),
    "exact_clause_list_equal": ours == theirs,
    "same_vars": ourtop == theirtop,
    "ours_first_clause": ours[0],
    "ours_last_clause": ours[-1],
    "referee_path": "review/g3/referee2/corrected_activity_cnf.py",
    "referee_source_sha256": __import__("hashlib").sha256(open(refpath, "rb").read()).hexdigest(),
    "line_stats": meta["line_stats"],
}
with open(os.path.join(HERE, "crosscheck_referee2_build.json"), "w", encoding="utf-8") as f:
    json.dump(out, f, indent=2)
print(json.dumps(out, indent=2))
