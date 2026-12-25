#!/usr/bin/env python3
"""Build and solve the corrected 48-line activity relaxation for Lambda.

Computation graph fixed here:
    a0 --mode 0--> a1 --mode 1--> a2 --mode 2--> a3.
Layer l uses mode l only.  These are activity variables (one bit per byte
cell), not the actual GF(256) state.  SAT therefore gives only a support
pattern; UNSAT of this relaxation would be a valid lower bound.
"""
import argparse
import hashlib
import json
import os
import sys
import time
from datetime import datetime

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "review", "g3", "_pydeps"))
from pysat.card import CardEnc, EncType
from pysat.solvers import Solver
try:
    # Optional, analysis-only CryptoMiniSat wheel supplied by branch_independent.
    _CMS_DEPS = os.path.join(ROOT, "review", "g3", "branch_independent", "_deps")
    if os.path.isdir(_CMS_DEPS):
        os.add_dll_directory(_CMS_DEPS)
        sys.path.insert(0, _CMS_DEPS)
    import pycryptosat  # type: ignore
except Exception as _e:
    pycryptosat = None
    _pycryptosat_import_error = repr(_e)


def ids(mode, line):
    """Four cell indices of one line; each cell is 16*i + 4*j + k."""
    if mode == 0:
        return [16 * n + 4 * (line >> 2) + (line & 3) for n in range(4)]
    if mode == 1:
        return [16 * (line >> 2) + 4 * n + (line & 3) for n in range(4)]
    if mode == 2:
        return [16 * (line >> 2) + 4 * (line & 3) + n for n in range(4)]
    raise ValueError(mode)


def allowed_line(s, t):
    """MDS necessary condition for input/output byte activities of a line."""
    return (s == 0 and t == 0) or (s > 0 and t > 0 and s + t >= 5)


def build(K, encoding="totalizer", fix0=True, add_input_nonzero=True):
    """Return (clauses, top, metadata), with activity vars 1+64*l+i."""
    assert K >= 0
    if encoding.startswith("zline_"):
        return build_zline(K, encoding[len("zline_"):], fix0, add_input_nonzero)
    top = 256
    clauses = []
    line_stats = {"line_groups": 0, "blocking_clauses": 0,
                  "allowed_assignments_per_line": 0, "blocked_assignments_per_line": 0}
    if fix0:
        clauses.append([1])
    elif add_input_nonzero:
        clauses.append(list(range(1, 65)))

    for l in range(3):
        mode = l
        for line in range(16):
            ii = ids(mode, line)
            v = [1 + l * 64 + i for i in ii]
            o = [1 + (l + 1) * 64 + i for i in ii]
            allv = v + o
            a = 0
            b = 0
            for mask in range(256):
                # mask bit 0..3: input line activity; bit 4..7: output.
                s = (mask & 15).bit_count()
                t = (mask >> 4).bit_count()
                if allowed_line(s, t):
                    a += 1
                    continue
                b += 1
                clauses.append([
                    -(allv[j] if ((mask >> j) & 1) else -allv[j])
                    for j in range(8)
                ])
            if a != 94 or b != 162:
                raise AssertionError((l, line, a, b))
            line_stats["line_groups"] += 1
            line_stats["blocking_clauses"] += b
            line_stats["allowed_assignments_per_line"] = a
            line_stats["blocked_assignments_per_line"] = b

    # Nonzero output.  With fix0, input nonzero is already unit [1].
    clauses.append(list(range(193, 257)))

    endpoint_lits = list(range(1, 65)) + list(range(193, 257))
    enc = CardEnc.atmost(
        lits=endpoint_lits,
        bound=K,
        top_id=top,
        encoding=getattr(EncType, encoding),
    )
    clauses += enc.clauses
    top = enc.nv
    metadata = {
        "K": K,
        "encoding": encoding,
        "fix0": fix0,
        "input_nonzero_clause": bool(fix0 or add_input_nonzero),
        "output_nonzero_clause": True,
        "activity_vars": 256,
        "num_original_clauses": len(clauses),
        "num_vars": top,
        "cardinality_clauses": len(enc.clauses),
        "line_stats": line_stats,
        "layer_mode_pairs": [[0, 0], [1, 1], [2, 2]],
        "forbidden_layer_mode_pairs": [[0, 1], [0, 2], [1, 0], [1, 2], [2, 0], [2, 1]],
    }
    return clauses, top, metadata


def build_zline(K, line_encoding="totalizer", fix0=True, add_input_nonzero=True):
    """Extension encoding: z_line=OR(cells), total line activity at least 5*z.

    Implication cell -> z plus AtLeast5(cells) when z=1 is equivalent to the
    Boolean MDS line predicate.  This is the direct CNF counterpart of the
    line-activity variable formulation used by the independent MILP check.
    """
    top = 256
    clauses = []
    if fix0:
        clauses.append([1])
    elif add_input_nonzero:
        clauses.append(list(range(1, 65)))
    for l in range(3):
        mode = l
        for line in range(16):
            ii = ids(mode, line)
            cells = [1 + l * 64 + i for i in ii] + [1 + (l + 1) * 64 + i for i in ii]
            top += 1
            zline = top
            for cell in cells:
                clauses.append([-cell, zline])
            # Conditional AtLeast5(cells) when z=1, encoded as the unweighted
            # cardinality AtLeast5(cells + five copies of -z).  If z=0 the five
            # -z copies already meet the bound; if z=1 they contribute nothing.
            enc = CardEnc.atleast(
                lits=cells + [-zline] * 5,
                bound=5,
                top_id=top,
                encoding=getattr(EncType, line_encoding),
            )
            clauses += enc.clauses
            top = enc.nv
    clauses.append(list(range(193, 257)))
    enc = CardEnc.atmost(
        lits=list(range(1, 65)) + list(range(193, 257)),
        bound=K,
        top_id=top,
        encoding=EncType.totalizer,
    )
    clauses += enc.clauses
    top = enc.nv
    return clauses, top, {
        "K": K,
        "encoding": "zline_" + line_encoding,
        "fix0": fix0,
        "input_nonzero_clause": bool(fix0 or add_input_nonzero),
        "output_nonzero_clause": True,
        "activity_vars": 256,
        "line_aux_vars": 48,
        "num_original_clauses": len(clauses),
        "num_vars": top,
        "cardinality_clauses": None,
        "line_stats": {"line_groups": 48, "line_aux_vars": 48,
                       "line_encoding": line_encoding, "atleast_bound": 5},
        "layer_mode_pairs": [[0, 0], [1, 1], [2, 2]],
        "forbidden_layer_mode_pairs": [[0, 1], [0, 2], [1, 0], [1, 2], [2, 0], [2, 1]],
        "note": "Extension encoding: cell->z and AtLeast5(cells + 5*(-z)); equivalent projection.",
    }


def validate_pattern(layers, K, fix0):
    """Independent Boolean check of the emitted four-layer support pattern."""
    ok = True
    detail = {"layer_weights": [sum(v) for v in layers], "violations": []}
    if fix0 and not layers[0][0]:
        ok = False
        detail["violations"].append("a0[0] is not 1")
    if sum(layers[0]) == 0 or sum(layers[3]) == 0:
        ok = False
        detail["violations"].append("zero endpoint")
    if sum(layers[0]) + sum(layers[3]) > K:
        ok = False
        detail["violations"].append("endpoint weight exceeds K")
    for l in range(3):
        for line in range(16):
            ii = ids(l, line)
            s = sum(layers[l][i] for i in ii)
            t = sum(layers[l + 1][i] for i in ii)
            if not allowed_line(s, t):
                ok = False
                detail["violations"].append([l, line, s, t])
    detail["violations"] = detail["violations"][:20]
    detail["satisfies_encoding"] = ok
    return ok, detail


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main():
    p = argparse.ArgumentParser()
    p.add_argument("tag")
    p.add_argument("--K", type=int, default=19)
    p.add_argument("--solver", default="cadical195")
    p.add_argument("--encoding", default="totalizer")
    p.add_argument("--nofix", action="store_true")
    p.add_argument("--no-proof", action="store_true")
    p.add_argument("--threads", type=int, default=1)
    args = p.parse_args()
    stem = os.path.join(HERE, args.tag)
    cnfpath = stem + ".cnf"
    resultpath = stem + ".result.json"
    if os.path.exists(resultpath):
        os.remove(resultpath)

    started = datetime.now().isoformat(timespec="seconds")
    t0 = time.time()
    clauses, top, meta = build(args.K, args.encoding, not args.nofix)
    with open(cnfpath, "w", encoding="ascii", newline="\n") as f:
        f.write("p cnf %d %d\n" % (top, len(clauses)))
        for c in clauses:
            f.write(" ".join(map(str, c)) + " 0\n")
    cnf_hash = sha256(cnfpath)
    out = {
        "tag": args.tag,
        "started_local": started,
        "solver_name": args.solver,
        "solver_python_class": None,
        "pysat_version": __import__("pysat").__version__,
        "python_version": sys.version,
        "with_proof": not args.no_proof,
        "cnf": os.path.basename(cnfpath),
        "cnf_sha256": cnf_hash,
        "cnf_bytes": os.path.getsize(cnfpath),
        **meta,
    }
    print("START " + json.dumps(out), flush=True)
    try:
        if args.solver == "cryptosat":
            if pycryptosat is None:
                raise RuntimeError("pycryptosat unavailable: " + _pycryptosat_import_error)
            if not args.no_proof:
                raise RuntimeError("CryptoMiniSat Python binding does not export DRUP")
            cms = pycryptosat.Solver(threads=args.threads, verbose=1)
            for c in clauses:
                cms.add_clause(c)
            sat, model = cms.solve()
            out["solver_python_class"] = "pycryptosat.Solver"
            out["cryptosat_version"] = getattr(pycryptosat, "__version__", "unknown")
            out["threads"] = args.threads
            if sat is True:
                out["result"] = "SAT"
                pos = {i for i in range(1, top + 1) if model[i]}
                layers = [
                    [1 if 1 + l * 64 + i in pos else 0 for i in range(64)]
                    for l in range(4)
                ]
                ok, detail = validate_pattern(layers, args.K, not args.nofix)
                out["pattern"] = {
                    "bits": ["".join(map(str, v)) for v in layers],
                    "layer_weights": detail["layer_weights"],
                    "endpoint_sum": detail["layer_weights"][0] + detail["layer_weights"][3],
                    "validation": detail,
                }
                if not ok:
                    raise AssertionError("SAT model violates the activity encoding")
            elif sat is False:
                out["result"] = "UNSAT"
                out["proof_note"] = (
                    "solver-reported only; pycryptosat binding exposes no proof. "
                    "A CaDiCaL rerun on the identical CNF is required for a DRUP."
                )
            else:
                out["result"] = "UNKNOWN"
            out["elapsed_s"] = round(time.time() - t0, 3)
            out["finished_local"] = datetime.now().isoformat(timespec="seconds")
            print("RESULT " + json.dumps(out), flush=True)
            with open(resultpath, "w", encoding="utf-8") as f:
                json.dump(out, f, indent=2)
            return 0

        with Solver(name=args.solver, with_proof=not args.no_proof) as S:
            out["solver_python_class"] = type(S.solver).__name__
            for c in clauses:
                S.add_clause(c)
            r = S.solve()
            if r is True:
                model = S.get_model()
                out["result"] = "SAT"
            elif r is False:
                out["result"] = "UNSAT"
            else:
                out["result"] = "UNKNOWN"
            if r is True:
                pos = {v for v in model if v > 0}
                layers = [
                    [1 if 1 + l * 64 + i in pos else 0 for i in range(64)]
                    for l in range(4)
                ]
                ok, detail = validate_pattern(layers, args.K, not args.nofix)
                out["pattern"] = {
                    "bits": ["".join(map(str, v)) for v in layers],
                    "layer_weights": detail["layer_weights"],
                    "endpoint_sum": detail["layer_weights"][0] + detail["layer_weights"][3],
                    "validation": detail,
                }
                if not ok:
                    raise AssertionError("SAT model violates the activity encoding")
            elif r is False and not args.no_proof:
                proof = S.get_proof()
                ppath = stem + ".drup"
                with open(ppath, "w", encoding="ascii", newline="\n") as f:
                    for line in proof:
                        f.write(line + "\n")
                out["proof"] = os.path.basename(ppath)
                out["proof_lines"] = len(proof)
                out["proof_sha256"] = sha256(ppath)
            try:
                out["solver_stats"] = S.accum_stats()
            except Exception as e:
                out["solver_stats_error"] = repr(e)
        out["elapsed_s"] = round(time.time() - t0, 3)
        out["finished_local"] = datetime.now().isoformat(timespec="seconds")
        print("RESULT " + json.dumps(out), flush=True)
    except Exception as e:
        out["result"] = "ERROR"
        out["error"] = repr(e)
        out["elapsed_s"] = round(time.time() - t0, 3)
        out["finished_local"] = datetime.now().isoformat(timespec="seconds")
        print("ERROR " + json.dumps(out), flush=True)
        with open(resultpath, "w", encoding="utf-8") as f:
            json.dump(out, f, indent=2)
        raise
    with open(resultpath, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
