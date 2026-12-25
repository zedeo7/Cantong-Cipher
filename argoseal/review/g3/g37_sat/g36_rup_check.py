#!/usr/bin/env python3
"""Independent DRUP (RUP) proof checker for the G3.6 P1 CaDiCaL proofs.

Reads a DIMACS CNF (the *exact* formula given to CaDiCaL) and a text DRUP proof
(one clause per line ending in 0; lines starting with 'd ' are deletions).
Every non-deletion line must be RUP w.r.t. the current clause database: negate
all its literals, unit-propagate; a conflict proves the clause.  Deletions are
counted and ignored (keeping deleted clauses only makes RUP checking stronger,
so ignoring deletions is sound).  Success requires the empty clause to be
derived.  No solver is consulted; only the two input files.

Watched-literal unit propagation, pure Python.
"""
import argparse
import json
import sys
import time


def parse_dimacs(path):
    nvars = 0
    clauses = []
    with open(path, "r", encoding="ascii") as f:
        for line in f:
            if not line or line[0] in "c%\n":
                continue
            if line.startswith("p "):
                parts = line.split()
                nvars = int(parts[2])
                continue
            lits = [int(x) for x in line.split()]
            if not lits:
                continue
            if lits[-1] != 0:
                raise ValueError("clause not 0-terminated: " + line[:80])
            clauses.append(lits[:-1])
    return nvars, clauses


class RUP:
    def __init__(self, nvars, clauses):
        self.nvars = nvars
        self.clauses = []
        self.watch = [[] for _ in range(2 * (nvars + 2))]
        self.assign = [0] * (nvars + 1)
        self.trail = []
        self.qhead = 0
        self.ok = True
        # set when unit propagation alone derives a conflict from the current DB:
        # the formula is then already UNSAT and every later clause is trivially RUP.
        self.unsat_by_prop = False
        for c in clauses:
            self.add(c)
        if self.ok and not self.propagate():
            self.ok = False
            self.unsat_by_prop = True

    @staticmethod
    def widx(l):
        return (abs(l) << 1) | (0 if l > 0 else 1)

    def value(self, l):
        a = self.assign[abs(l)]
        return a if l > 0 else -a

    def enqueue(self, l):
        v = abs(l)
        a = 1 if l > 0 else -1
        cur = self.assign[v]
        if cur == 0:
            self.assign[v] = a
            self.trail.append(l)
            return True
        return cur == a

    def propagate(self):
        assign = self.assign
        clauses = self.clauses
        watch = self.watch
        trail = self.trail
        while self.qhead < len(trail):
            p = trail[self.qhead]
            self.qhead += 1
            ws = watch[self.widx(-p)]
            i = 0
            while i < len(ws):
                ci = ws[i]
                c = clauses[ci]
                # ensure c[1] is the watched literal -p
                if c[1] != -p:
                    if c[0] == -p:
                        c[0], c[1] = c[1], c[0]
                    else:
                        # stale watch entry (should not happen); drop it
                        ws[i] = ws[-1]
                        ws.pop()
                        continue
                other = c[0]
                a = assign[abs(other)]
                oval = a if other > 0 else -a
                if oval == 1:
                    i += 1
                    continue
                found = False
                for k in range(2, len(c)):
                    x = c[k]
                    ax = assign[abs(x)]
                    xval = ax if x > 0 else -ax
                    if xval != -1:
                        c[1], c[k] = c[k], c[1]
                        watch[self.widx(c[1])].append(ci)
                        ws[i] = ws[-1]
                        ws.pop()
                        found = True
                        break
                if found:
                    continue
                if oval == -1:
                    return False
                if not self.enqueue(other):
                    return False
                i += 1
        return True

    def add(self, c):
        if not self.ok:
            return
        if len(c) == 0:
            self.ok = False
            return
        ci = len(self.clauses)
        self.clauses.append(c)
        if len(c) == 1:
            if not self.enqueue(c[0]):
                self.ok = False
                self.unsat_by_prop = True
            return
        self.watch[self.widx(c[0])].append(ci)
        self.watch[self.widx(c[1])].append(ci)

    def check_and_add(self, c):
        """Return True iff c is RUP w.r.t. current database; add c if RUP."""
        if not self.ok:
            return False
        if self.unsat_by_prop:
            return True
        mark = len(self.trail)
        qmark = self.qhead
        conflict = False
        for l in c:
            if not self.enqueue(-l):
                conflict = True
                break
        if not conflict:
            conflict = not self.propagate()
        # undo temporary assignments
        assign = self.assign
        for lit in self.trail[mark:]:
            assign[abs(lit)] = 0
        del self.trail[mark:]
        self.qhead = len(self.trail)
        if not conflict:
            return False
        self.add(c)
        if self.ok and not self.propagate():
            self.ok = False
            self.unsat_by_prop = True
        return True


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cnf", required=True)
    ap.add_argument("--proof", required=True)
    ap.add_argument("--out", default="")
    ap.add_argument("--max-lines", type=int, default=0)
    args = ap.parse_args()
    t0 = time.time()
    nvars, clauses = parse_dimacs(args.cnf)
    r = RUP(nvars, clauses)
    out = {"cnf": args.cnf, "proof": args.proof, "nvars": nvars, "base_clauses": len(clauses),
           "base_ok": r.ok}
    if not r.ok:
        out.update({"pass": bool(r.unsat_by_prop),
                    "reason": "base formula already UNSAT under unit propagation"})
        print(json.dumps(out))
        if args.out:
            with open(args.out, "w") as f:
                json.dump(out, f, indent=2)
        return 1
    n_add = 0
    n_del = 0
    n_rup = 0
    n_lines = 0
    empty_derived = False
    error = None
    with open(args.proof, "r", encoding="ascii", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            n_lines += 1
            if args.max_lines and n_lines > args.max_lines:
                error = "max_lines reached"
                break
            if line.startswith("d "):
                n_del += 1
                continue
            try:
                lits = [int(x) for x in line.split()]
            except ValueError:
                error = "unparsable line %d: %s" % (n_lines, line[:100])
                break
            if not lits or lits[-1] != 0:
                error = "non 0-terminated line %d" % n_lines
                break
            c = lits[:-1]
            n_add += 1
            if not r.check_and_add(c):
                error = "clause at line %d is NOT RUP: %s" % (n_lines, line[:200])
                break
            n_rup += 1
            if len(c) == 0:
                empty_derived = True
                break
            if r.unsat_by_prop:
                empty_derived = True  # clause DB + unit propagation conflict
                break
            if n_add % 20000 == 0:
                print("progress lines=%d add=%d elapsed=%.1fs" % (n_lines, n_add, time.time() - t0),
                      flush=True)
    out.update({"lines_read": n_lines, "additions": n_add, "deletions_ignored": n_del,
                "rup_checked": n_rup, "empty_clause_derived": empty_derived,
                "error": error, "seconds": round(time.time() - t0, 2),
                "unsat_by_unit_propagation": bool(r.unsat_by_prop),
                "pass": bool(empty_derived and error is None)})
    print(json.dumps(out))
    if args.out:
        with open(args.out, "w") as f:
            json.dump(out, f, indent=2)
    return 0 if out["pass"] else 1


if __name__ == "__main__":
    sys.exit(main())
