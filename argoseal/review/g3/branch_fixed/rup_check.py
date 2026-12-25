#!/usr/bin/env python3
"""Independent RUP (not RAT) proof checker for DRUP/DRAT-style proofs.

For each non-deletion line C, assert all literals of C false, enqueue active
unit clauses, and run unit propagation over occurrence lists.  The line is
accepted only if this propagation derives a contradiction.  A deletion removes
one currently active clause with the same set of literals.  An empty clause
must be derived.  This script never uses RAT.
"""
import hashlib
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))


def norm(c):
    return tuple(sorted(set(c)))


def read_cnf(path):
    n = None
    clauses = []
    declared = None
    with open(path, encoding="ascii") as f:
        for line in f:
            if line.startswith("p "):
                fields = line.split()
                n = int(fields[2])
                declared = int(fields[3])
                continue
            if not line.strip() or line.startswith("c"):
                continue
            a = list(map(int, line.split()))
            if not a or a[-1] != 0:
                raise ValueError("unterminated CNF clause")
            clauses.append(norm(a[:-1]))
    if n is None or declared != len(clauses):
        raise ValueError((n, declared, len(clauses)))
    return n, clauses


class RupChecker:
    def __init__(self, nvars, clauses):
        self.n = nvars
        self.clauses = []
        self.active = []
        self.occ = {}
        self.keys = {}
        self.units = []
        self.val = [0] * (nvars + 1)
        self.trail = []
        self.stats = {
            "checks": 0, "tautology_lines": 0, "added": 0, "deleted": 0,
            "delete_missing": 0, "propagations": 0, "clause_visits": 0,
            "literal_checks": 0,
        }
        for c in clauses:
            self.add(c)

    def add(self, c):
        cid = len(self.clauses)
        self.clauses.append(c)
        self.active.append(True)
        self.keys.setdefault(c, []).append(cid)
        for lit in c:
            self.occ.setdefault(lit, []).append(cid)
        if len(c) == 1:
            self.units.append(cid)
        return cid

    def enqueue(self, lit):
        v = abs(lit)
        if v < 1 or v > self.n:
            raise ValueError("literal out of declared range: %r" % (lit,))
        s = 1 if lit > 0 else -1
        if self.val[v] == 0:
            self.val[v] = s
            self.trail.append(lit)
            return True
        return self.val[v] == s

    def clear(self):
        for lit in self.trail:
            self.val[abs(lit)] = 0
        self.trail.clear()

    def rup(self, c):
        self.stats["checks"] += 1
        if any(-lit in c for lit in c):
            self.stats["tautology_lines"] += 1
            return True
        ok = True
        for lit in c:
            if not self.enqueue(-lit):
                ok = False
                break
        if ok:
            for cid in self.units:
                if self.active[cid] and not self.enqueue(self.clauses[cid][0]):
                    ok = False
                    break
        if not ok:
            self.clear()
            return True
        q = 0
        while q < len(self.trail) and ok:
            true_lit = self.trail[q]
            q += 1
            false_lit = -true_lit
            for cid in self.occ.get(false_lit, ()):
                if not self.active[cid]:
                    continue
                self.stats["clause_visits"] += 1
                clause = self.clauses[cid]
                unassigned = 0
                last = 0
                satisfied = False
                for x in clause:
                    self.stats["literal_checks"] += 1
                    s = self.val[abs(x)]
                    if s == 0:
                        unassigned += 1
                        last = x
                        if unassigned > 1:
                            break
                    elif (s == 1) == (x > 0):
                        satisfied = True
                        break
                if satisfied or unassigned > 1:
                    continue
                if unassigned == 0:
                    ok = False
                    break
                self.stats["propagations"] += 1
                if not self.enqueue(last):
                    ok = False
                    break
        self.clear()
        return not ok

    def delete(self, c):
        ids = self.keys.get(c, [])
        while ids:
            cid = ids.pop()
            if self.active[cid]:
                self.active[cid] = False
                self.stats["deleted"] += 1
                return
        self.stats["delete_missing"] += 1


def check(cnf_path, proof_path):
    t0 = time.time()
    n, clauses = read_cnf(cnf_path)
    checker = RupChecker(n, clauses)
    proof_lines = 0
    empty = False
    failed = None
    with open(proof_path, encoding="ascii", errors="strict") as f:
        for proof_lines, line in enumerate(f, 1):
            a = line.split()
            if not a or a[0] == "c":
                continue
            if a[0] == "d":
                if a[-1] != "0":
                    raise ValueError("unterminated deletion at proof line %d" % proof_lines)
                checker.delete(norm(map(int, a[1:-1])))
                continue
            if a[-1] != "0":
                raise ValueError("unterminated addition at proof line %d" % proof_lines)
            c = norm(map(int, a[:-1]))
            if not checker.rup(c):
                failed = {"proof_line": proof_lines, "clause": list(c)}
                break
            if len(c) == 0:
                empty = True
                break
            checker.add(c)
            checker.stats["added"] += 1
    return {
        "verified": bool(empty and failed is None),
        "proof_lines_read": proof_lines,
        "cnf_vars": n,
        "cnf_clauses": len(clauses),
        "cnf_sha256": hashlib.sha256(open(cnf_path, "rb").read()).hexdigest(),
        "proof_sha256": hashlib.sha256(open(proof_path, "rb").read()).hexdigest(),
        **checker.stats,
        "failed": failed,
        "elapsed_s": round(time.time() - t0, 3),
        "checker": "review/g3/branch_fixed/rup_check.py (RUP only)",
    }


if __name__ == "__main__":
    if len(sys.argv) not in (3, 4):
        raise SystemExit("usage: rup_check.py CNF PROOF [JSON_OUT]")
    out = check(sys.argv[1], sys.argv[2])
    print(json.dumps(out, indent=2))
    if len(sys.argv) == 4:
        with open(sys.argv[3], "w", encoding="utf-8") as f:
            json.dump(out, f, indent=2)
    raise SystemExit(0 if out["verified"] else 1)
