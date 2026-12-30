#!/usr/bin/env python3
"""G3.11 T6 independent referee: rebuild the z3 XOR-differential trail model
from scratch and re-run selected weight-budget queries (raw C20).

We do NOT import z3_c20_trails.py or arx_ddt.py.  Uses the z3-solver wheel in
<workspace>/_g311_deps (5.5.0).  Every W query is made on a freshly built
solver, so no push/pop state can leak between budgets.
"""
import json, sys, time
from pathlib import Path

HERE = Path(__file__).resolve().parent
G311 = HERE.parent / "g311_trails"
OUT = HERE / "referee311_z3_result.json"
DEP = HERE.parents[2] / "_g311_deps"
sys.path.insert(0, str(DEP))
import z3

MASK = 0xFFFFFFFF


def xor3(a, b, c):
    # explicit nested binary Xor (z3py 5.5 binary Xor; avoids the old arity bug)
    return z3.Xor(z3.Xor(a, b), c)


class Model:
    def __init__(self, rounds):
        self.rounds = rounds
        self.s = z3.Solver()
        self.weights = []
        self.additions = []
        self.nvar = 0
        self.s.set("timeout", 120000)

    def b(self, name):
        self.nvar += 1
        return z3.Bool("%s_%d" % (name, self.nvar))

    def word(self, name):
        return [self.b(name) for _ in range(32)]

    def xor(self, x, y, name="x"):
        z = self.word(name)
        for i in range(32):
            self.s.add(z[i] == z3.Xor(x[i], y[i]))
        return z

    @staticmethod
    def rot(x, n):
        return [x[(i - n) % 32] for i in range(32)]

    def add_diff(self, a, b):
        g = self.word("g")
        for i in range(31):
            w = self.b("w")
            self.s.add(w == z3.Not(z3.And(a[i] == b[i], b[i] == g[i])))
            self.weights.append(w)
        # d_i = a_i xor b_i xor g_i ; d0 = 0
        self.s.add(z3.Not(xor3(a[0], b[0], g[0])))
        for i in range(1, 32):
            prev0 = z3.And(z3.Not(a[i - 1]), z3.Not(b[i - 1]), z3.Not(g[i - 1]))
            prev1 = z3.And(a[i - 1], b[i - 1], g[i - 1])
            d = xor3(a[i], b[i], g[i])
            self.s.add(z3.Implies(prev0, z3.Not(d)))
            self.s.add(z3.Implies(prev1, d))
        self.additions.append((a, b, g))
        return g

    def qr(self, a, b, c, d):
        a = self.add_diff(a, b)
        d = self.rot(self.xor(d, a), 16)
        c = self.add_diff(c, d)
        b = self.rot(self.xor(b, c), 12)
        a = self.add_diff(a, b)
        d = self.rot(self.xor(d, a), 8)
        c = self.add_diff(c, d)
        b = self.rot(self.xor(b, c), 7)
        return a, b, c, d

    def build(self, single_bit=False, single_bit_out=False):
        st = [self.word("in") for _ in range(16)]
        self.inp = [list(w) for w in st]
        self.s.add(z3.Or([b for w in st for b in w]))
        for r in range(self.rounds):
            if r % 2 == 0:
                for i in range(4):
                    st[i], st[i + 4], st[i + 8], st[i + 12] = self.qr(
                        st[i], st[i + 4], st[i + 8], st[i + 12])
            else:
                for i in range(4):
                    a, b, c, d = i, 4 + ((i + 1) & 3), 8 + ((i + 2) & 3), 12 + ((i + 3) & 3)
                    st[a], st[b], st[c], st[d] = self.qr(st[a], st[b], st[c], st[d])
        self.out = st
        if single_bit:
            self.s.add(z3.PbEq([(b, 1) for w in self.inp for b in w], 1))
        if single_bit_out:
            self.s.add(z3.PbEq([(b, 1) for w in self.out for b in w], 1))


def bits_to_word(bits, model):
    v = 0
    for i in range(32):
        if z3.is_true(model.eval(bits[i], model_completion=True)):
            v |= 1 << i
    return v


def hex_state(words, model):
    return "".join("%08x" % bits_to_word(w, model) for w in words)


def eval_additions(additions, model):
    """Evaluate the per-addition alpha,beta,gamma triples and their exact
    local validity/weight (independent formula from referee311_sim.py)."""
    rows = []
    total = 0
    for (a, b, g) in additions:
        av = bits_to_word(a, model)
        bv = bits_to_word(b, model)
        gv = bits_to_word(g, model)
        ok, wt = local_valid_weight(32, av, bv, gv)
        rows.append({"alpha": av, "beta": bv, "gamma": gv, "valid": ok, "weight": wt})
        total += wt
    return rows, total


def local_valid_weight(w, a, b, g):
    d = [((a >> i) & 1) ^ ((b >> i) & 1) ^ ((g >> i) & 1) for i in range(w)]
    ok = d[0] == 0
    for i in range(1, w):
        ta = (a >> (i - 1)) & 1
        tb = (b >> (i - 1)) & 1
        tg = (g >> (i - 1)) & 1
        if ta == tb == tg == 0 and d[i] != 0:
            ok = False
        if ta == tb == tg == 1 and d[i] != 1:
            ok = False
    wt = sum(0 if ((a >> j) & 1) == ((b >> j) & 1) == ((g >> j) & 1) else 1 for j in range(w - 1))
    return ok, wt


def run_query(rounds, single, single_out, W, timeout_ms=120000):
    t0 = time.time()
    m = Model(rounds)
    m.build(single_bit=single, single_bit_out=single_out)
    m.s.add(z3.PbLe([(w, 1) for w in m.weights], W))
    m.s.set("timeout", timeout_ms)
    t1 = time.time()
    res = m.s.check()
    dt = time.time() - t1
    out = {"rounds": rounds, "single_bit": single, "single_bit_out": single_out,
           "W": W, "result": str(res), "solve_seconds": round(dt, 3),
           "build_seconds": round(t1 - t0, 3), "n_additions": len(m.additions),
           "n_weight_indicators": len(m.weights)}
    if res == z3.sat:
        model = m.s.model()
        out["input_hex"] = hex_state(m.inp, model)
        out["output_hex"] = hex_state(m.out, model)
        rows, total = eval_additions(m.additions, model)
        out["per_addition_weights"] = [r["weight"] for r in rows]
        out["all_additions_valid"] = all(r["valid"] for r in rows)
        out["weight_recomputed_independent"] = total
        out["weight_equals_W"] = total == W
        out["additions_nonzero"] = [r for r in rows if r["weight"] or r["alpha"] or r["beta"] or r["gamma"]]
    out["total_seconds"] = round(time.time() - t0, 3)
    return out


def main():
    out = {"started_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
           "z3_version": z3.get_version_string(), "queries": []}
    plan = [
        (1, False, False, 0, 0, 60000),
        (1, True, False, 0, 2, 60000),
        (1, True, True, 0, 20, 60000),
        (2, False, False, 0, 2, 120000),
        (2, True, False, 0, 2, 120000),
        (3, False, False, 0, 3, 120000),
        (3, False, False, 4, 4, 90000),
    ]
    for (rounds, single, single_out, wmin, wmax, tms) in plan:
        for W in range(wmin, wmax + 1):
            q = run_query(rounds, single, single_out, W, tms)
            out["queries"].append(q)
            print("r=%d single=%s sbo=%s W=%d -> %s (%.2fs build %.2fs)%s" % (
                rounds, single, single_out, W, q["result"], q["solve_seconds"],
                q["build_seconds"], (" sum=%s valid=%s" % (q.get("weight_recomputed_independent"),
                                                         q.get("all_additions_valid"))) if q["result"] == "sat" else ""),
                  flush=True)
            # stop a family at first SAT for the exact-min queries, except we explicitly
            # still want W=0..20 single-bit-in/out (all UNSAT expected).
            if q["result"] == "sat" and not (single and single_out):
                break
            if q["result"] == "unknown":
                break
    out["finished_utc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    OUT.write_text(json.dumps(out, indent=2), encoding="utf-8")
    print("WROTE", OUT, flush=True)


if __name__ == "__main__":
    main()
