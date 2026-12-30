#!/usr/bin/env python3
"""G3.11 T6: z3 exact XOR-differential trail model for raw C20 (ChaCha).

State differences are lists of 32 Bool bits per word.  Each 32-bit modular
addition contributes its exact xdp+ weight

    wt = #{j in [0,30] : NOT(alpha_j = beta_j = gamma_j)}

(arx_ddt.py of G3.9, validated exhaustively w=4 / random w=32), and the
validity condition (XOR-difference triple must have xdp+ > 0) is the
simplified local rule verified against the 6-state DFA of G3.9:

    d_i := alpha_i xor beta_i xor gamma_i
    (V1) d_0 = 0
    (V2) for i=1..31: if (alpha,b,g)_{i-1} = 000 then d_i = 0
                      if (alpha,b,g)_{i-1} = 111 then d_i = 1

Search: for a weight budget W (pseudoboolean sum of the per-bit indicators
<= W) ask z3 SAT.  The first SAT W gives min trail weight W (all previous
W-1 UNSAT).  Trivial all-zero difference is excluded by Or(input bits).

Scope: raw C20, r rounds where a round is a column round (4 QRs) for odd r
and diagonal round for even r; r=1 = 4 QR, r=2 = 8 QR (column + diagonal),
matching the ChaCha literature convention used for "2-round trail 2^-24".

Writes g311_<tag>.json.  Only reads G3.9 code (arx_ddt.py) for cross-check.
"""
import argparse
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
DEP = r"C:\Users\Administrator\Documents\deepseek-harness\default-workspace\请假侠\_g311_deps"
if DEP not in sys.path:
    sys.path.insert(0, DEP)
import z3  # noqa: E402


def xor3(a, b, c):
    # z3.Xor is binary in z3py 5.5 (extra arguments are ignored); nest explicitly.
    return z3.Xor(z3.Xor(a, b), c)


sys.path.insert(0, r"C:\Users\Administrator\Documents\deepseek-harness\default-workspace\请假侠\argoseal\review\g39_trails")
try:
    import arx_ddt as G39  # noqa: E402
except Exception:  # noqa: BLE001
    G39 = None


class Model:
    def __init__(self, rounds, single_bit=False):
        self.rounds = rounds
        self.s = z3.Solver()
        self.weights = []      # Bool indicators: 1 = contributes weight 1
        self.additions = []    # (alpha, beta, gamma) Bool bit lists
        self.nvar = 0
        self.t0 = time.time()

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

    def rot(self, x, n):
        return [x[(i - n) % 32] for i in range(32)]

    def add_diff(self, a, b):
        g = self.word("g")
        # weights (i=0..30) and validity (i=0..31)
        for i in range(31):
            w = self.b("w")
            self.s.add(w == z3.Not(z3.And(a[i] == b[i], b[i] == g[i])))
            self.weights.append(w)
        self.s.add(z3.Not(xor3(a[0], b[0], g[0])))
        for i in range(1, 32):
            pa = z3.And(z3.Not(a[i - 1]), z3.Not(b[i - 1]), z3.Not(g[i - 1]))
            po = z3.And(a[i - 1], b[i - 1], g[i - 1])
            d = xor3(a[i], b[i], g[i])
            self.s.add(z3.Implies(pa, z3.Not(d)))
            self.s.add(z3.Implies(po, d))
        self.additions.append((a, b, g))
        return g

    def qr(self, a, b, c, d):
        a2 = self.add_diff(a, b)
        d2 = self.rot(self.xor(d, a2), 16)
        c2 = self.add_diff(c, d2)
        b2 = self.rot(self.xor(b, c2), 12)
        a3 = self.add_diff(a2, b2)
        d3 = self.rot(self.xor(d2, a3), 8)
        c3 = self.add_diff(c2, d3)
        b3 = self.rot(self.xor(b2, c3), 7)
        return a3, b3, c3, d3

    def build(self):
        st = [self.word("in") for _ in range(16)]
        # NB: the round loops reassign entries of st in place; keep a copy so
        # that self.inp stays the *initial* difference (bug fixed in G3.11).
        self.inp = list(st)
        # exclude the all-zero input difference
        self.s.add(z3.Or([b for w in st for b in w]))
        for r in range(self.rounds):
            if r % 2 == 0:  # column round
                for i in range(4):
                    st[i], st[i + 4], st[i + 8], st[i + 12] = self.qr(
                        st[i], st[i + 4], st[i + 8], st[i + 12])
            else:  # diagonal round
                for i in range(4):
                    a = i
                    b = 4 + ((i + 1) & 3)
                    c = 8 + ((i + 2) & 3)
                    d = 12 + ((i + 3) & 3)
                    st[a], st[b], st[c], st[d] = self.qr(st[a], st[b], st[c], st[d])
        self.out = st

    def pb_le(self, W):
        return z3.PbLe([(w, 1) for w in self.weights], W)


def words_to_hex(bits, model):
    words = []
    for w in range(16):
        v = 0
        for i in range(32):
            if z3.is_true(model.eval(bits[w][i], model_completion=True)):
                v |= 1 << i
        words.append(v)
    return "".join("%08x" % v for v in words)


def weight_of(gamma_bits, model):
    """closed-form weight of one addition from evaluated alpha,beta,gamma"""
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rounds", type=int, default=1)
    ap.add_argument("--wmin", type=int, default=0)
    ap.add_argument("--wmax", type=int, default=40)
    ap.add_argument("--timeout-ms", type=int, default=120000, help="per weight-budget check")
    ap.add_argument("--tag", default=None)
    ap.add_argument("--single-bit", action="store_true")
    ap.add_argument("--single-bit-out", action="store_true")
    args = ap.parse_args()
    tag = args.tag or ("r%d" % args.rounds) + ("_singlebit" if args.single_bit else "") + (
        "_sbo" if args.single_bit_out else "")
    t0 = time.time()
    M = Model(args.rounds, args.single_bit)
    M.build()
    if args.single_bit:
        M.s.add(z3.PbEq([(b, 1) for w in M.inp for b in w], 1))
    if args.single_bit_out:
        M.s.add(z3.PbEq([(b, 1) for w in M.out for b in w], 1))
    out = {"schema": "g311-z3-c20-trails-v1", "rounds": args.rounds, "single_bit": args.single_bit,
           "weight_model": "sum_{additions} #{j<=30: not(a_j=b_j=g_j)}; validity local rule V1/V2",
           "nvars_named": M.nvar, "n_additions": len(M.additions),
           "n_weight_indicators": len(M.weights),
           "build_seconds": round(time.time() - t0, 2),
           "checks": [], "interpretation": []}
    path = os.path.join(HERE, "g311_%s.json" % tag)
    sat_w = None
    try:
        for W in range(args.wmin, args.wmax + 1):
            M.s.push()
            M.s.add(M.pb_le(W))
            M.s.set("timeout", args.timeout_ms)
            t1 = time.time()
            res = M.s.check()
            dt = time.time() - t1
            model_here = M.s.model() if res == z3.sat else None
            # IMPORTANT: pop the temporary weight bound after every check.
            # Without this the bounds accumulate (bug found & fixed in G3.11).
            M.s.pop()
            r = {"W": W, "result": str(res), "seconds": round(dt, 2)}
            print("W=%d -> %s (%.1fs)" % (W, res, dt), flush=True)
            if res == z3.sat:
                model = model_here
                ih = words_to_hex(M.inp, model)
                oh = words_to_hex(M.out, model)
                r["input_hex"] = ih
                r["output_hex"] = oh
                # exact per-addition weights from the evaluated bits (closed form)
                wsum = 0
                ok_valid = True
                addw = []
                for (a, b, g) in M.additions:
                    av = sum((1 << i) for i in range(32)
                             if z3.is_true(model.eval(a[i], model_completion=True)))
                    bv = sum((1 << i) for i in range(32)
                             if z3.is_true(model.eval(b[i], model_completion=True)))
                    gv = sum((1 << i) for i in range(32)
                             if z3.is_true(model.eval(g[i], model_completion=True)))
                    if G39 is not None:
                        ew = G39.exact_weight(32, av, bv, gv)
                    else:
                        ew = None
                    if ew is None:
                        ok_valid = False
                        ew = -1
                    addw.append(ew)
                    wsum += max(ew, 0)
                r["weight_recomputed_closed_form"] = wsum
                r["all_additions_valid_closed_form"] = ok_valid
                r["per_addition_weights"] = addw
                out["checks"].append(r)
                sat_w = W
                out["candidate"] = r
                break
            out["checks"].append(r)
            if res == z3.unsat:
                continue
            # unknown/timeout: record and stop (do not treat as UNSAT)
            break
        if sat_w is not None:
            out["min_weight_found"] = sat_w
            out["proved_lower_bound"] = sat_w  # UNSAT for 0..sat_w-1 in prior rows (if all were unsat)
            out["prior_all_unsat"] = all(c["result"] == "unsat" for c in out["checks"][:-1])
            out["interpretation"] = [
                "min_weight_found = first SAT W; it is a lower bound on no trail only via the UNSAT rows for smaller W.",
                "a SAT witness is a trail in the standard XOR-differential trail model (product of xdp+); it is NOT a differential distinguisher or a security bound for 20 rounds.",
                "r<=3 reduced rounds only; no extrapolation to 20 rounds."]
    finally:
        out["wall_seconds"] = round(time.time() - t0, 2)
        out["z3_version"] = z3.get_version_string()
        with open(path, "w", encoding="utf-8") as f:
            json.dump(out, f, indent=1)
        print("wrote", path, "wall", out["wall_seconds"])


if __name__ == "__main__":
    main()
