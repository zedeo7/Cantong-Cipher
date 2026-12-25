"""G3.7 P3 helpers.

Sound layered linear oracle and the byte-activity HiGHS master.

Master layers are 0..3: S0 = supp(x), S1 = supp(M0 x), S2 = supp(M1 M0 x),
S3 = supp(M2 M1 M0 x) (pre-sigma).  For any subset T of layers and supports
(S_i : i in T), let
    W_T = { x : supp(L_i x) is a subset of S_i for all i in T }.
Every real word x with those contained supports lies in W_T.  Hence W_T={0}
gives a sound no-good cut on the variables a_i[p], i in T.
If T contains both 0 and 3 and the exact minimum of wt(L0 x)+wt(L3 x) over
W_T\\{0} is >30, the same no-good cut is sound for the K<=30 problem.
"""
from __future__ import annotations

import itertools
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REVIEW = HERE.parents[1]
G3 = REVIEW / "g3"
G36 = G3 / "g36_decomp"
for p in (G3 / "_pydeps", G3 / "bit", G3 / "bit_milp2", G36):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import highspy
import spec_lambda as SL


def line_index_sets():
    def idx(mode, line, n):
        if mode == 0:
            return 16 * n + 4 * (line >> 2) + (line & 3)
        if mode == 1:
            return 16 * (line >> 2) + 4 * n + (line & 3)
        return 16 * (line >> 2) + 4 * (line & 3) + n
    return [[[idx(layer, q, n) for n in range(4)] for q in range(16)]
            for layer in range(3)]


LINE_INDEX = line_index_sets()


def tensor_translation(d):
    da, db, dc = (d >> 4) & 3, (d >> 2) & 3, d & 3
    p = [0] * 64
    for i in range(64):
        a, b, c = (i >> 4) & 3, (i >> 2) & 3, i & 3
        p[i] = 16 * ((a + da) & 3) + 4 * ((b + db) & 3) + ((c + dc) & 3)
    return p


TRANSLATIONS = [tensor_translation(d) for d in range(64)]


def translate_support(S, p):
    return tuple(sorted(p[i] for i in S))


def bit_columns_for_map(start, end):
    """512 output masks (over layer-end bits) for unit input bits of layer-start."""
    cols = []
    for byte in range(64):
        for bit in range(8):
            v = [0] * 64
            v[byte] = 1 << bit
            for mode in range(start, end):
                v = SL.mode_apply(v, mode)
            m = 0
            for j, z in enumerate(v):
                m |= z << (8 * j)
            cols.append(m)
    return cols


class LayeredOracle:
    """Exact GF(2) rank/weight oracle for a subset of the four layers."""

    def __init__(self):
        self.cols = {(i, j): bit_columns_for_map(i, j)
                     for i in range(4) for j in range(i + 1, 4)}
        self.rows = {}
        for (i, j), cols in self.cols.items():
            r = [0] * 512
            for cidx, c in enumerate(cols):
                while c:
                    lb = c & -c
                    r[lb.bit_length() - 1] |= 1 << cidx
                    c ^= lb
            self.rows[(i, j)] = r

    def subspace(self, layers, supports):
        """Basis of W_T as integers in layer-min bit coordinates."""
        layers = tuple(sorted(layers))
        first = layers[0]
        Sin = supports[first]
        pos = [8 * b + k for b in Sin for k in range(8)]
        n = len(pos)
        piv = {}
        for last in layers[1:]:
            allowed = set(supports[last])
            rows = self.rows[(first, last)]
            for j in range(512):
                if (j >> 3) in allowed:
                    continue
                full = rows[j]
                r = 0
                for q, srcbit in enumerate(pos):
                    if (full >> srcbit) & 1:
                        r |= 1 << q
                while r:
                    p = r.bit_length() - 1
                    qv = piv.get(p)
                    if qv is None:
                        piv[p] = r
                        break
                    r ^= qv
        dim = n - len(piv)
        if dim == 0:
            return 0, []
        for p in sorted(piv):
            rp = piv[p]
            for qv in list(piv):
                if qv != p and ((piv[qv] >> p) & 1):
                    piv[qv] ^= rp
        free = [p for p in range(n) if p not in piv]
        basis = []
        for f in free:
            mask = 1 << f
            for p, rp in piv.items():
                if (rp >> f) & 1:
                    mask |= 1 << p
            fullmask = 0
            for q, srcbit in enumerate(pos):
                if (mask >> q) & 1:
                    fullmask |= 1 << srcbit
            basis.append(fullmask)
        return dim, basis

    def apply_map(self, start, end, xmask):
        cols = self.cols[(start, end)]
        y = 0
        while xmask:
            lb = xmask & -xmask
            y ^= cols[lb.bit_length() - 1]
            xmask ^= lb
        return y

    def min_weight(self, start, end, basis, stop_at=30, cap_enum=24):
        """Exact min wt(layer-start)+wt(layer-end) over span(basis), Gray code.

        Returns (best, best_x, exhaustive).  If dim>cap_enum the call refuses
        and returns (None,0,False); the caller must record OPEN.
        """
        d = len(basis)
        if d == 0:
            return None, 0, True
        if d > cap_enum:
            return None, 0, False
        by = [self.apply_map(start, end, b) for b in basis]
        x = 0
        y = 0
        best = 10 ** 9
        bx = 0
        for g in range(1, 1 << d):
            b = (g & -g).bit_length() - 1
            x ^= basis[b]
            y ^= by[b]
            w = x.bit_count() + y.bit_count()
            if w < best:
                best = w
                bx = x
                if stop_at is not None and best <= stop_at:
                    return best, bx, False
        return best, bx, True


def all_layer_subsets():
    return [s for k in (2, 3, 4) for s in itertools.combinations(range(4), k)]


def provenance_of_subsets():
    return {s: f"layers_{''.join(map(str, s))}" for s in all_layer_subsets()}


class Master:
    def __init__(self, threads=4, seed=1):
        h = highspy.Highs()
        h.setOptionValue("output_flag", False)
        h.setOptionValue("threads", threads)
        h.setOptionValue("random_seed", seed)
        self.h = h
        self.cell = []
        for layer in range(4):
            self.cell.append([
                h.addVariable(lb=0, ub=1, obj=(1 if layer in (0, 3) else 0),
                              type=highspy.HighsVarType.kInteger,
                              name=f"a{layer}_{p:02d}")
                for p in range(64)
            ])
        self.z = []
        for layer in range(3):
            self.z.append([
                h.addVariable(lb=0, ub=1, obj=0,
                              type=highspy.HighsVarType.kInteger,
                              name=f"z{layer}_{q:02d}")
                for q in range(16)
            ])
        h.changeColBounds(self.cell[0][0].index, 1, 1)
        for layer in range(3):
            for q in range(16):
                sz = self.z[layer][q]
                ins = [self.cell[layer][p] for p in LINE_INDEX[layer][q]]
                outs = [self.cell[layer + 1][p] for p in LINE_INDEX[layer][q]]
                for v in ins + outs:
                    h.addConstr(v - sz <= 0)
                h.addConstr(sum(ins) + sum(outs) - 5 * sz >= 0)
        h.addConstr(sum(self.cell[0]) + sum(self.cell[3]) >= 20)
        h.addConstr(sum(self.cell[0]) + sum(self.cell[3]) <= 30)

    def add_support_cut(self, layer_supports):
        """layer_supports: dict layer -> iterable bytes."""
        S = [(layer, tuple(sorted(ps))) for layer, ps in layer_supports.items()]
        expr = sum(self.cell[layer][p] for layer, ps in S for p in ps)
        rhs = sum(len(ps) for _, ps in S) - 1
        self.h.addConstr(expr <= rhs)

    def solve(self, time_limit=60.0):
        self.h.setOptionValue("time_limit", float(time_limit))
        self.h.run()
        st = self.h.modelStatusToString(self.h.getModelStatus())
        info = self.h.getInfo()
        vals = list(self.h.getSolution().col_value) if st == "Optimal" else None
        supports = None
        if vals is not None:
            supports = tuple(tuple(p for p in range(64)
                                   if vals[self.cell[layer][p].index] > 0.5)
                             for layer in range(4))
        return st, info, supports
