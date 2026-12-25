"""Exact GF(2) support oracle for G3.6 P3 (Benders subproblem).

Object: Lambda = sigma o (M mode2) o (M mode1) o (M mode0), 64 bytes = 512 bits.

For a pair of byte-support sets (S,T) define the GF(2) subspace

    W(S,T) = { x in F2^512 : x_i = 0 for i not in S,
                             (Lambda x)_j = 0 for j not in T }.

Every real word x with byte-supports S,T lies in W(S,T).  For |S|+|T| <= 31
the subspace is usually {0}; deciding W(S,T)={0} is pure Gaussian
elimination over GF(2).  When W(S,T) is nonzero and small we enumerate all
its elements exactly (Gray code) and return the true minimum of
wt_bit(x)+wt_bit(Lambda x) over W(S,T)\\{0}.  That is the exact linear
subproblem: it either gives a real witness of weight <=31 or proves that no
word with these endpoint supports has bit weight <=31.

The bit matrix is loaded from the audited G3.4 column table
(review/g3/bit/bit_model.py, COLS) and cross-checked against the independent
SPEC implementation in review/g3/bit_milp2/spec_lambda.py.
"""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
G3 = HERE.parent
sys.path.insert(0, str(G3 / "_pydeps"))
sys.path.insert(0, str(G3 / "bit"))


def _load_cols():
    import bit_model as BM
    return list(BM.COLS)


class Oracle:
    def __init__(self, cols=None, crosscheck=True):
        self.cols = list(cols) if cols is not None else _load_cols()
        assert len(self.cols) == 512
        # rows[j] bit i = coefficient of x_i in output bit j
        rows = [0] * 512
        for i, c in enumerate(self.cols):
            while c:
                l = c & -c
                j = l.bit_length() - 1
                rows[j] |= 1 << i
                c ^= l
        self.rows = rows
        self._chunk = [[(rows[j] >> (8 * i)) & 0xFF for i in range(64)]
                       for j in range(512)]
        self.crosscheck = None
        if crosscheck:
            self._crosscheck()

    def _crosscheck(self):
        sys.path.insert(0, str(G3 / "bit_milp2"))
        import spec_lambda as SL
        import random
        rng = random.Random(20261225)
        ok = True
        for _ in range(8):
            xm = rng.getrandbits(512)
            ym = 0
            t = xm
            while t:
                l = t & -t
                ym ^= self.cols[l.bit_length() - 1]
                t ^= l
            xb = list(xm.to_bytes(64, "little"))
            yb = SL.lam(xb)
            ym2 = int.from_bytes(bytes(yb), "little")
            if ym != ym2:
                ok = False
        x = list(SL.witness32())
        y = SL.lam(x)
        if (SL.bit_weight(x), SL.bit_weight(y)) != (22, 10):
            ok = False
        if int.from_bytes(bytes(x), "little") != 0 and \
                self.apply(int.from_bytes(bytes(x), "little")) != int.from_bytes(bytes(y), "little"):
            ok = False
        self.crosscheck = ok
        assert ok, "column table does not match independent SPEC implementation"

    def apply(self, xm):
        y = 0
        t = xm
        while t:
            l = t & -t
            y ^= self.cols[l.bit_length() - 1]
            t ^= l
        return y

    # ---------- core: subspace for a byte-support pair ----------
    def subspace(self, S, T):
        """Return (dim, basis) with basis = list of 512-bit ints spanning W(S,T)."""
        cols_in_S = [8 * i + b for i in S for b in range(8)]
        n = len(cols_in_S)
        # compressed variable p <-> cols_in_S[p]
        piv = {}
        chunk = self._chunk
        Tset = set(T)
        for j in range(512):
            if (j >> 3) in Tset:
                continue
            r = 0
            cj = chunk[j]
            for p, c in enumerate(cols_in_S):
                if cj[c >> 3] & (1 << (c & 7)):
                    r |= 1 << p
            while r:
                p = r.bit_length() - 1
                q = piv.get(p)
                if q is None:
                    piv[p] = r
                    break
                r ^= q
        dim = n - len(piv)
        if dim == 0:
            return 0, []
        # reduced row echelon
        for p in sorted(piv):
            rp = piv[p]
            for q in list(piv):
                if q != p and ((piv[q] >> p) & 1):
                    piv[q] ^= rp
        free = [p for p in range(n) if p not in piv]
        basis = []
        for f in free:
            v = 1 << f
            for q, rq in piv.items():
                if (rq >> f) & 1:
                    v |= 1 << q
            # expand compressed -> full 512-bit input mask
            xm = 0
            t = v
            while t:
                l = t & -t
                xm |= 1 << cols_in_S[l.bit_length() - 1]
                t ^= l
            basis.append(xm)
        assert len(basis) == dim
        return dim, basis

    def min_weight(self, basis, stop_at=None):
        """Exact min of wt(x)+wt(Lambda x) over nonzero span(basis) by Gray code.

        Returns (best, best_x, exhaustive_bool).  With stop_at, early exit when
        best <= stop_at (a witness is then returned)."""
        d = len(basis)
        if d == 0:
            return None, 0, True
        by = [self.apply(b) for b in basis]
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


def support_of_mask(xm):
    """Byte support and byte weights of a 512-bit mask."""
    S = []
    w = []
    for i in range(64):
        b = (xm >> (8 * i)) & 0xFF
        if b:
            S.append(i)
            w.append(b.bit_count())
    return S, w


if __name__ == "__main__":
    sys.path.insert(0, str(G3 / "bit_milp2"))
    import spec_lambda as SL
    o = Oracle()
    print("crosscheck vs independent spec:", o.crosscheck)
    x = list(SL.witness32())
    y = SL.lam(x)
    xm = int.from_bytes(bytes(x), "little")
    ym = int.from_bytes(bytes(y), "little")
    S, wx = support_of_mask(xm)
    T, wy = support_of_mask(ym)
    t = time.time()
    d, basis = o.subspace(S, T)
    print("witness32 supports", len(S), len(T), "S", S, "T", T)
    print("dim W(S,T) =", d, "time", round(time.time() - t, 3))
    if d <= 22:
        t = time.time()
        w, bx, ex = o.min_weight(basis, stop_at=31)
        print("min weight over W:", w, "explicit weight check",
              bx.bit_count() + o.apply(bx).bit_count(), "time", round(time.time() - t, 3))
    # all-zero check
    print("empty pair dim", o.subspace([], [])[0])
    print("single-byte pairs dims:", o.subspace([0], [0])[0], o.subspace([0, 1], [2])[0])
