#!/usr/bin/env python3
"""G3.6 P2: build core-guided-MaxSAT WCNF instances for B_bit(Lambda).

Primary encoding: the 4-layer local GF(2) circuit of Lambda_tensor
(x = layer0, layer1 = M_mode0(x), layer2 = M_mode1(layer1),
 layer3 = M_mode2(layer2), y = sigma(layer3)).  1536 local GF(2) equations
= 3 modes x 16 lines x 4 rows x 8 output bits, each a Tseitin XOR chain in CNF.
The 1536 equations are exactly equivalent to the 512x512 GF(2) matrix of Lambda
(y is a byte permutation of layer3, so wt_bit(y) == wt_bit(layer3)).

Soft clauses (weight 1 each, 1024 in total), polarised so that an unsatisfied
soft clause is a bit equal to 1:
  * all 512 bits of layer 0 (= x)            -> unit clauses  [-b[0][i][k]]
  * all 512 bits of layer 3 (= sigma^-1(y))  -> unit clauses  [-b[3][i][k]]
so the MaxSAT cost == wt_bit(x) + wt_bit(Lambda x).

Hard constraints:
  * all Tseitin XOR clauses
  * WLOG  OR_k b[0][0][k]   (x_byte0 != 0)
Optional sound redundancies ("H1" / strong variant):
  * byte activity a[l][i] <-> OR_k b[l][i][k]
  * line activity z[l][q] <-> OR_{i in line} a[l][i]
  * byte MDS: z -> at least 5 of the 8 activity literals (all 70 4-subsets)
  * bit branch number: z -> sum of the 64 bits in the line >= 6 (ITotalizer)
  * B_byte >= 20: sum a[0][i] + sum a[3][i] >= 20

Secondary independent encoding ("flat"): direct 512x512 matrix, y_i =
XOR_{k in row_i} x_k, x_1..x_512 and y_1..y_512 are the 1024 soft literals.

Output: WCNF (DIMACS, hard weight = top), meta json with sha256, units list.
"""
import argparse
import hashlib
import itertools
import json
import os
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REVIEW = HERE.parent
DEPS = REVIEW / "_pydeps"
sys.path.insert(0, str(DEPS))
sys.path.insert(0, str(REVIEW / "bit_milp2"))
from spec_lambda import (M, MUL_SUPPORT, ids, lam, lam_layers, bit_weight,  # noqa: E402
                         byte_weight, witness32, layer3_to_y)

from pysat.card import CardEnc, EncType, ITotalizer  # noqa: E402
from pysat.formula import WCNF  # noqa: E402

# ---- layered variable numbering (1-based) ----
def B(l, i, k):
    return 1 + l * 512 + i * 8 + k

A_BASE = 2049
def A(l, i):
    return A_BASE + l * 64 + i

Z_BASE = A_BASE + 256
def Z(l, q):
    return Z_BASE + l * 16 + q

FIRST_AUX = Z_BASE + 48          # 2353
NPRIMARY_LAYERED = FIRST_AUX - 1  # 2352


class Builder:
    def __init__(self):
        self.hard = []
        self.nv = 0
        self.n_xor_eq = 0
        self.n_xor_gates = 0

    def fresh(self):
        self.nv += 1
        return self.nv

    def add(self, cl):
        self.hard.append([int(x) for x in cl])

    def xor2(self, a, b, z):
        """z <-> a XOR b, a,b,z positive literals."""
        self.add([-a, -b, -z])
        self.add([a, b, -z])
        self.add([a, -b, z])
        self.add([-a, b, z])
        self.n_xor_gates += 1

    def add_xor_eq(self, terms, out):
        """Encode XOR(terms) XOR out = 0 (out is a positive literal)."""
        acc = terms[0]
        for t in terms[1:]:
            z = self.fresh()
            self.xor2(acc, t, z)
            acc = z
        self.add([-acc, out])
        self.add([acc, -out])
        self.n_xor_eq += 1


def xor_terms_for_layer(l, q, r, k):
    """The input literals of equation (l,q,r,k): sum_c sum_j M[r][c]_{k,j} b[l][ii[c]][j]."""
    ii = ids(l, q)
    terms = []
    for c in range(4):
        mm = M[r][c]
        for j in MUL_SUPPORT[mm][k]:
            terms.append(B(l, ii[c], j))
    return terms


def build_layered(strong, even=False, nv_start=FIRST_AUX - 1):
    bd = Builder()
    bd.nv = nv_start
    for l in range(3):
        for q in range(16):
            for r in range(4):
                for k in range(8):
                    bd.add_xor_eq(xor_terms_for_layer(l, q, r, k), B(l + 1, ids(l, q)[r], k))
    # WLOG x_byte0 != 0
    bd.add([B(0, 0, k) for k in range(8)])
    counts = {"xor_eq": bd.n_xor_eq, "xor_gates": bd.n_xor_gates}
    if even:
        # P5: C_bit is an even code, so wt(x)+wt(Lambda x) is always even.  This
        # parity is implied by the XOR equations but is added explicitly as a
        # sound hard XOR constraint (XOR of the 1024 endpoint bits = 0).
        z = bd.fresh()
        bd.add_xor_eq([B(0, i, k) for i in range(64) for k in range(8)] +
                      [B(3, i, k) for i in range(64) for k in range(8)], z)
        bd.add([-z])
        counts["even_parity"] = True
        counts["xor_eq"] = bd.n_xor_eq
        counts["xor_gates"] = bd.n_xor_gates
    if strong:
        # byte activity  a <-> OR(bits)
        for l in range(4):
            for i in range(64):
                bits = [B(l, i, k) for k in range(8)]
                for b in bits:
                    bd.add([-b, A(l, i)])
                bd.add([-A(l, i)] + bits)
        # line activity z <-> OR(a_in)
        for l in range(3):
            for q in range(16):
                ii = ids(l, q)
                ain = [A(l, i) for i in ii]
                for a in ain:
                    bd.add([-a, Z(l, q)])
                bd.add([-Z(l, q)] + ain)
        # byte MDS: z -> every 4-subset of all8 contains a true activity literal
        nmds = 0
        for l in range(3):
            for q in range(16):
                ii = ids(l, q)
                all8 = [A(l, i) for i in ii] + [A(l + 1, i) for i in ii]
                for sub in itertools.combinations(all8, 4):
                    bd.add([-Z(l, q)] + list(sub))
                    nmds += 1
        counts["mds_clauses"] = nmds
        # bit branch number >= 6 on an active line, via ITotalizer ubound 6
        nline6 = 0
        for l in range(3):
            for q in range(16):
                ii = ids(l, q)
                allbits = [B(l, i, k) for i in ii for k in range(8)] + \
                          [B(l + 1, i, k) for i in ii for k in range(8)]
                tot = ITotalizer(lits=allbits, ubound=6, top_id=bd.nv)
                bd.nv = tot.top_id
                bd.hard.extend([list(c) for c in tot.cnf.clauses])
                # rhs[5] <-> at least 6 of the 64 bits are true
                bd.add([-Z(l, q), tot.rhs[5]])
                nline6 += 1
        counts["line6_blocks"] = nline6
        # B_byte >= 20 over the 128 endpoint byte activities
        lits = [A(0, i) for i in range(64)] + [A(3, i) for i in range(64)]
        cnfb = CardEnc.atleast(lits=lits, bound=20, top_id=bd.nv, encoding=EncType.totalizer)
        bd.nv = max(bd.nv, cnfb.nv)
        bd.hard.extend([list(c) for c in cnfb.clauses])
        counts["byte20_clauses"] = len(cnfb.clauses)
    return bd, counts


def build_flat(even=False):
    """Direct 512x512 matrix: y_i XOR_{k: A[i][k]=1} x_k = 0, Tseitin chains."""
    bd = Builder()
    # x_k = k (1..512), y_i = 512+i (513..1024)
    xb = lambda k: 1 + k
    yb = lambda i: 513 + i
    cols = []
    for k in range(512):
        e = [0] * 64
        e[k // 8] = 1 << (k % 8)
        y = lam(e)
        m = 0
        for i, v in enumerate(y):
            m |= v << (8 * i)
        cols.append(m)
    # WLOG x_byte0 != 0
    bd.add([xb(k) for k in range(8)])
    bd.nv = 1024
    for i in range(512):
        terms = [xb(k) for k in range(512) if (cols[k] >> i) & 1]
        assert len(terms) > 1
        bd.add_xor_eq(terms, yb(i))
    counts = {"xor_eq": bd.n_xor_eq, "xor_gates": bd.n_xor_gates, "row_weight_min": None}
    rws = [sum((cols[k] >> i) & 1 for k in range(512)) for i in range(512)]
    counts["row_weight_min"] = min(rws)
    counts["row_weight_max"] = max(rws)
    if even:
        z = bd.fresh()
        bd.add_xor_eq([xb(k) for k in range(512)] + [yb(i) for i in range(512)], z)
        bd.add([-z])
        counts["even_parity"] = True
        counts["xor_eq"] = bd.n_xor_eq
        counts["xor_gates"] = bd.n_xor_gates
    return bd, counts


def write_wcnf(bld, path, soft_lits, top_extra=1):
    w = WCNF()
    for cl in bld.hard:
        w.append(cl)
    for lit in soft_lits:
        w.append([lit], weight=1)
    w.nv = max(w.nv, bld.nv)
    w.topw = sum(w.wght) + top_extra
    w.to_file(str(path))
    return w


def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--variant", choices=["H0", "H1", "H0E", "H1E", "FLAT", "FLATE"], required=True)
    ap.add_argument("--outdir", default=str(HERE))
    args = ap.parse_args()
    out = Path(args.outdir)
    out.mkdir(parents=True, exist_ok=True)
    t0 = time.time()
    even = args.variant.endswith("E")
    strong = args.variant in ("H1", "H1E")
    if args.variant in ("FLAT", "FLATE"):
        bld, counts = build_flat(even=even)
        # soft clause [-(bit)] is *unsatisfied* exactly when bit == 1
        soft = [-(1 + k) for k in range(1024)]  # x_0..511 = vars 1..512, y = 513..1024
        extra = {"layer": "flat direct matrix"}
    else:
        bld, counts = build_layered(strong=strong, even=even)
        # soft clause [-(bit)] is *unsatisfied* exactly when bit == 1, so the
        # MaxSAT cost (sum of weights of unsatisfied soft clauses) is the bit weight.
        soft = [-B(0, i, k) for i in range(64) for k in range(8)] + \
               [-B(3, i, k) for i in range(64) for k in range(8)]
        extra = {"layer": "4-layer local M^T circuit"}
    tag = {"H0": "layered_H0", "H1": "layered_H1", "H0E": "layered_H0E",
           "H1E": "layered_H1E", "FLAT": "flat_D0", "FLATE": "flat_D0E"}[args.variant]
    path = out / (tag + ".wcnf")
    w = write_wcnf(bld, path, soft)
    meta = {
        "tag": tag, "variant": args.variant,
        "created": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "builder": "review/g3/g36_maxsat/build_wcnf.py",
        "encoding": extra["layer"],
        "nv": int(w.nv), "n_hard": len(w.hard), "n_soft": len(w.soft), "top": int(w.topw),
        "counts": counts,
        "soft_meaning": "1024 unit soft clauses on NEGATED bit literals [-(bit)], weight 1: layer0 bits (x) "
                        "and layer3 bits (sigma^-1(y)) (FLAT: x bits then y bits). A soft clause is unsatisfied "
                        "iff the bit is 1, so MaxSAT cost = wt_bit(x)+wt_bit(Lambda x).",
        "wlog": "OR_k b[0][0][k]  (x_byte0 != 0), justified by G3.3_BIT 1.1 cyclic-axis symmetry",
        "strong_redundancies": strong,
        "even_parity_constraint": even,
        "soft_lits_sha256": hashlib.sha256(",".join(map(str, soft)).encode()).hexdigest(),
        "wcnf_sha256": sha256_file(path),
        "file_bytes": os.path.getsize(path),
        "build_seconds": round(time.time() - t0, 2),
    }
    (out / (tag + ".meta.json")).write_text(json.dumps(meta, indent=2), encoding="utf-8")
    print(json.dumps(meta, indent=2))


if __name__ == "__main__":
    main()
