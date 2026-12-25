#!/usr/bin/env python3
"""G3.6 P1: full layered 512-bit GF(2) model of Lambda_tensor, with sound redundancies.

Model (identical semantics to review/g3/bit_milp2/{cms,cadical}_layered.py):
  * layers l=0..3, 64 bytes x 8 bits each (2048 bit vars); layer0 = x, layer3 = sigma^{-1}(lam x)
  * 1536 local GF(2) equations (one per mode line, output row, output bit)
  * byte activity a[l][i] <-> OR of the 8 bits
  * line activity z[l][q] <-> OR of the 4 input-byte activities
  * byte-MDS: z -> at least 5 of the 8 (4 input + 4 output) bytes active
  * line bit branch d_line: z -> at least 6 of the 8 (input+output) bits set
  * WLOG: x_byte0 != 0
  * B_byte=20 (proved in G3.3): sum_i a[0][i] + sum_i a[3][i] >= 20
  * wt_bit(x)+wt_bit(layer3) <= K  (sigma is a byte permutation, so wt_bit(y)=wt_bit(layer3))
Cube constraints are *additional* hard constraints of the form wt_bit(x_byte0)=w0,
wt_byte(x)=s, wt_byte(y)=t, #{active input mode lines}=L.  They only partition
the WLOG space; they never remove a solution with x_byte0 != 0.
"""
import itertools
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
PYDEPS = os.path.abspath(os.path.join(HERE, "..", "_pydeps"))
SPEC = os.path.abspath(os.path.join(HERE, "..", "bit_milp2"))
for p in (HERE, PYDEPS, SPEC):
    if p not in sys.path:
        sys.path.insert(0, p)

from spec_lambda import M, MUL_SUPPORT, ids, lam, bit_weight, byte_weight  # noqa: E402

N_BITS = 4 * 512
BASE_A = 1 + N_BITS          # 2049 .. 2304
BASE_Z = BASE_A + 256        # 2305 .. 2352
BASE_END = BASE_Z + 48       # 2353, first free variable

# Exact P5 f(u,v) entries that tighten the old line6 (>=6) bound.
# Keys are (active input bytes, active output bytes); values are bit-weight sums.
LINE_F = {(2, 4): 8, (3, 3): 8, (3, 4): 10, (4, 1): 12,
          (4, 2): 8, (4, 3): 10, (4, 4): 8}


def var_b(l, i, k):
    return 1 + l * 512 + i * 8 + k


def va(l, i):
    return BASE_A + l * 64 + i


def vz(l, q):
    return BASE_Z + l * 16 + q


def _xor2(clauses, a, b, c):
    # c = a XOR b
    clauses.extend(([-a, -b, -c], [a, b, -c], [a, -b, c], [-a, b, c]))


def add_totalizer_outputs(clauses, newvar, lits, max_count=None):
    """Add a sound-and-complete unary totalizer and return its output literals.

    out[i] is equivalent to "at least i+1 of lits are true" for i<max_count.
    The internal merge uses the standard totalizer forward and backward clauses.
    """
    if max_count is None:
        max_count = len(lits)
    nodes = [[lit] for lit in lits]
    while len(nodes) > 1:
        nxt_nodes = []
        for idx in range(0, len(nodes), 2):
            if idx + 1 == len(nodes):
                nxt_nodes.append(nodes[idx])
                continue
            A, B = nodes[idx], nodes[idx + 1]
            m, n = len(A), len(B)
            L = min(m + n, max_count)
            C = [newvar() for _ in range(L)]
            for i in range(1, m + 1):
                if i <= L:
                    clauses.append([-A[i - 1], C[i - 1]])
            for j in range(1, n + 1):
                if j <= L:
                    clauses.append([-B[j - 1], C[j - 1]])
            for i in range(1, m + 1):
                for j in range(1, n + 1):
                    if i + j <= L:
                        clauses.append([-A[i - 1], -B[j - 1], C[i + j - 1]])
            # If count(A)<=i and count(B)<=j then count(C)<=i+j:
            # A_{i+1} OR B_{j+1} OR -C_{i+j+1}; an absent A/B output is false.
            for i in range(0, m + 1):
                Anext = A[i] if i < m else None
                for j in range(0, n + 1):
                    k = i + j + 1
                    if k > L:
                        continue
                    Bnext = B[j] if j < n else None
                    if Anext is None and Bnext is None:
                        clauses.append([-C[k - 1]])
                    elif Anext is None:
                        clauses.append([Bnext, -C[k - 1]])
                    elif Bnext is None:
                        clauses.append([Anext, -C[k - 1]])
                    else:
                        clauses.append([Anext, Bnext, -C[k - 1]])
            nxt_nodes.append(C)
        nodes = nxt_nodes
    return nodes[0]


def build(K=31, cube=None, line6=True, byte20=True, card="cardnetwrk", tseitin=False,
          byte_ub=False, line_cuts=False):
    """Return dict(clauses=CNF non-XOR clauses, xors=native XOR equations, nvars, meta).

    If tseitin=True the 1536 XOR equations are expanded into 2-input XOR gate CNF and
    `xors` is empty (used for CaDiCaL / proof logging).  Otherwise `xors` holds the
    native XOR equations and the gate CNF is omitted (used for CryptoMiniSat).

    G3.7 optional sound strengthenings (off by default, so the copied G3.6 model
    remains bit-for-bit reproducible when called with the old arguments):
      * byte_ub: sum of endpoint active-byte indicators <= K.  Since each active
        byte contains at least one 1, this is implied by the endpoint bit cap.
      * line_cuts: the exact per-mode-line P5 table f(s_in,s_out) for all tight
        support patterns whose minimum is >6.  A shared unary totalizer per line
        exposes ge_m ("at least m endpoint bits"); exact activity-pattern triggers
        imply ge_f.  This strictly contains the old line6 bound.
    """
    from pysat.card import CardEnc, EncType

    cube = dict(cube or {})
    enc = {"cardnetwrk": EncType.cardnetwrk, "totalizer": EncType.totalizer,
           "seqcounter": EncType.seqcounter, "sortnetwrk": EncType.sortnetwrk,
           "mtotalizer": EncType.mtotalizer}[card]
    clauses = []
    xors = []
    nxt = BASE_END
    ngates = 0
    nxor = 0

    def newvar():
        nonlocal nxt
        v = nxt
        nxt += 1
        return v

    for l in range(3):
        for q in range(16):
            ii = ids(l, q)
            for r in range(4):
                for k in range(8):
                    terms = []
                    for c in range(4):
                        for j in MUL_SUPPORT[M[r][c]][k]:
                            terms.append(var_b(l, ii[c], j))
                    out = var_b(l + 1, ii[r], k)
                    nxor += 1
                    if tseitin:
                        acc = terms[0]
                        for t in terms[1:-1]:
                            g = newvar()
                            _xor2(clauses, acc, t, g)
                            ngates += 1
                            acc = g
                        _xor2(clauses, acc, terms[-1], out)
                        ngates += 1
                    else:
                        xors.append(terms + [out])

    # WLOG: x_byte0 != 0
    clauses.append([var_b(0, 0, k) for k in range(8)])

    # byte activity equivalence
    for l in range(4):
        for i in range(64):
            bits = [var_b(l, i, k) for k in range(8)]
            for b in bits:
                clauses.append([-b, va(l, i)])
            clauses.append([-va(l, i)] + bits)
    # line activity equivalence + byte-MDS
    for l in range(3):
        for q in range(16):
            ii = ids(l, q)
            ain = [va(l, i) for i in ii]
            aout = [va(l + 1, i) for i in ii]
            for a in ain:
                clauses.append([-a, vz(l, q)])
            clauses.append([-vz(l, q)] + ain)
            for sub in itertools.combinations(ain + aout, 4):
                clauses.append([-vz(l, q)] + list(sub))
    def add_card_atmost(lits, bound, name):
        nonlocal nxt
        c = CardEnc.atmost(lits=list(lits), bound=int(bound), top_id=nxt - 1, encoding=enc)
        clauses.extend(c.clauses)
        nxt = max(nxt, c.nv + 1)
        return len(c.clauses), name

    def add_card_atleast(lits, bound, name):
        nonlocal nxt
        c = CardEnc.atleast(lits=list(lits), bound=int(bound), top_id=nxt - 1, encoding=enc)
        clauses.extend(c.clauses)
        nxt = max(nxt, c.nv + 1)
        return len(c.clauses), name

    stats = {}
    # d_line>=6: for an active line (z=1), the 64 endpoint bits (32 in + 32 out)
    # contain at least 6 ones.  Encoding: for each line introduce 6 copies c_j of z
    # with c_j <-> z, then  sum(1-b_i) + sum(c_j) <= 64  (cardinality at-most).
    # z=1 -> 64 - sum(b) + 6 <= 64 -> sum(b) >= 6;  z=0 -> trivial (sum(1-b) <= 64).
    if line6:
        for l in range(3):
            for q in range(16):
                ii = ids(l, q)
                bl = [var_b(l, i, k) for i in ii for k in range(8)] + \
                     [var_b(l + 1, i, k) for i in ii for k in range(8)]
                z = vz(l, q)
                cops = []
                for _ in range(6):
                    c = newvar()
                    cops.append(c)
                    clauses.append([-z, c])
                    clauses.append([-c, z])
                lits = [-b for b in bl] + cops
                nc, _ = add_card_atmost(lits, 64, "line6")
                stats["line6_clauses"] = stats.get("line6_clauses", 0) + nc

    # P5 exact line-weight lower bounds for support patterns with f>6.
    # (u,v) -> exact f from G3.6 P5 (CP-SAT OPTIMAL), only the patterns that
    # tighten the old >=6 bound.  The table is re-audited in g37_model_audit.py.
    line_cut_aux = {"triggers": 0, "pattern_clauses": 0, "totalizer_clauses": 0,
                    "trigger_clauses": 0, "totalizer_outputs": 0}
    line_cut_records = []
    if line_cuts:
        for l in range(3):
            for q in range(16):
                ii = ids(l, q)
                ain = [va(l, i) for i in ii]
                aout = [va(l + 1, i) for i in ii]
                bl = [var_b(l, i, k) for i in ii for k in range(8)] + \
                     [var_b(l + 1, i, k) for i in ii for k in range(8)]
                before = len(clauses)
                ge = add_totalizer_outputs(clauses, newvar, bl, max_count=12)
                line_cut_aux["totalizer_outputs"] += len(ge)
                line_cut_aux["totalizer_clauses"] += len(clauses) - before
                # Trigger for each exact (u,v) support pattern in the table.
                for (u, v), fval in LINE_F.items():
                    for I in itertools.combinations(range(4), u):
                        I = set(I)
                        for O in itertools.combinations(range(4), v):
                            O = set(O)
                            T = newvar()
                            line_cut_aux["triggers"] += 1
                            before = len(clauses)
                            # T -> exact pattern (activities).
                            for i in range(4):
                                clauses.append([-T, ain[i] if i in I else -ain[i]])
                                clauses.append([-T, aout[i] if i in O else -aout[i]])
                            # exact pattern -> T (one long clause).
                            lits = [(-ain[i] if i in I else ain[i]) for i in range(4)] + \
                                   [(-aout[i] if i in O else aout[i]) for i in range(4)]
                            clauses.append([T] + lits)
                            line_cut_aux["pattern_clauses"] += len(clauses) - before
                            clauses.append([-T, ge[fval - 1]])
                            line_cut_aux["trigger_clauses"] += 1
                            line_cut_records.append({"l": l, "q": q, "T": T,
                                                     "ge": ge[fval - 1], "f": fval,
                                                     "I": sorted(I), "O": sorted(O),
                                                     "pattern": lits})
    stats.update({"line_cut_" + k: v for k, v in line_cut_aux.items()})
    # endpoint bit weight <= K
    end_lits = [var_b(0, i, k) for i in range(64) for k in range(8)] + \
               [var_b(3, i, k) for i in range(64) for k in range(8)]
    nc, _ = add_card_atmost(end_lits, K, "end_atmost")
    stats["card_end_atmost_clauses"] = nc
    if byte20:
        act = [va(0, i) for i in range(64)] + [va(3, i) for i in range(64)]
        nc, _ = add_card_atleast(act, 20, "byte20")
        stats["card_byte20_clauses"] = nc
    if byte_ub:
        act = [va(0, i) for i in range(64)] + [va(3, i) for i in range(64)]
        nc, _ = add_card_atmost(act, K, "byte_ub")
        stats["card_byte_ub_clauses"] = nc

    # ---- cube constraints -------------------------------------------------
    if "w0" in cube:
        w = int(cube["w0"])
        bits0 = [var_b(0, 0, k) for k in range(8)]
        nc1, _ = add_card_atmost(bits0, w, "w0_atmost")
        nc2, _ = add_card_atleast(bits0, w, "w0_atleast")
        stats["cube_w0_clauses"] = nc1 + nc2
    if "s" in cube:
        s = int(cube["s"])
        lits = [va(0, i) for i in range(64)]
        nc1, _ = add_card_atmost(lits, s, "s_atmost")
        nc2, _ = add_card_atleast(lits, s, "s_atleast")
        stats["cube_s_clauses"] = nc1 + nc2
    if "t" in cube:
        t = int(cube["t"])
        lits = [va(3, i) for i in range(64)]
        nc1, _ = add_card_atmost(lits, t, "t_atmost")
        nc2, _ = add_card_atleast(lits, t, "t_atleast")
        stats["cube_t_clauses"] = nc1 + nc2
    if "L" in cube:
        L = int(cube["L"])
        lits = [vz(0, q) for q in range(16)]
        nc1, _ = add_card_atmost(lits, L, "L_atmost")
        nc2, _ = add_card_atleast(lits, L, "L_atleast")
        stats["cube_L_clauses"] = nc1 + nc2

    meta = {"K": K, "cube": cube, "line6": line6, "byte20": byte20, "card": card,
            "byte_ub": bool(byte_ub), "line_cuts": bool(line_cuts),
            "tseitin": tseitin, "nvars": nxt - 1, "nclauses_total": len(clauses),
            "nxor_native": len(xors), "nxor_eqs": nxor, "nxor2_gates": ngates}
    meta.update(stats)
    out = {"clauses": clauses, "xors": xors, "nvars": nxt - 1, "meta": meta}
    if line_cuts:
        out["line_cut_records"] = line_cut_records
    return out
