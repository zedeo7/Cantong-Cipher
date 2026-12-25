"""Bit-weight profile of the 4-byte AES MixColumns line, via CryptoMiniSat.

h[a][b] = min wt_bit(x_line)+wt_bit(M x_line) over 32-bit x_line whose input
byte activity is a and output byte activity is b.  This is only an auxiliary
study (a possible relaxation route), not needed for the SAT UNSAT attempts.
"""
import json, sys, time
from pathlib import Path
HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / '_pydeps'))
sys.path.insert(0, str(ROOT / 'branch_independent' / '_deps'))
sys.path.insert(0, str(ROOT / 'bit'))
import pycryptosat
from pysat.card import CardEnc, EncType
import bit_model as BM

COLS = []
for k in range(32):
    v = [0] * 4; v[k // 8] = 1 << (k % 8)
    out = [0] * 4
    for r in range(4):
        for c in range(4):
            out[r] ^= BM.gf_mul(BM.M[r][c], v[c])
    COLS.append(sum(out[i] << (8 * i) for i in range(4)))


def solve(a, b, K):
    # vars 1..32 x, 33..64 y, 65..68 ax, 69..72 ay, >= 73 aux.
    s = pycryptosat.Solver(threads=2)
    s.add_clause(list(range(1, 33)))          # nonzero line
    for i in range(32):
        s.add_xor_clause([1 + k for k in range(32) if (COLS[k] >> i) & 1] + [33 + i], False)
    ax = list(range(65, 69)); ay = list(range(69, 73))
    for g, base in ((ax, 1), (ay, 33)):
        for j in range(4):
            bs = list(range(base + 8 * j, base + 8 * j + 8))
            for lit in bs:
                s.add_clause([-lit, g[j]])
            s.add_clause([-g[j]] + bs)
    top = 72
    c1 = CardEnc.equals(lits=ax, bound=a, top_id=top, encoding=EncType.totalizer)
    for cl in c1.clauses: s.add_clause(cl)
    top = max(top, c1.nv)
    c2 = CardEnc.equals(lits=ay, bound=b, top_id=top, encoding=EncType.totalizer)
    for cl in c2.clauses: s.add_clause(cl)
    top = max(top, c2.nv)
    c3 = CardEnc.atmost(lits=list(range(1, 65)), bound=K, top_id=top, encoding=EncType.totalizer)
    for cl in c3.clauses: s.add_clause(cl)
    sat, sol = s.solve(time_limit=30)
    return sat, sol


if __name__ == '__main__':
    h = [[None] * 5 for _ in range(5)]
    h[0][0] = 0
    for a in range(5):
        for b in range(5):
            if (a, b) == (0, 0):
                continue
            if a + b < 5:
                h[a][b] = 'impossible'
                continue
            t = time.time(); found = None
            for K in range(max(a + b, 4), 33):
                sat, sol = solve(a, b, K)
                if sat:
                    found = K; break
            h[a][b] = found
            print(a, b, found, 'time', round(time.time() - t, 2), flush=True)
    (HERE / 'line_profile_h.json').write_text(json.dumps(h, indent=2), encoding='utf-8')
    print(json.dumps(h))
