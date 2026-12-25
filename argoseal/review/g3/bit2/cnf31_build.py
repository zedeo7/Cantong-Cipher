"""Build a pure-CNF Tseitin model of B_bit<=31 (independent CNF encoding for proof logging).

Same CNF encoding as review/g3/bit/cnf_bit_build.py (2-input XOR chains with 4 clauses
per gate, totalizer atmost K, WLOG x_byte0!=0), written into bit2.
Optional --extra byte20 adds the redundant byte-activity bound wt_byte(x)+wt_byte(y)>=20.
"""
import argparse, json, sys, time
from pathlib import Path
HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / '_pydeps')); sys.path.insert(0, str(ROOT / 'bit'))
from pysat.card import CardEnc, EncType
import bit_model as BM


def build(K, extra=(), tag=None):
    clauses = []
    nxt = 1025

    def new():
        nonlocal nxt
        v = nxt; nxt += 1; return v

    def xor_chain(vs):
        assert len(vs) >= 2
        prev = vs[0]
        for idx in range(1, len(vs) - 1):
            b = vs[idx]; z = new()
            clauses.extend([[-prev, -b, -z], [prev, b, -z], [prev, -b, z], [-prev, b, z]])
            prev = z
        last = vs[-1]
        clauses.extend([[-prev, last], [prev, -last]])
    for i in range(512):
        vs = [1 + k for k in range(512) if (BM.COLS[k] >> i) & 1] + [513 + i]
        xor_chain(vs)
    clauses.append([1 + b for b in range(8)])  # WLOG x_byte0 != 0
    cnf = CardEnc.atmost(lits=list(range(1, 1025)), bound=K, top_id=nxt - 1,
                         encoding=EncType.totalizer)
    clauses.extend(cnf.clauses); nv = max(nxt - 1, cnf.nv); top = cnf.nv
    if 'byte20' in extra:
        base = top + 1
        ax = list(range(base, base + 64)); ay = list(range(base + 64, base + 128))
        top = base + 127
        for group, bitbase in ((ax, 0), (ay, 512)):
            for j in range(64):
                bs = list(range(1 + bitbase + 8 * j, 1 + bitbase + 8 * j + 8))
                for lit in bs:
                    clauses.append([-lit, group[j]])
                clauses.append([-group[j]] + bs)
        c2 = CardEnc.atleast(lits=ax + ay, bound=20, top_id=top + 1,
                             encoding=EncType.totalizer)
        clauses.extend(c2.clauses); top = c2.nv; nv = max(nv, top)
    tag = tag or f'bit2_k{K}' + ('_byte20' if extra else '')
    path = HERE / (tag + '.cnf')
    with open(path, 'w', encoding='ascii', newline='\n') as f:
        f.write(f'p cnf {nv} {len(clauses)}\n')
        for c in clauses:
            f.write(' '.join(map(str, c)) + ' 0\n')
    meta = {'tag': tag, 'k': K, 'nvars': nv, 'nclauses': len(clauses),
            'extra': sorted(extra), 'encoding': 'Tseitin XOR chain (4 clauses per 2-input XOR) + totalizer; WLOG x_byte0!=0',
            'cnf': str(path)}
    (HERE / (tag + '_meta.json')).write_text(json.dumps(meta, indent=2), encoding='utf-8')
    print(json.dumps(meta), flush=True)


if __name__ == '__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('k', type=int); ap.add_argument('--extra', default=''); ap.add_argument('--tag')
    a = ap.parse_args()
    build(a.k, [e for e in a.extra.split(',') if e], a.tag)
