"""G3.4 B_bit SAT runner (native CryptoMiniSat XOR + PySAT cardinality).

Model is the complete 512-input/512-output GF(2) bit mapping of Lambda_tensor,
rebuilt from review/g3/bit/bit_model.py (itself written from SPEC-A2 5.1).
Every run writes a JSON record and a console log into review/g3/bit2/.

Extras are logically redundant (sound) constraints:
  byte20 : wt_byte(x)+wt_byte(y) >= 20, from the independently closed B_byte=20.
  stage  : byte-activity MDS branch inequality on every 4-byte line after each
           of the three modes (wt_byte(line_in)+wt_byte(line_out) >= 5),
           which is the standard MDS property of the AES matrix; also adds
           intermediate state bits s1,s2.  Implied by the XOR equations.
  lowbit=b : WLOG x_byte0!=0 plus an exhaustive case split on the lowest set
           bit of byte 0 (bits below b are 0, bit b is 1).  Cases b=0..7 are
           disjoint and cover x_byte0!=0.
"""
import argparse, json, os, sys, time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / '_pydeps'))
CMSDEPS = ROOT / 'branch_independent' / '_deps'
sys.path.insert(0, str(CMSDEPS))
sys.path.insert(0, str(ROOT / 'bit'))
os.add_dll_directory(str(ROOT / '_pydeps'))
os.add_dll_directory(str(CMSDEPS))

import pycryptosat
from pysat.card import CardEnc, EncType
import bit_model as BM

M = BM.M

def mat_from_columns(cols):
    return cols

def prefix_cols(stages, apply_sigma=False):
    """columns of the bit map obtained by applying modes 0..stages-1.

    apply_sigma is only used for the final output (stages=3).  It must NOT be
    applied to the intermediate states s1,s2, because the per-line activity
    constraints index those intermediate bytes in their pre-sigma positions.
    """
    cols = []
    for k in range(512):
        e = [0] * 64
        e[k // 8] = 1 << (k % 8)
        a = list(e)
        for mode in range(stages):
            b = list(a)
            for line in range(16):
                v = [a[BM.idx(mode, line, n)] for n in range(4)]
                for r in range(4):
                    acc = 0
                    for c in range(4):
                        acc ^= BM.gf_mul(M[r][c], v[c])
                    b[BM.idx(mode, line, r)] = acc
            a = b
        y = [0] * 64
        if apply_sigma:
            for n in range(64):
                y[(5 * n + 17) & 63] = a[n]
        else:
            y = a
        m = 0
        for i, v in enumerate(y):
            m |= v << (8 * i)
        cols.append(m)
    return cols

PREFIX = {1: prefix_cols(1), 2: prefix_cols(2), 3: BM.COLS}

def vx(k): return 1 + k
def vy(k): return 513 + k

def svar(stage, k):
    # stage in {1,2}; 512 vars per stage
    return 1025 + (stage - 1) * 512 + k

ENC = {'totalizer': EncType.totalizer, 'seqcounter': EncType.seqcounter,
       'cardnetwrk': EncType.cardnetwrk, 'bitwise': EncType.bitwise}


def build(K, encoding='totalizer', threads=1, seed=None, extra=(), lowbit=None,
          verbose=0, option=None):
    opts = {}
    if seed is not None:
        opts['seed'] = str(seed)
    if option:
        for kv in option:
            k, v = kv.split('=', 1)
            opts[k] = v
    solver = pycryptosat.Solver(threads=threads, verbose=verbose, options=opts or None)
    # full linear bit map y = Lambda x
    for i in range(512):
        lits = [vx(k) for k in range(512) if (BM.COLS[k] >> i) & 1]
        solver.add_xor_clause(lits + [vy(i)], False)
    # WLOG x_byte0 != 0 (cyclic tensor-axis shifts, weight-preserving)
    solver.add_clause([vx(b) for b in range(8)])
    if lowbit is not None:
        for bb in range(lowbit):
            solver.add_clause([-vx(bb)])
        solver.add_clause([vx(lowbit)])
    top = 1024
    ncard = 0

    def add_atmost(lits, bound):
        nonlocal top, ncard
        cnf = CardEnc.atmost(lits=lits, bound=bound, top_id=top + 1,
                             encoding=ENC[encoding])
        for cl in cnf.clauses:
            solver.add_clause(cl)
        top = cnf.nv
        ncard += len(cnf.clauses)

    def add_atleast(lits, bound):
        nonlocal top, ncard
        cnf = CardEnc.atleast(lits=lits, bound=bound, top_id=top + 1,
                              encoding=ENC[encoding])
        for cl in cnf.clauses:
            solver.add_clause(cl)
        top = cnf.nv
        ncard += len(cnf.clauses)

    add_atmost([vx(k) for k in range(512)] + [vy(k) for k in range(512)], K)

    extra = set(extra)
    if 'stage' in extra:
        # intermediate states after mode 0 (s1) and modes 0,1 (s2)
        for stage in (1, 2):
            cols = PREFIX[stage]
            for i in range(512):
                lits = [vx(k) for k in range(512) if (cols[k] >> i) & 1]
                solver.add_xor_clause(lits + [svar(stage, i)], False)
        # byte activity variables: ax, as1, as2, ay, each 64 vars
        base = top + 1
        ax = list(range(base, base + 64))
        as1 = list(range(base + 64, base + 128))
        as2 = list(range(base + 128, base + 192))
        ay = list(range(base + 192, base + 256))
        top = base + 255
        for group, bits in ((ax, [vx(k) for k in range(512)]),
                            (as1, [svar(1, k) for k in range(512)]),
                            (as2, [svar(2, k) for k in range(512)]),
                            (ay, [vy(k) for k in range(512)])):
            for j in range(64):
                bs = bits[8 * j:8 * j + 8]
                for lit in bs:
                    solver.add_clause([-lit, group[j]])
                solver.add_clause([-group[j]] + bs)
        # per-line, per-mode byte-activity MDS inequality >= 5, guarded by
        # "this line is not the all-zero line" (a zero line maps to zero).
        for mode in range(3):
            for line in range(16):
                # reuse the same index expressions as the SPEC model
                def idxf(mode, line, n):
                    if mode == 0: return 16 * n + 4 * (line >> 2) + (line & 3)
                    if mode == 1: return 16 * (line >> 2) + 4 * n + (line & 3)
                    return 16 * (line >> 2) + 4 * (line & 3) + n
                ids = [idxf(mode, line, n) for n in range(4)]
                if mode == 0:
                    lits = [ax[i] for i in ids] + [as1[i] for i in ids]
                elif mode == 1:
                    lits = [as1[i] for i in ids] + [as2[i] for i in ids]
                else:
                    lits = [as2[i] for i in ids] + [ay[i] for i in ids]
                # fresh line-active variable z == OR(activity literals)
                top += 1
                z = top
                for lit in lits:
                    solver.add_clause([-lit, z])
                solver.add_clause([-z] + lits)
                # z -> sum(lits) >= 5  <=>  z -> sum(-lits) <= len-5
                cnf = CardEnc.atmost(lits=[-l for l in lits], bound=len(lits) - 5,
                                     top_id=top + 1, encoding=ENC[encoding])
                for cl in cnf.clauses:
                    solver.add_clause([-z] + cl)
                top = cnf.nv
                ncard += len(cnf.clauses)
    if 'byte20' in extra:
        base = top + 1
        ax = list(range(base, base + 64))
        ay = list(range(base + 64, base + 128))
        top = base + 127
        for group, bits in ((ax, [vx(k) for k in range(512)]),
                            (ay, [vy(k) for k in range(512)])):
            for j in range(64):
                bs = bits[8 * j:8 * j + 8]
                for lit in bs:
                    solver.add_clause([-lit, group[j]])
                solver.add_clause([-group[j]] + bs)
        add_atleast(ax + ay, 20)
        if 'slack' in extra:
            # Redundant: sum(bits) - sum(active) = total excess <= K-20.
            # <=> sum(bits) + (128 - active) <= 128+K-20, a plain cardinality bound.
            add_atmost([vx(k) for k in range(512)] + [vy(k) for k in range(512)] +
                       [-a for a in ax + ay], 128 + (K - 20))
        if 'multi11' in extra:
            # Redundant: every byte with >=2 set bits contributes >=1 to the
            # excess; total excess <=K-20, so at most K-20 bytes are multi-bit.
            base2 = top + 1
            e = list(range(base2, base2 + 128))
            top = base2 + 127
            for j in range(64):
                for base in (0, 512):
                    bs = [1 + base + 8 * j + b for b in range(8)]
                    for u in range(8):
                        for v in range(u + 1, 8):
                            solver.add_clause([-bs[u], -bs[v], e[j + (0 if base == 0 else 64)]])
            add_atmost(e, K - 20)
    return solver, top, ncard


def selfcheck_witness(rep):
    if rep.get('result') != 'SAT':
        return None
    x = bytes.fromhex(rep['x_hex']); y = bytes.fromhex(rep['y_hex'])
    y2 = BM.lam(list(x))
    ok = (bytes(y2) == y and BM.bitwt(x) + BM.bitwt(y2) == rep['sum'] <= rep['k'])
    return ok


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('tag')
    ap.add_argument('k', type=int)
    ap.add_argument('timeout', type=float)
    ap.add_argument('--threads', type=int, default=1)
    ap.add_argument('--encoding', default='totalizer')
    ap.add_argument('--seed', type=int, default=None)
    ap.add_argument('--extra', default='')
    ap.add_argument('--lowbit', type=int, default=None)
    ap.add_argument('--verbose', type=int, default=1)
    ap.add_argument('--option', action='append', default=[])
    ap.add_argument('--dry-run', action='store_true')
    a = ap.parse_args()
    extra = [e for e in a.extra.split(',') if e]
    t0 = time.time()
    solver, top, ncard = build(a.k, a.encoding, a.threads, a.seed, extra, a.lowbit,
                               a.verbose, a.option)
    build_s = time.time() - t0
    rep = {'tag': a.tag, 'k': a.k, 'solver': 'pycryptosat 5.19.0 native XOR',
           'encoding': a.encoding, 'threads': a.threads, 'seed': a.seed,
           'options': a.option, 'extra_redundant_constraints': sorted(extra),
           'lowbit_case': a.lowbit, 'build_seconds': round(build_s, 3),
           'nvars': top, 'extra_card_clauses': ncard,
           'wlog': 'x_byte0 != 0 via cyclic tensor-axis shifts (weight-preserving); '
                   'optional exhaustive lowbit case split',
           'proof': 'pycryptosat Python binding exposes no DRUP/proof export'}
    print(json.dumps({'event': 'built', **rep}), flush=True)
    if a.dry_run:
        (HERE / (a.tag + '.json')).write_text(json.dumps(rep, indent=2), encoding='utf-8')
        return
    t1 = time.time()
    sat, sol = solver.solve(time_limit=a.timeout)
    dt = time.time() - t1
    rep['seconds'] = round(dt, 3)
    rep['result'] = 'SAT' if sat else ('UNSAT' if sat is False else 'UNKNOWN')
    if sat:
        xm = ym = 0
        for k in range(512):
            if sol[vx(k)]: xm |= 1 << k
            if sol[vy(k)]: ym |= 1 << k
        assert BM.lam_bits(xm) == ym
        xb = [(xm >> (8 * j)) & 255 for j in range(64)]
        yb = [(ym >> (8 * i)) & 255 for i in range(64)]
        rep.update({'x_hex': bytes(xb).hex(), 'y_hex': bytes(yb).hex(),
                    'wt_bit_x': BM.bitwt(xb), 'wt_bit_y': BM.bitwt(yb),
                    'sum': BM.bitwt(xb) + BM.bitwt(yb),
                    'wt_byte_x': sum(1 for v in xb if v),
                    'wt_byte_y': sum(1 for v in yb if v)})
        assert rep['sum'] <= a.k
        rep['selfcheck'] = selfcheck_witness(rep)
        # apply the same WLOG/case conditions to the model
        assert xb[0] != 0
    (HERE / (a.tag + '.json')).write_text(json.dumps(rep, indent=2), encoding='utf-8')
    print('RESULT_JSON ' + json.dumps(rep), flush=True)


if __name__ == '__main__':
    main()
