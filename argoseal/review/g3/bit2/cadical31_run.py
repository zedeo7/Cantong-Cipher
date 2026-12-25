"""Run CaDiCaL195 (PySAT) on a bit2 pure-CNF model, with DRUP proof logging on UNSAT."""
import argparse, json, sys, threading, time
from pathlib import Path
HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / '_pydeps')); sys.path.insert(0, str(ROOT / 'bit'))
from pysat.solvers import Cadical195
import bit_model as BM


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('tag'); ap.add_argument('cnf'); ap.add_argument('timeout', type=float)
    a = ap.parse_args()
    path = HERE / a.cnf
    clauses = []
    for line in open(path, encoding='ascii'):
        if line[0] in 'pc': continue
        cl = list(map(int, line.split())); clauses.append(cl[:-1])
    t0 = time.time()
    with Cadical195(bootstrap_with=clauses, with_proof=True) as s:
        def stop():
            time.sleep(a.timeout); s.interrupt()
        th = threading.Thread(target=stop, daemon=True); th.start()
        res = s.solve_limited(expect_interrupt=True)
        dt = time.time() - t0
        rep = {'tag': a.tag, 'solver': 'CaDiCaL 1.9.5 via PySAT', 'cnf': a.cnf,
               'encoding': 'Tseitin XOR chain CNF + totalizer (bit2 builder)',
               'timeout_s': a.timeout, 'seconds': round(dt, 3),
               'result': 'SAT' if res is True else ('UNSAT' if res is False else 'UNKNOWN')}
        if res is True:
            model = s.get_model(); xb = []; yb = []
            for j in range(64):
                v = 0
                for b in range(8):
                    if model[8 * j + b] > 0: v |= 1 << b
                xb.append(v)
            for i in range(64):
                v = 0
                for b in range(8):
                    if model[512 + 8 * i + b] > 0: v |= 1 << b
                yb.append(v)
            assert BM.lam(xb) == yb
            rep.update({'x_hex': bytes(xb).hex(), 'y_hex': bytes(yb).hex(),
                        'wt_bit_x': sum(v.bit_count() for v in xb),
                        'wt_bit_y': sum(v.bit_count() for v in yb)})
        if res is False:
            proof = s.get_proof()
            pf = HERE / (a.tag + '.drup')
            pf.write_text('\n'.join(proof) + '\n', encoding='ascii')
            rep['proof'] = 'DRUP-style PySAT proof lines=' + str(len(proof))
            rep['proof_file'] = str(pf)
        (HERE / (a.tag + '.json')).write_text(json.dumps(rep, indent=2), encoding='utf-8')
        print('RESULT_JSON ' + json.dumps(rep), flush=True)


if __name__ == '__main__':
    main()
