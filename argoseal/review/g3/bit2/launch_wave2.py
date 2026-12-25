"""Second parallel K=31 wave: new seeds, redundant-excess cuts, and a CaDiCaL CNF arm."""
import subprocess, sys, time
from pathlib import Path

HERE = Path(__file__).resolve().parent
PY = r'C:\Users\Administrator\.dsh\dsh-runtimes\dsh-primary-runtime\dependencies\python\python.exe'
RUNNER = str(HERE / 'cms_run.py')

CFG = []
for b in range(8):
    CFG.append((f'w2_k31_byte20_tot_lb{b}_s{200+b}', 600, 2, 'totalizer', 200 + b,
                'byte20', b, []))
CFG += [
    ('w2_k31_byte20_tot_nolb_s42', 600, 4, 'totalizer', 42, 'byte20', None, []),
    ('w2_k31_byte20_multi11_tot_nolb_s1', 600, 2, 'totalizer', 1, 'byte20,multi11', None, []),
    ('w2_k31_byte20_slack_tot_nolb_s1', 600, 2, 'totalizer', 1, 'byte20,slack', None, []),
]

procs = []
t0 = time.time()
for (name, timeout, threads, enc, seed, extra, lowbit, opts) in CFG:
    args = [PY, '-u', RUNNER, name, '31', str(timeout), '--threads', str(threads),
            '--encoding', enc, '--seed', str(seed), '--extra', extra, '--verbose', '1']
    if lowbit is not None:
        args += ['--lowbit', str(lowbit)]
    for o in opts:
        args += ['--option', o]
    out = open(HERE / (name + '.console.log'), 'w', encoding='utf-8')
    p = subprocess.Popen(args, stdout=out, stderr=subprocess.STDOUT, cwd=str(HERE.parents[2]))
    procs.append((name, p, out)); print('started', name, p.pid, flush=True)

# Independent CNF encoding + CaDiCaL (proof logging on UNSAT)
name = 'w2_cadical195_cnf31_byte20_s1'
out = open(HERE / (name + '.console.log'), 'w', encoding='utf-8')
p = subprocess.Popen([PY, '-u', str(HERE / 'cadical31_run.py'), name,
                      'bit2_k31_byte20.cnf', '600'], stdout=out, stderr=subprocess.STDOUT,
                     cwd=str(HERE.parents[2]))
procs.append((name, p, out)); print('started', name, p.pid, flush=True)

for name, p, out in procs:
    rc = p.wait(); out.close()
    print('done', name, 'rc', rc, 'elapsed', round(time.time() - t0, 1), flush=True)
print('WAVE_DONE', round(time.time() - t0, 1), flush=True)
