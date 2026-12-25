"""Launch a parallel wave of K=31 runs (each with its own JSON)."""
import subprocess, sys, time
from pathlib import Path

HERE = Path(__file__).resolve().parent
PY = r'C:\Users\Administrator\.dsh\dsh-runtimes\dsh-primary-runtime\dependencies\python\python.exe'
RUNNER = str(HERE / 'cms_run.py')

# name, timeout, threads, encoding, seed, extra, lowbit, option
CFG = []
for b in range(8):
    CFG.append((f'w1_k31_byte20_tot_lb{b}_s{100+b}', 660, 2, 'totalizer', 100 + b,
                'byte20', b, []))
CFG += [
    ('w1_k31_byte20_tot_nolb_s1', 660, 2, 'totalizer', 1, 'byte20', None, []),
    ('w1_k31_byte20_tot_nolb_s2', 660, 2, 'totalizer', 2, 'byte20', None, []),
    ('w1_k31_byte20_seq_nolb_s1', 660, 2, 'seqcounter', 1, 'byte20', None, []),
    ('w1_k31_byte20_tot_nolb_s3_polarrnd', 660, 2, 'totalizer', 3, 'byte20', None,
     ['polar=rnd']),
]

procs = []
t0 = time.time()
for (name, timeout, threads, enc, seed, extra, lowbit, opts) in CFG:
    args = [PY, '-u', RUNNER, name, '31', str(timeout), '--threads', str(threads),
            '--encoding', enc, '--seed', str(seed), '--extra', extra,
            '--verbose', '1']
    if lowbit is not None:
        args += ['--lowbit', str(lowbit)]
    for o in opts:
        args += ['--option', o]
    out = open(HERE / (name + '.console.log'), 'w', encoding='utf-8')
    p = subprocess.Popen(args, stdout=out, stderr=subprocess.STDOUT, cwd=str(HERE.parents[2]))
    procs.append((name, p, out))
    print('started', name, p.pid, flush=True)
for name, p, out in procs:
    rc = p.wait()
    out.close()
    print('done', name, 'rc', rc, 'elapsed', round(time.time() - t0, 1), flush=True)
print('WAVE_DONE', round(time.time() - t0, 1), flush=True)
