"""Collect bit2 run records into run_manifest.json (with model/witness hashes)."""
import glob, hashlib, json, os
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent

def sha(b):
    return hashlib.sha256(b).hexdigest()

matrix_path = ROOT / 'bit' / 'bit_matrix_columns.json'
model_src = ROOT / 'bit' / 'bit_model.py'
matrix_sha = sha(matrix_path.read_bytes())
src_sha = sha(model_src.read_bytes())

files = []
for pat in ('w1_*.json', 'w2_*.json', 'cms_k32_*.json'):
    files += glob.glob(str(HERE / pat))
out = []
for f in sorted(files):
    r = json.loads(Path(f).read_text(encoding='utf-8'))
    if not r.get('tag'):
        continue
    e = {k: r.get(k) for k in ('tag', 'k', 'result', 'seconds', 'threads', 'seed',
                               'encoding', 'nvars', 'extra_redundant_constraints',
                               'lowbit_case', 'options', 'sum', 'wt_bit_x', 'wt_bit_y',
                               'wt_byte_x', 'wt_byte_y', 'proof')}
    e['file'] = os.path.basename(f)
    e['matrix_sha256'] = matrix_sha
    e['bit_model_py_sha256'] = src_sha
    if r.get('x_hex'):
        e['x_hex'] = r['x_hex']; e['y_hex'] = r.get('y_hex')
        e['x_sha256'] = sha(bytes.fromhex(r['x_hex']))
        e['witness_sha256'] = sha(bytes.fromhex(r['x_hex']) + bytes.fromhex(r['y_hex']))
    out.append(e)
manifest = {'matrix_json': str(matrix_path), 'matrix_sha256': matrix_sha,
            'bit_model_py': str(model_src), 'bit_model_py_sha256': src_sha,
            'runs': out}
(HERE / 'run_manifest.json').write_text(json.dumps(manifest, indent=2), encoding='utf-8')
for e in out:
    print(f"{e['tag']:48s} {e['result']:8s} {e.get('seconds')!s:>8s}s k={e['k']} "
          f"thr={e['threads']} seed={e['seed']} extra={e['extra_redundant_constraints']} "
          f"lowbit={e['lowbit_case']} sum={e.get('sum')}")
print('n_runs', len(out))
