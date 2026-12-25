"""Recheck the existing B_bit<=32 witness with two independent SPEC implementations.
Writes review/g3/bit2/witness32_recheck.json. Read-only on review/g3/bit inputs.
"""
import json, sys
from pathlib import Path
HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / 'bit'))
sys.path.insert(0, str(ROOT / 'branch_independent'))
import bit_model as BM
import lambda_independent as LI

src = ROOT / 'bit' / 'cms_bit_k34_totalizer_t8.json'
rep = json.loads(src.read_text(encoding='utf-8'))
x = list(bytes.fromhex(rep['x_hex'])); y = list(bytes.fromhex(rep['y_hex']))
out = {'source': str(src), 'x_hex': x and bytes(x).hex(), 'y_hex': bytes(y).hex()}
for name, fn in (('bit_model.py', BM.lam), ('lambda_independent.py', LI.lam)):
    y2 = fn(x)
    out[name] = {'y_recomputed_equal': y2 == y,
                 'wt_bit_x': sum(v.bit_count() for v in x),
                 'wt_bit_y': sum(v.bit_count() for v in y2),
                 'sum': sum(v.bit_count() for v in x) + sum(v.bit_count() for v in y2),
                 'wt_byte_x': sum(1 for v in x if v),
                 'wt_byte_y': sum(1 for v in y2 if v),
                 'x_byte0_nonzero': x[0] != 0}
out['pass'] = all(out[n]['y_recomputed_equal'] and out[n]['sum'] == 32
                  for n in ('bit_model.py', 'lambda_independent.py')) and x[0] != 0
(HERE / 'witness32_recheck.json').write_text(json.dumps(out, indent=2), encoding='utf-8')
print(json.dumps(out, indent=2))
