"""Verify a SAT result JSON with both independent SPEC implementations."""
import json, sys
from pathlib import Path
HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / 'bit')); sys.path.insert(0, str(ROOT / 'branch_independent'))
import bit_model as BM
import lambda_independent as LI

for arg in sys.argv[1:]:
    p = Path(arg)
    if not p.is_absolute(): p = HERE.parents[2] / p if (HERE.parents[2] / p).exists() else HERE / p
    rep = json.loads(p.read_text(encoding='utf-8'))
    if rep.get('result') != 'SAT':
        print(p.name, 'not SAT:', rep.get('result')); continue
    x = list(bytes.fromhex(rep['x_hex'])); y = list(bytes.fromhex(rep['y_hex']))
    out = {'source': str(p), 'x_hex': rep['x_hex'], 'y_hex': rep['y_hex']}
    sums = []
    for name, fn in (('bit_model.py', BM.lam), ('lambda_independent.py', LI.lam)):
        y2 = fn(x)
        s = sum(v.bit_count() for v in x) + sum(v.bit_count() for v in y2)
        sums.append(s)
        out[name] = {'y_recomputed_equal': y2 == y, 'wt_bit_x': sum(v.bit_count() for v in x),
                     'wt_bit_y': sum(v.bit_count() for v in y2), 'sum': s,
                     'wt_byte_x': sum(1 for v in x if v), 'wt_byte_y': sum(1 for v in y2 if v)}
    out['pass'] = (out['bit_model.py']['y_recomputed_equal'] and
                   out['lambda_independent.py']['y_recomputed_equal'] and
                   sums[0] == sums[1] == rep.get('sum') <= rep.get('k', 999))
    q = p.with_name(p.stem + '.verify.json')
    q.write_text(json.dumps(out, indent=2), encoding='utf-8')
    print(p.name, 'pass=', out['pass'], 'sum=', sums[0], 'x_byte0_nonzero=', x[0] != 0)
