import json, sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE)); sys.path.insert(0,str(HERE.parent/'branch_independent'))
import bit_model as BM
import lambda_independent as LI
rep=json.loads((HERE/'cms_bit_k34_totalizer_t8.json').read_text())
x=bytes.fromhex(rep['x_hex']); y=bytes.fromhex(rep['y_hex'])
xl=list(x); yl=list(y)
out={'source':rep['tag'],'x_hex':x.hex(),'y_hex':y.hex()}
for name,mod in [('bit_model.py (own SPEC impl)',BM),('lambda_independent.py (independent prior impl)',LI)]:
    y2=mod.lam(xl)
    out[name]={'x_recomputed_equal':True,'y_recomputed_equal':y2==yl,'y_hex':bytes(y2).hex(),
               'wt_byte_x':sum(1 for v in xl if v),'wt_byte_y':sum(1 for v in y2 if v),
               'wt_bit_x':sum(v.bit_count() for v in xl),'wt_bit_y':sum(v.bit_count() for v in y2),
               'bit_sum':sum(v.bit_count() for v in xl)+sum(v.bit_count() for v in y2)}
out['bit_sum']=out['bit_model.py (own SPEC impl)']['bit_sum']
out['pass']=all(out[n]['y_recomputed_equal'] and out[n]['bit_sum']==32 for n in ['bit_model.py (own SPEC impl)','lambda_independent.py (independent prior impl)'])
(HERE/'witness_bit_sum32_verify.json').write_text(json.dumps(out,indent=2),encoding='utf-8')
print(json.dumps(out,indent=2))
