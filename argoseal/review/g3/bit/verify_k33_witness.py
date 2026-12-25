import json,sys
from pathlib import Path
H=Path('review/g3/bit').resolve(); sys.path.insert(0,str(H)); sys.path.insert(0,str(H.parent/'branch_independent'))
import bit_model as BM, lambda_independent as LI
for tag in ['cms_bit_k33_totalizer_t8']:
    r=json.loads((H/(tag+'.json')).read_text()); x=list(bytes.fromhex(r['x_hex'])); y=list(bytes.fromhex(r['y_hex']))
    ok=BM.lam(x)==y and LI.lam(x)==y
    print(tag,'result',r['result'],'s',r['seconds'],'xwt',sum(v.bit_count() for v in x),'ywt',sum(v.bit_count() for v in y),'ok',ok,'byte',sum(1 for v in x if v),sum(1 for v in y if v))
    (H/(tag+'_verify.json')).write_text(json.dumps({'tag':tag,'y_equal_own':BM.lam(x)==y,'y_equal_independent':LI.lam(x)==y,'wt_bit_x':sum(v.bit_count() for v in x),'wt_bit_y':sum(v.bit_count() for v in y),'sum':sum(v.bit_count() for v in x)+sum(v.bit_count() for v in y)},indent=2))
