"""Independent SAT encoding of the SAME sound 3-transition MDS activity bound.
Minicard handles the endpoint cardinality constraint natively.  No proof log is
assumed; this is a second solver check, while the mathematical lower bound is
also established by HiGHS.  Layer l->l+1 uses mode l only.
"""
from __future__ import annotations
import json, sys, time
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "_pydeps"))
from pysat.solvers import Minicard
HERE=Path(__file__).resolve().parent

def ids(mode,line):
    if mode==0: return [16*n+4*(line>>2)+(line&3) for n in range(4)]
    if mode==1: return [16*(line>>2)+4*n+(line&3) for n in range(4)]
    return [16*(line>>2)+4*(line&3)+n for n in range(4)]

def main(cap):
    S=Minicard()
    # WLOG cell 0 active: a0[0]=1, variable 1.
    S.add_clause([1])
    for l in range(3):
        for line in range(16):
            allv=[1+l*64+i for i in ids(l,line)] + [1+(l+1)*64+i for i in ids(l,line)]
            # Forbid every 8-bit activity assignment where the line is locally
            # inconsistent with a 4x4 MDS matrix: s=0,t>0; s>0,t=0; s+t<=4.
            for mask in range(256):
                s=sum((mask>>j)&1 for j in range(4))
                t=sum((mask>>j)&1 for j in range(4,8))
                if (s==0 and t==0) or (s>0 and t>0 and s+t>=5): continue
                S.add_clause([-(allv[j] if (mask>>j)&1 else -allv[j]) for j in range(8)])
    # endpoints (layers 0 and 3) at most cap, native Minicard constraint
    lits=list(range(1,65))+list(range(193,257))
    ok=S.add_atmost(lits,cap)
    t0=time.time(); ans=S.solve(); elapsed=time.time()-t0
    out={'solver':'Minicard (PySAT)','cap':cap,'answer':'SAT' if ans else 'UNSAT',
         'seconds':elapsed,'add_atmost_return':ok,'native_atmost':True}
    if ans:
        model=S.get_model(); pos={v for v in model if v>0}
        bits=[''.join('1' if 1+l*64+i in pos else '0' for i in range(64)) for l in range(4)]
        out['weights']=[b.count('1') for b in bits]; out['bits']=bits
    print(json.dumps(out,indent=2),flush=True)
    (HERE/f'minicard_activity_K{cap}.json').write_text(json.dumps(out,indent=2),encoding='utf-8')
    S.delete()

if __name__=='__main__':
    main(int(sys.argv[1]) if len(sys.argv)>1 else 19)
