"""Same sound MDS activity relaxation for d-fold 4-way MDS tensor (d=1,2)."""
from __future__ import annotations
import json, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "_pydeps"))
import highspy
HERE=Path(__file__).resolve().parent

def main(d):
    N=4**d
    def idx(mode,line,row):
        pos=list(range(d)) # line's coordinates for non-varying axes, constructed below
        # line is integer over the d-1 non-mode coordinates (base 4)
        coords=[0]*d
        q=line
        for ax in reversed([x for x in range(d) if x!=mode]):
            coords[ax]=q%4; q//=4
        coords[mode]=row
        n=0
        for c in coords: n=4*n+c
        return n
    h=highspy.Highs(); h.setOptionValue('output_flag',False); h.setOptionValue('time_limit',60.0)
    a=[[h.addVariable(lb=0,ub=1,obj=(1 if l in (0,d) else 0),type=highspy.HighsVarType.kInteger) for _ in range(N)] for l in range(d+1)]
    h.changeColBounds(a[0][0].index,1,1)
    for l in range(d):
        for line in range(4**(d-1)):
            z=h.addVariable(lb=0,ub=1,obj=0,type=highspy.HighsVarType.kInteger)
            ins=[a[l][idx(l,line,r)] for r in range(4)]
            outs=[a[l+1][idx(l,line,r)] for r in range(4)]
            for v in ins+outs: h.addConstr(v-z<=0)
            h.addConstr(sum(ins)+sum(outs)-5*z>=0)
    h.run(); info=h.getInfo(); sol=h.getSolution()
    w=[sum(round(sol.col_value[a[l][p].index]) for p in range(N)) for l in range(d+1)]
    res={'d':d,'status':h.modelStatusToString(h.getModelStatus()),'objective':info.objective_function_value,'weights':w,'mip_gap':info.mip_gap}
    (HERE/f'activity_ilp_small_dim{d}.json').write_text(json.dumps(res,indent=2),encoding='utf-8')
    print(json.dumps(res))
if __name__=='__main__':
    for d in map(int,sys.argv[1:] or ['1','2']): main(d)
