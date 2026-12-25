import sys, json
from pathlib import Path
HERE=Path(__file__).resolve().parent; G3=HERE.parent
sys.path.insert(0,str(G3/'_pydeps')); sys.path.insert(0,str(HERE)); sys.path.insert(0,str(G3/'bit_milp2'))
from oracle import Oracle
import spec_lambda as SL
import master_benders as MB
o=Oracle()
x=list(SL.witness32()); layers=SL.lam_layers(x); y=SL.lam(x)
Sw=[i for i in range(64) if x[i]]; Uw=[i for i in range(64) if layers[3][i]]; Tw=MB.sigma_set(Uw)
print('Sw',Sw,'Uw',Uw,'Tw',Tw)
print('Tw == y support?', Tw==[i for i in range(64) if y[i]])
print('dim oracle(Sw,Tw)', o.subspace(Sw,Tw)[0])
h,cell,z=MB.build_master_real()
for i in range(64):
    h.changeColBounds(cell[0][i].index, 1 if i in Sw else 0, 1 if i in Sw else 0)
    h.changeColBounds(cell[3][i].index, 1 if i in Uw else 0, 1 if i in Uw else 0)
h.setOptionValue('output_flag',False); h.run()
print('master with witness supports:', h.modelStatusToString(h.getModelStatus()))
# also check symmetry action on the support pair reproduces valid supports
for d in (0,1,5,17,63):
    p=MB.TRANSLATIONS[d]; S2=MB.translate_set(Sw,p); U2=MB.translate_set(Uw,p); T2=MB.sigma_set(U2)
    dim,basis=o.subspace(S2,T2)
    w,_,_=o.min_weight(basis,stop_at=30) if dim<=22 else (None,None,None)
    print('d',d,'dim',dim,'minw',w)
