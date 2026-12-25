import sys, random
from pathlib import Path
HERE=Path(__file__).resolve().parent; G3=HERE.parent
sys.path.insert(0,str(G3/'_pydeps')); sys.path.insert(0,str(G3/'bit'))
from oracle import Oracle
o=Oracle()
def sigma(n): return (5*n+17)&63
def sigmainv(j): return (13*(j-17))&63   # 5*13=65=1 mod 64
def perm_d(da,db,dc):
    p=[0]*64
    for i in range(64):
        a=(i>>4)&3; b=(i>>2)&3; c=i&3
        p[i]=16*((a+da)&3)+4*((b+db)&3)+((c+dc)&3)
    return p
def apply_perm(xm,p):
    y=0
    for i in range(64):
        y |= ((xm>>(8*i))&0xFF) << (8*p[i])
    return y
rng=random.Random(1)
xs=[rng.getrandbits(512) for _ in range(3)]+[1<<k for k in (0,1,7,8,9,100,511)]
bad=0; tot=0
for d in range(64):
    da=d>>4; db=(d>>2)&3; dc=d&3
    p=perm_d(da,db,dc)
    rho=[None]*64
    for n in range(64):
        rho[sigma(n)]=sigma(p[n])
    for x in xs:
        tot+=1
        if o.apply(apply_perm(x,p)) != apply_perm(o.apply(x),rho): bad+=1
print('conjugated translation failures:',bad,'of',tot)
import json
json.dump({'note':'rho_d = sigma o pi_d o sigma^-1 for tensor translations pi_d (d=16da+4db+dc)','tensor_translations':{str(d):perm_d(d>>4,(d>>2)&3,d&3) for d in range(64)}}, open('symmetry_group.json','w'))
