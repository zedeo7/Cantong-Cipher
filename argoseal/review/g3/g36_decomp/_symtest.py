import sys, random
from pathlib import Path
HERE=Path(__file__).resolve().parent; G3=HERE.parent
sys.path.insert(0,str(G3/'_pydeps')); sys.path.insert(0,str(G3/'bit'))
from oracle import Oracle
o=Oracle()
def perm(da,db,dc):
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
bad=0
for da in range(4):
 for db in range(4):
  for dc in range(4):
   p=perm(da,db,dc)
   for x in xs:
        if o.apply(apply_perm(x,p)) != apply_perm(o.apply(x),p): bad+=1
print('translation commutation failures:', bad)
# also check the cut symmetry: inverse images on activities equal p
