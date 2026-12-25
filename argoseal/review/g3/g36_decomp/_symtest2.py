import sys, random
from pathlib import Path
HERE=Path(__file__).resolve().parent; G3=HERE.parent
sys.path.insert(0,str(G3/'_pydeps')); sys.path.insert(0,str(G3/'bit'))
from oracle import Oracle
o=Oracle()
def perm_from_delta(da,db,dc):
    p=[0]*64
    for i in range(64):
        a=(i>>4)&3; b=(i>>2)&3; c=i&3
        p[i]=16*((a+da)&3)+4*((b+db)&3)+((c+dc)&3)
    return p
def perm_of_index_shift(s):
    # tensor translation whose index is i -> i+s mod 64 in 0..63 integer arithmetic?
    # here s is a byte-index shift value 0..63 interpreted as integer add mod 64
    return [ (i+s)&63 for i in range(64)]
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
    p=perm_from_delta(da,db,dc)
    q=perm_of_index_shift((5*d)&63)
    for x in xs:
        tot+=1
        if o.apply(apply_perm(x,p)) != apply_perm(o.apply(x),q): bad+=1
print('twisted translation failures:',bad,'of',tot)
