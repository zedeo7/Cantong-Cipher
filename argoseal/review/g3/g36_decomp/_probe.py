import sys, time, json
from pathlib import Path
HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / '_pydeps'))
sys.path.insert(0, str(ROOT / 'bit_milp2'))
from spec_lambda import build_matrix, lam, bit_weight, byte_weight, witness32
A = build_matrix()
ROWS = [0]*512
for j in range(512):
    r=0
    for i in range(512):
        if A[j][i]: r |= 1<<i
    ROWS[j]=r
COLS=[0]*512
for i in range(512):
    c=0
    for j in range(512):
        if A[j][i]: c |= 1<<j
    COLS[i]=c
x=list(witness32()); y=lam(x)
S={i for i in range(64) if x[i]}; T={i for i in range(64) if y[i]}
print('witness S',sorted(S),'T',sorted(T), len(S),len(T),'wt',bit_weight(x),bit_weight(y))
print('fx',sum(v.bit_count() for v in x)==22)
t=time.time()
def oracle(S,T):
    cols=[8*i+b for i in S for b in range(8)]
    mask=0
    for c in cols: mask|=1<<c
    pos={c:k for k,c in enumerate(cols)}
    piv={}
    for j in range(512):
        if (j>>3) in T: continue
        rr=ROWS[j]&mask
        r=0
        while rr:
            l=rr&-rr; c=l.bit_length()-1; rr^=l
            r|=1<<pos[c]
        while r:
            p=r.bit_length()-1
            if p in piv: r^=piv[p]
            else: piv[p]=r; break
    dim=len(cols)-len(piv)
    return dim, piv, cols
dim,piv,cols=oracle(S,T)
print('dim',dim,'oracle time',time.time()-t)
