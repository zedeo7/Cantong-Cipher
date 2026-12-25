"""Recompute the explicit weight-20 witness of Lambda from SPEC section 5.1.
Also checks on many vectors that wt(sigma(z))=wt(z), the basis of replacing
B_byte(Lambda) by the sigma-free tensor-product branch number.
"""
from __future__ import annotations
import json, random
from pathlib import Path
HERE=Path(__file__).resolve().parent
M=((2,3,1,1),(1,2,3,1),(1,1,2,3),(3,1,1,2))

def mul(a,b):
    r=0
    while b:
        if b&1:r^=a
        a<<=1
        if a&0x100:a^=0x11b
        b>>=1
    return r&255

def pos(mode,line,row):
    if mode==0:return 16*row+4*(line>>2)+(line&3)
    if mode==1:return 16*(line>>2)+4*row+(line&3)
    return 16*(line>>2)+4*(line&3)+row

def A(x):
    a=list(x)
    for mode in range(3):
        b=list(a)
        for line in range(16):
            v=[a[pos(mode,line,c)] for c in range(4)]
            for r in range(4):
                y=0
                for c in range(4):y^=mul(M[r][c],v[c])
                b[pos(mode,line,r)]=y
        a=b
    return a

def sig(z):
    y=[0]*64
    for n,v in enumerate(z):y[(5*n+17)&63]=v
    return y

def wt(x):return sum(v!=0 for v in x)
def bitwt(x):return sum(v.bit_count() for v in x)

x0=bytes.fromhex('0e090d0b'+'00'*60)
x=list(x0); z=A(x); y=sig(z)
# Also the strided placement listed in G3.2.
xs=list(bytes.fromhex('0e000000090000000d0000000b000000'+'00'*48)); ys=sig(A(xs))
rng=random.Random(20261225)
checks=0
for _ in range(200):
    v=[rng.randrange(256) for _ in range(64)]
    assert wt(sig(v))==wt(v)
    assert bitwt(sig(v))==bitwt(v)
    checks+=1
out={'x_hex':x0.hex(),'y_hex':bytes(y).hex(),
     'wt_x':wt(x),'wt_Ax':wt(z),'wt_Lambda_x':wt(y),
     'byte_sum':wt(x)+wt(y),'bit_wt_x':bitwt(x),'bit_wt_y':bitwt(y),'bit_sum':bitwt(x)+bitwt(y),
     'wt_x_strided':wt(xs),'wt_Lambda_x_strided':wt(ys),
     'sigma_weight_preservation_random_vectors':checks}
print(json.dumps(out,indent=2))
(HERE/'witness_recomputed.json').write_text(json.dumps(out,indent=2),encoding='utf-8')
