"""Independent bit-level model for Lambda_tensor, written from docs/SPEC-A2.md 5.1.
Writes model metadata only; no dependency on other G3 branches.
"""
import json, sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
M=((2,3,1,1),(1,2,3,1),(1,1,2,3),(3,1,1,2))

def gf_mul(a,b):
    p=0
    for _ in range(8):
        if b&1: p^=a
        a<<=1
        if a&0x100: a^=0x11B
        b>>=1
    return p&0xFF

def idx(mode,line,n):
    if mode==0: return 16*n+4*(line>>2)+(line&3)
    if mode==1: return 16*(line>>2)+4*n+(line&3)
    return 16*(line>>2)+4*(line&3)+n

def lam(x):
    a=list(x)
    for mode in (0,1,2):
        b=list(a)
        for line in range(16):
            v=[a[idx(mode,line,n)] for n in range(4)]
            for r in range(4):
                acc=0
                for c in range(4): acc^=gf_mul(M[r][c],v[c])
                b[idx(mode,line,r)]=acc
        a=b
    y=[0]*64
    for n in range(64): y[(5*n+17)&63]=a[n]
    return y

def bitwt(v): return sum(x.bit_count() for x in v)

# columns: for each input bit k=8*j+b, the 512-bit output mask (byte i occupies bits 8*i..8*i+7)
COLS=[]
for j in range(64):
    for b in range(8):
        e=[0]*64; e[j]=1<<b
        y=lam(e); m=0
        for i,v in enumerate(y): m |= v<<(8*i)
        COLS.append(m)

def lam_bits(xmask):
    y=0
    while xmask:
        l=xmask&-xmask; y^=COLS[l.bit_length()-1]; xmask^=l
    return y

def self_test():
    # SPEC witness 0e090d0b||0^60: 11+23=34
    x=[0]*64; x[:4]=[0x0e,0x09,0x0d,0x0b]
    y=lam(x)
    assert bitwt(x)==11 and bitwt(y)==23
    xm=sum(v<<(8*j) for j,v in enumerate(x))
    ym=lam_bits(xm)
    assert ym==sum(v<<(8*i) for i,v in enumerate(y))
    # linearity on 200 random masks: lam_bits(a^b)==lam_bits(a)^lam_bits(b)
    import random
    rng=random.Random(7)
    for _ in range(200):
        a=rng.getrandbits(512); b=rng.getrandbits(512)
        assert lam_bits(a)^lam_bits(b)==lam_bits(a^b)
    # GB(256) M invertibility: M^8? verify Lambda bijective via inverse matrix check
    MINV=((14,11,13,9),(9,14,11,13),(13,9,14,11),(11,13,9,14))
    for i in range(4):
        for j in range(4):
            acc=0
            for k in range(4): acc^=gf_mul(M[i][k],MINV[k][j])
            assert acc==(i==j)
    return {'witness_x':bytes(x).hex(),'witness_y':bytes(y).hex(),'wt_bit_x':11,'wt_bit_y':23,'sum':34}

if __name__=='__main__':
    print(json.dumps(self_test()))
    (HERE/'bit_matrix_columns.json').write_text(json.dumps({'format':'COLS[k] is 512-bit output mask for input bit k=8*byte+bit; columns from SPEC Lambda','n':512,'cols':[hex(c) for c in COLS]}))
