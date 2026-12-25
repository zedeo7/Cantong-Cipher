#!/usr/bin/env python3
"""Independent, from-spec recomputation of the B_byte=20 witness and the
transpose/dual witness.  Does not import t64_model.py or any solver code.

Also computes bit Hamming weights as an upper bound on B_bit.
"""
import json, os, random, time
HERE=os.path.dirname(os.path.abspath(__file__))
M=[[2,3,1,1],[1,2,3,1],[1,1,2,3],[3,1,1,2]]
def mul(a,b):
    r=0
    for _ in range(8):
        if b&1:r^=a
        a=((a<<1)&255)^(0x1b if a&128 else 0); b>>=1
    return r
def inv(a):
    # brute inverse in GF(256), independent of exponent tables
    for b in range(1,256):
        if mul(a,b)==1:return b
    raise ValueError(a)
def mode(v,mode,transpose=False):
    A=[[M[j][i] for j in range(4)] for i in range(4)] if transpose else M
    out=[0]*64
    for line in range(16):
        if mode==0: ids=[16*n+4*(line>>2)+(line&3) for n in range(4)]
        elif mode==1: ids=[16*(line>>2)+4*n+(line&3) for n in range(4)]
        else: ids=[16*(line>>2)+4*(line&3)+n for n in range(4)]
        z=[v[i] for i in ids]
        for r in range(4):
            out[ids[r]]=mul(A[r][0],z[0])^mul(A[r][1],z[1])^mul(A[r][2],z[2])^mul(A[r][3],z[3])
    return out
def sigma(v):
    y=[0]*64
    for n in range(64):y[(5*n+17)%64]=v[n]
    return y
def sigma_adj(v):
    return [v[(5*n+17)%64] for n in range(64)]
def lam(v):
    for m in (0,1,2):v=mode(v,m)
    return sigma(v)
def lam_dual(v):
    # Lambda= S M2 M1 M0 (column convention); dual= M0^T M1^T M2^T S^T.
    v=sigma_adj(v)
    for m in (2,1,0):v=mode(v,m,True)
    return v
def revaxes(v):
    y=[0]*64
    for i in range(4):
        for j in range(4):
            for k in range(4):y[((3-i)*4+(3-j))*4+(3-k)]=v[(i*4+j)*4+k]
    return y
def wt(v):return sum(a!=0 for a in v)
def bwt(v):return sum(bin(a).count('1') for a in v)

def main():
    t0=time.time()
    x=list(bytes.fromhex('0e090d0b'+'00'*60))
    y0=mode(x,0); y1=mode(y0,1); y2=mode(y1,2); y=sigma(y2)
    # transpose sanity: <Lam x,z>=<x,Lam^T z> over GF(256)
    checks=[]
    rng=random.Random(3220)
    for _ in range(8):
        a=[rng.randrange(256) for _ in range(64)]; z=[rng.randrange(256) for _ in range(64)]
        A=lam(a); B=lam_dual(z)
        lhs=0;rhs=0
        for p,q in zip(A,z):lhs^=mul(p,q)
        for p,q in zip(a,B):rhs^=mul(p,q)
        checks.append(lhs==rhs)
    xl=sigma(revaxes(x)); yl=lam_dual(xl)
    # Verify braced relation to primal witness without transpose code.
    rel=revaxes(sigma_adj(xl))==x
    out={
      'witness_bytes':{'x_hex':bytes(x).hex(),'y_hex':bytes(y).hex(),'wt_x':wt(x),'wt_y':wt(y),'branch_sum':wt(x)+wt(y),
                       'mode_weights':[wt(y0),wt(y1),wt(y2),wt(y)],
                       'bitweight_x':bwt(x),'bitweight_y':bwt(y),'bitbranch_sum':bwt(x)+bwt(y)},
      'transpose_inner_products_all_equal':all(checks),'transpose_checks':checks,
      'dual_witness':{'x_dual_hex':bytes(xl).hex(),'LambdaT_x_hex':bytes(yl).hex(),'wt_x':wt(xl),'wt_LambdaT_x':wt(yl),'branch_sum':wt(xl)+wt(yl),
                      'bitweight_x':bwt(xl),'bitweight_LambdaT_x':bwt(yl)},
      'dual_relation_check_revaxes_sigmaadj_xdual_equals_x':rel,
      'elapsed_s':round(time.time()-t0,3),
    }
    print(json.dumps(out,indent=2))
    with open(os.path.join(HERE,'witness_verification.json'),'w') as f:json.dump(out,f,indent=2)
if __name__=='__main__':main()
