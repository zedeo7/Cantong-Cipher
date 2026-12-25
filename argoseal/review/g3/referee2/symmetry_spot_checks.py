#!/usr/bin/env python3
"""Referee2 spot checks of G3.2_SYMMETRY.md (independent matrix code;
C20c/P_T are taken from review/g3/attack/attack_model.py, which is KAT-checked)."""
import json, os, sys, time

HERE=os.path.dirname(os.path.abspath(__file__))
ROOT=os.path.abspath(os.path.join(HERE,"..","..",".."))
sys.path.insert(0,os.path.join(ROOT,"review","g3","attack"))
import attack_model as AM

M=[[2,3,1,1],[1,2,3,1],[1,1,2,3],[3,1,1,2]]
def mul(a,b):
    r=0
    for _ in range(8):
        if b&1: r^=a
        a=((a<<1)&255)^(0x1b if a&128 else 0); b>>=1
    return r
def inv(a):
    for b in range(1,256):
        if mul(a,b)==1: return b
    raise ValueError(a)
def mode(v,md):
    y=[0]*64
    for line in range(16):
        if md==0: ids=[16*n+4*(line>>2)+(line&3) for n in range(4)]
        elif md==1: ids=[16*(line>>2)+4*n+(line&3) for n in range(4)]
        else: ids=[16*(line>>2)+4*(line&3)+n for n in range(4)]
        z=[v[i] for i in ids]
        for r in range(4):
            y[ids[r]]=mul(M[r][0],z[0])^mul(M[r][1],z[1])^mul(M[r][2],z[2])^mul(M[r][3],z[3])
    return y
def sigma(v):
    y=[0]*64
    for n in range(64): y[(5*n+17)&63]=v[n]
    return y
def lam(v):
    for md in (0,1,2): v=mode(v,md)
    return sigma(v)
def gf256_rank(rows,n=64):
    A=[r[:] for r in rows]; r=0
    for col in range(n):
        piv=None
        for i in range(r,len(A)):
            if A[i][col]: piv=i; break
        if piv is None: continue
        A[r],A[piv]=A[piv],A[r]
        iv=inv(A[r][col]); A[r]=[mul(x,iv) for x in A[r]]
        for i in range(len(A)):
            if i!=r and A[i][col]:
                f=A[i][col]; A[i]=[a^mul(f,b) for a,b in zip(A[i],A[r])]
        r+=1
        if r==len(A): break
    return r
def gf2_rank(rows):
    piv={}
    for v in rows:
        while v:
            b=v.bit_length()-1
            if b in piv: v^=piv[b]
            else: piv[b]=v; break
    return len(piv)
def gf2_nullspace(rows,n=512):
    A=list(rows); piv=[]; r=0
    for col in range(n):
        q=None
        for i in range(r,len(A)):
            if (A[i]>>col)&1: q=i; break
        if q is None: continue
        A[r],A[q]=A[q],A[r]
        for i in range(len(A)):
            if i!=r and ((A[i]>>col)&1): A[i]^=A[r]
        piv.append(col); r+=1
        if r==len(A): break
    free=[c for c in range(n) if c not in set(piv)]
    basis=[]
    for f in free:
        v=1<<f
        for i,p in enumerate(piv):
            if (A[i]>>f)&1: v|=1<<p
        basis.append(v)
    return basis
def rows_mul(A,B):
    out=[]
    for a in A:
        v=0; x=a
        while x:
            lsb=x&-x; v^=B[lsb.bit_length()-1]; x^=lsb
        out.append(v)
    return out
def to_int_le(v):
    # v list of 64 bytes, bit j = byte j bit (j%8); little-endian byte order, LSB-first bits
    z=0
    for i,b in enumerate(v):
        for t in range(8):
            if (b>>t)&1: z|=1<<(8*i+t)
    return z

def main():
    t0=time.time(); out={}
    # Lambda matrix, GF(256) and GF(2)
    L=[[0]*64 for _ in range(64)]
    for j in range(64):
        e=[0]*64; e[j]=1; c=lam(e)
        for i in range(64): L[i][j]=c[i]
    # build GF(2) rows directly from images of bit basis
    cols2=[]
    for j in range(512):
        e=[0]*64; e[j>>3]=1<<(j&7); cols2.append(to_int_le(lam(e)))
    rows2=[0]*512
    for j,c in enumerate(cols2):
        while c:
            lsb=c&-c; rows2[lsb.bit_length()-1]|=1<<j; c^=lsb
    Irows=[1<<i for i in range(512)]
    NI=[a^b for a,b in zip(rows2,Irows)]
    out["gf2"]={"rank_Lambda":gf2_rank(rows2),"rank_I_plus_Lambda":gf2_rank(NI),
                "nullity_I_plus_Lambda":512-gf2_rank(NI)}
    # nullspace basis and constant-block check
    ns=gf2_nullspace(NI)
    const_ok=True
    for v in ns:
        bs=[(v>>(8*i))&255 for i in range(64)]
        if len(set(bs))!=1: const_ok=False
    out["gf2"]["kernel_basis_is_constant_blocks"]=const_ok
    out["gf2"]["kernel_basis_count"]=len(ns)
    # N^k nullities k=1..64
    P=[1<<i for i in range(512)]   # identity
    nulls=[]; zero_at=None
    for k in range(1,65):
        P=rows_mul(P,NI)
        rk=gf2_rank(P); nulls.append(512-rk)
        if rk==0 and zero_at is None: zero_at=k
    out["gf2"]["nullities_Nk_k1_to_64"]=nulls
    out["gf2"]["nullity_sequence_is_8k"]=nulls==[8*k for k in range(1,65)]
    out["gf2"]["first_k_with_Nk_zero"]=zero_at
    out["gf2"]["centralizer_dim_formula_sum_increments_squared"]=sum((nulls[i]-(nulls[i-1] if i else 0))**2 for i in range(64))
    out["gf2"]["centralizer_dim_claim_4096"]=out["gf2"]["centralizer_dim_formula_sum_increments_squared"]==4096
    # GF(256) Krylov ranks
    def N(v): return [a^b for a,b in zip(lam(v),v)]
    def krylov_rank(v0):
        cols=[]; v=v0[:]
        for _ in range(64):
            cols.append(v[:]); v=N(v)
        # rank of columns = rank of rows transpose
        rows=[[cols[j][i] for j in range(64)] for i in range(64)]
        return gf256_rank(rows,64), v
    e0=[0]*64; e0[0]=1
    r_e0,after=krylov_rank(e0)
    out["gf256"]={"krylov_rank_e0_N0_to_N63":r_e0,"N64_e0_is_zero":not any(after)}
    g0=[x for x in AM.c20c(bytes(64))]
    p0=[x for x in AM.p_t(bytes(64))]
    r_g,_=krylov_rank(g0); r_p,_=krylov_rank(p0)
    out["gf256"]["krylov_rank_C20c_0"]=r_g
    out["gf256"]["krylov_rank_PT_0"]=r_p
    out["gf256"]["C20c0_cyclic_for_Lambda"]=r_g==64
    out["gf256"]["PT0_cyclic_for_Lambda"]=r_p==64
    # g0,p0 as hex
    out["gf256"]["C20c0_hex"]=bytes(g0).hex(); out["gf256"]["PT0_hex"]=bytes(p0).hex()
    # affine covariance of C20c, failure for P_T at x=0
    lamw=AM.lam_word
    d=AM.bxor(AM.RC0,lamw(AM.RC0)); e=AM.bxor(AM.RC1,lamw(AM.RC1))
    def xor(ps): return AM.bxor(*ps)
    pts=[bytes(64)]+[AM.int_to_bytes(1<<j) for j in range(512)]
    ok=0
    for x in pts:
        lhs=AM.c20c(xor((lamw(x),d))); rhs=xor((lamw(AM.c20c(x)),e))
        if lhs==rhs: ok+=1
    out["affine_covariance"]={"d_hex":d.hex(),"e_hex":e.hex(),"d_ne_e":d!=e,
        "g_lambda_d_equals_lambda_g_e_points":ok,"points_tested":len(pts),
        "PT_same_offsets_at_0": AM.p_t(d)==xor((lamw(AM.p_t(bytes(64))),e))}
    # constants under g and P_T
    gc=pc=0
    for c in range(256):
        st=bytes([c])*64; gg=AM.c20c(st); pp=AM.p_t(st)
        if len(set(gg))==1: gc+=1
        if len(set(pp))==1: pc+=1
    out["constants"]={"num_g_constants_remaining":gc,"num_PT_constants_remaining":pc,"tested":256}
    out["coverage"]="not reproduced: full 65-subspace witness table, 1536-grid sweep, 256 Fix translations, every natural-subspace row. Those remain as reported; checked independently here: GF(2) Jordan/nullity sequence, GF(256) cyclicity, kernel=constants, cyclicity of g(0)/P_T(0), covariance identity on 513 points and its failure for P_T at 0, constants not preserved."
    out["elapsed_s"]=round(time.time()-t0,3)
    s=json.dumps(out,indent=2); open(os.path.join(HERE,"symmetry_spot_checks.json"),"w",encoding="utf-8").write(s+"\n")
    print(s)

if __name__=="__main__": main()
