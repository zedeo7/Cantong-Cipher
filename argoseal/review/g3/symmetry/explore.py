# -*- coding: utf-8 -*-
"""Scratch exploration for G3.2 symmetry (not the final certificate script)."""
import random, time, sys
T0 = time.time()

def gmul(a, b):
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return p

M = [[2,3,1,1],[1,2,3,1],[1,1,2,3],[3,1,1,2]]

def tensor_A(x):
    # x: list of 64 bytes; apply M along modes 0,1,2 in order
    out = list(x)
    for mode in (0,1,2):
        nxt = [0]*64
        for line in range(16):
            if mode == 0:
                idx = [16*n + 4*(line>>2) + (line&3) for n in range(4)]
            elif mode == 1:
                idx = [16*(line>>2) + 4*n + (line&3) for n in range(4)]
            else:
                idx = [16*(line>>2) + 4*(line&3) + n for n in range(4)]
            vec = [out[i] for i in idx]
            for row in range(4):
                acc = 0
                for col in range(4):
                    acc ^= gmul(M[row][col], vec[col])
                nxt[idx[row]] = acc
        out = nxt
    return out

def sigma(x):
    out = [0]*64
    for n in range(64):
        out[(5*n+17)&63] = x[n]
    return out

def Lambda(x):
    return sigma(tensor_A(x))

# 64x64 GF(256) matrix
LM = [[0]*64 for _ in range(64)]
for j in range(64):
    x = [0]*64; x[j] = 1
    y = Lambda(x)
    for i in range(64):
        LM[i][j] = y[i]

def matvec(A, x):
    return [XOR_reduce([gmul(A[i][j], x[j]) for j in range(len(x))]) for i in range(len(A))]

def XOR_reduce(v):
    r = 0
    for a in v: r ^= a
    return r

# ---------- GF(256) polynomial ops (lists low->high) ----------
def trim(a):
    while len(a) > 1 and a[-1] == 0: a.pop()
    return a

def padd(a,b):
    n = max(len(a),len(b)); r=[0]*n
    for i in range(n): r[i] = (a[i] if i<len(a) else 0) ^ (b[i] if i<len(b) else 0)
    return trim(r)

def pscale(a,c):
    return trim([gmul(v,c) for v in a]) if c else [0]

def pmul(a,b):
    if a == [0] or b == [0]: return [0]
    r = [0]*(len(a)+len(b)-1)
    for i,ai in enumerate(a):
        if ai:
            for j,bj in enumerate(b):
                if bj: r[i+j] ^= gmul(ai,bj)
    return trim(r)

def pdivmod(a,b):
    a = a[:]; trim(a); trim(b)
    if len(a) < len(b): return [0], a
    inv = pow_gf(b[-1], 254)
    q = [0]*(len(a)-len(b)+1)
    while len(a) >= len(b) and not (len(a)==1 and a[0]==0):
        d = len(a)-len(b)
        c = gmul(a[-1], inv)
        q[d] ^= c
        for i in range(len(b)):
            a[d+i] ^= gmul(c, b[i])
        trim(a)
    return trim(q), a

def pmod(a,b): return pdivmod(a,b)[1]

def pder(a):
    r = [a[i] if i%2==1 and i < len(a) else 0 for i in range(0,len(a)-1,2)]
    # derivative coefficient of x^{i-1} = i*a_i, i odd -> a_i
    if not r: return [0]
    return trim(r)

def pgcd(a,b):
    a=trim(a[:]); b=trim(b[:])
    while not (len(b)==1 and b[0]==0):
        a,b = b, pmod(a,b)
    # make monic
    if a == [0]: return [0]
    inv = pow_gf(a[-1],254)
    return pscale(a,inv)

def ppowmod(a,e,f):
    r=[1]; a=pmod(a,f)
    while e:
        if e&1: r=pmod(pmul(r,a),f)
        a=pmod(pmul(a,a),f); e>>=1
    return r

def pow_gf(a,e):
    r=1
    while e:
        if e&1: r=gmul(r,a)
        a=gmul(a,a); e>>=1
    return r

def psqrt(f):
    # f is p-th power (all odd coeffs zero); sqrt = sum sqrt(f[2i]) x^i
    r=[]
    for i in range(0,len(f),2):
        r.append(pow_gf(f[i],128) if f[i] else 0)
    return trim(r)

def sqfree(f):
    """squarefree factorization over GF(256), char 2; return [(g,mult)]"""
    f=trim(f[:])
    if len(f)==1: return []
    fp=pder(f)
    if fp==[0]:
        g=psqrt(f)
        return [(h,2*m) for h,m in sqfree(g)]
    c=pgcd(f,fp)
    w,_=pdivmod(f,c)
    out=[]; i=1
    while not (len(w)==1 and w[0]==1):
        y=pgcd(w,c)
        z,_=pdivmod(w,y)
        if not (len(z)==1 and z[0]==1):
            out.append((z,i))
        w=y
        c,_=pdivmod(c,y)
        i+=1
    if not (len(c)==1 and c[0]==1):
        g=psqrt(c)
        for h,m in sqfree(g):
            out.append((h,m*2))
    return out

def ddf(f,qexp):
    """f squarefree; qexp = field size q=256; return [(product of exact degree d factors,d)]"""
    f=trim(f[:]); out=[]
    if len(f)==1: return out
    n=len(f)-1
    x=[0,1]
    h=x[:]
    d=1
    while 2*d <= n:
        # h = h^q mod f: q=2^8 -> 8 squarings
        for _ in range(8):
            h=pmod(pmul(h,h),f)
        g=pgcd(padd(h,x),f)
        if not (len(g)==1 and g[0]==1):
            out.append((g,d))
            f,_=pdivmod(f,g)
            h=pmod(h,f)
            n=len(f)-1
        d+=1
    if len(f)>1:
        out.append((f,n))
    return out

def edf(f,d):
    """f squarefree, all irreducible factors degree d, over GF(256)."""
    if len(f)-1 == d:
        return [f]
    if len(f)-1 == 0: return []
    while True:
        a=[random.randrange(256) for _ in range(len(f)-1)]
        a=trim(a)
        if len(a)<=1: continue
        # quadratic character: a^((q^d -1)/2) mod f
        e=(256**d - 1)//2
        h=ppowmod(a,e,f)
        g=pgcd(padd(h,[1]),f)
        if 1 < len(g)-1 < len(f)-1:
            q1,_=pdivmod(f,g)
            return edf(g,d) + edf(q1,d)

def factor_q(f):
    out=[]
    for g,m in sqfree(f):
        for h,d in ddf(g,8):
            for irr in edf(h,d):
                out.append((irr,m))
    return out

# ---------- charpoly over GF(256) via Hessenberg ----------
def hessenberg(A):
    n=len(A)
    A=[row[:] for row in A]
    for k in range(n-2):
        # find pivot row p>=k+1 with A[p][k]!=0
        p=None
        for i in range(k+1,n):
            if A[i][k]: p=i; break
        if p is None: continue
        if p != k+1:
            A[p],A[k+1]=A[k+1],A[p]
            for i in range(n):
                A[i][p],A[i][k+1]=A[i][k+1],A[i][p]
        inv=pow_gf(A[k+1][k],254)
        for i in range(k+2,n):
            if A[i][k]:
                c=gmul(A[i][k],inv)
                # row_i -= c row_{k+1}
                for j in range(k,n):
                    A[i][j] ^= gmul(c,A[k+1][j])
                # col_{k+1} += c col_i (so similarity)
                for j in range(n):
                    A[j][k+1] ^= gmul(c,A[j][i])
    return A

def charpoly_q(A):
    H=hessenberg(A); n=len(H)
    # P[0]=1 ; P[k] leading principal kxk
    P=[[1]]
    for k in range(1,n+1):
        # P_k = (x + H[k-1][k-1]) P_{k-1} + sum_{i=1}^{k-1} H[i-1][k-1] * prod_{j=i}^{k-1} H[j][j-1] * P_{i-1}
        res=pscale(P[k-1],H[k-1][k-1])
        res=padd([0]+P[k-1],res)  # x * P_{k-1}
        prod=1
        for i in range(k-1,0,-1):
            prod=gmul(prod,H[i][i-1])  # H[j][j-1] for j from i..k-1 in 0-index? H[(j)][j-1]
            if prod==0: break
            c=gmul(H[i-1][k-1],prod)
            if c:
                res=padd(res,pscale(P[i-1],c))
        P.append(trim(res))
    return P[n]

# charpoly over GF(2) is separate later.

if __name__ == '__main__':
    random.seed(12345)
    # basic checks: Lambda is GF(256)-linear
    for _ in range(20):
        x=[random.randrange(256) for _ in range(64)]; c=random.randrange(256)
        assert Lambda([gmul(c,v) for v in x]) == [gmul(c,v) for v in Lambda(x)]
    print('linear ok', time.time()-T0)
    # sigma cycle structure
    seen=set(); cycles=[]
    for n in range(64):
        if n in seen: continue
        cyc=[]; m=n
        while m not in seen:
            seen.add(m); cyc.append(m); m=(5*m+17)&63
        cycles.append(len(cyc))
    print('sigma cycles', cycles)
    # A and Lambda charpoly
    AM=[[0]*64 for _ in range(64)]
    for j in range(64):
        e=[0]*64; e[j]=1
        y=tensor_A(e)
        for i in range(64): AM[i][j]=y[i]
    print('charpoly A...')
    cpa=charpoly_q(AM)
    print('A charpoly:', [hex(v) for v in cpa])
    print('charpoly Lambda...')
    cpl=charpoly_q(LM)
    print('Lambda charpoly coeffs:', [hex(v) for v in cpl])
    print('start factor', time.time()-T0); sys.stdout.flush()
    facs=factor_q(cpl)
    print('factors', [(d, m, [hex(v) for v in f]) for f,m in facs], time.time()-T0)
