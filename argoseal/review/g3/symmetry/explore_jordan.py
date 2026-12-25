# -*- coding: utf-8 -*-
"""Scratch: Jordan structure of Lambda over GF(2) and GF(256)."""
import sys, time
sys.path.insert(0, 'review/g3/symmetry')
from explore import *

def rank_rows(rows, n):
    rows = rows[:]
    r = 0
    for col in range(n):
        p = None
        for i in range(r, len(rows)):
            if (rows[i] >> col) & 1:
                p = i; break
        if p is None: continue
        rows[r], rows[p] = rows[p], rows[r]
        piv = rows[r]
        for i in range(len(rows)):
            if i != r and ((rows[i] >> col) & 1):
                rows[i] ^= piv
        r += 1
        if r == len(rows): break
    return r

def matmul_rows(A, B):
    out = []
    for row in A:
        x = 0
        while row:
            lsb = row & -row
            j = lsb.bit_length()-1
            x ^= B[j]
            row ^= lsb
        out.append(x)
    return out

def matpow_rows(A, e, n):
    R = [1 << i for i in range(n)]
    while e:
        if e & 1: R = matmul_rows(R, A)
        A = matmul_rows(A, A)
        e >>= 1
    return R

def jordan_F2():
    n = 512
    cols = []
    for j in range(n):
        x = [0]*64; x[j//8] = 1 << (j % 8)
        y = Lambda(x)
        cols.append(sum(y[i] << (8*i + b) for i in range(64) for b in range(8) if (y[i]>>b)&1))
    # rows[i] has bit j = (output bit i of column j)
    rows = []
    for i in range(n):
        rows.append(sum((cols[j] >> i) & 1 << j for j in range(n)))
    # N = Lambda + I (XOR I): toggle bit i in row i
    N = [rows[i] ^ (1 << i) for i in range(n)]
    nulls = []
    P = [1 << i for i in range(n)]
    for j in range(1, 513):
        P = matmul_rows(P, N)
        r = rank_rows(P, n)
        nulls.append(n - r)
        if nulls[-1] == n:
            break
    # block sizes from nullities differences
    diffs = [nulls[0]] + [nulls[i]-nulls[i-1] for i in range(1, len(nulls))]
    blocks = []
    for j, d in enumerate(diffs, start=1):
        blocks += [j]*d
    # b_j = # blocks size >= j = diffs[j-1]
    dim = sum(d*d for d in diffs)
    return nulls, diffs, blocks, dim

def jordan_F256():
    n = 64
    # N = Lambda^T? rows of LM: N = LM + I
    N = [[LM[i][j] ^ (1 if i == j else 0) for j in range(n)] for i in range(n)]
    def mm(A,B):
        return [[XOR_reduce([gmul(A[i][k],B[k][j]) for k in range(n)]) for j in range(n)] for i in range(n)]
    def rank(A):
        A=[row[:] for row in A]; r=0
        for c in range(n):
            p=None
            for i in range(r,n):
                if A[i][c]: p=i;break
            if p is None: continue
            A[r],A[p]=A[p],A[r]
            inv=pow_gf(A[r][c],254)
            A[r]=[gmul(v,inv) for v in A[r]]
            for i in range(n):
                if i!=r and A[i][c]:
                    cc=A[i][c]
                    A[i]=[A[i][j]^gmul(cc,A[r][j]) for j in range(n)]
            r+=1
        return r
    nulls=[]; P=[[1 if i==j else 0 for j in range(n)] for i in range(n)]
    for j in range(1,65):
        P=mm(P,N)
        nulls.append(n-rank(P))
        if nulls[-1]==n: break
    diffs=[nulls[0]]+[nulls[i]-nulls[i-1] for i in range(1,len(nulls))]
    blocks=[]
    for j,d in enumerate(diffs,start=1): blocks += [j]*d
    dim=sum(d*d for d in diffs)
    return nulls,diffs,blocks,dim

if __name__=='__main__':
    t=time.time()
    nulls256,diffs256,blocks256,dim256=jordan_F256()
    print('GF256 nullities',nulls256)
    print('GF256 Jordan blocks',blocks256,'dim C=',dim256,'time',time.time()-t)
    sys.stdout.flush()
    nulls2,diffs2,blocks2,dim2=jordan_F2()
    print('GF2 nullities',nulls2)
    print('GF2 block sizes',blocks2)
    print('GF2 dim C=',dim2,'ratio to F256 dim=',dim2/dim256 if dim256 else None,'time',time.time()-t)
