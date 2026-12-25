import sys, random, time
sys.path.insert(0, "review/g3/symmetry")
from explore import *
from explore_jordan import rank_rows

n = 512
cols = []
for j in range(n):
    x = [0]*64; x[j//8] = 1 << (j % 8); y = Lambda(x)
    cols.append(sum(((y[i] >> b) & 1) << (8*i+b) for i in range(64) for b in range(8)))
rows = [sum(((cols[j] >> i) & 1) << j for j in range(n)) for i in range(n)]
print("rank Lambda", rank_rows(rows, n))
print("rank I+Lambda", rank_rows([rows[i] ^ (1 << i) for i in range(n)], n))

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
N = [rows[i] ^ (1 << i) for i in range(n)]
P = [1 << i for i in range(n)]
nulls = []
for j in range(1, 70):
    P = matmul_rows(P, N)
    r = rank_rows(P, n)
    nulls.append(n-r)
    print(j, n-r, flush=True)
    if n-r == n: break
print("subspace check: ker N^64 full?", nulls[-1] == n)
# expected 8,16,...,512
