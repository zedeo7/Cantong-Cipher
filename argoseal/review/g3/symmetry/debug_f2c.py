import sys, random, time
sys.path.insert(0, "review/g3/symmetry")
from explore import *
from explore_jordan import rank_rows

n = 512
cols = []
for j in range(n):
    x = [0]*64; x[j//8] = 1 << (j % 8); y = Lambda(x)
    cols.append(sum(y[i] << (8*i+b) for i in range(64) for b in range(8) if (y[i] >> b) & 1))
rows = [sum(((cols[j] >> i) & 1) << j for j in range(n)) for i in range(n)]

random.seed(7)
for trial in range(3):
    x = [random.randrange(256) for _ in range(64)]
    y = Lambda(x)
    xb = sum(x[i] << (8*i+b) for i in range(64) for b in range(8) if (x[i] >> b) & 1)
    yb = 0
    for i in range(n):
        yb |= ((rows[i] & xb).bit_count() & 1) << i
    yb2 = sum(y[i] << (8*i+b) for i in range(64) for b in range(8) if (y[i] >> b) & 1)
    print(trial, yb == yb2, hex(yb)[:40], hex(yb2)[:40])
# test rank of random invertible matrix
import random as rr
A = [1 << i for i in range(n)]
for _ in range(200):
    i, j = rr.randrange(n), rr.randrange(n)
    if i != j: A[i] ^= 1 << j
print("random invertible rank", rank_rows(A, n))
print("rank Lambda again", rank_rows(rows, n))
# print kernel? check pi*Lambda? maybe LM construction wrong
# Compare LM matvec on e_j to Lambda
for j in [0, 1, 8, 9, 63]:
    e = [0]*64; e[j] = 1
    print(j, matvec(LM, e) == Lambda(e), [hex(v) for v in matvec(LM,e)[:4]], [hex(v) for v in Lambda(e)[:4]])
