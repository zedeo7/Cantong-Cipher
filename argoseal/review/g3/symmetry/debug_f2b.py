import sys, time
sys.path.insert(0, "review/g3/symmetry")
from explore import *
from explore_jordan import rank_rows

n = 512
t = time.time()
cols = []
for j in range(n):
    x = [0]*64; x[j//8] = 1 << (j % 8); y = Lambda(x)
    cols.append(sum(y[i] << (8*i+b) for i in range(64) for b in range(8) if (y[i] >> b) & 1))
rows = [sum(((cols[j] >> i) & 1) << j for j in range(n)) for i in range(n)]
print("constructed", time.time()-t, "weight rows", sum(r.bit_count() for r in rows), flush=True)
print("rank Lambda", rank_rows(rows, n), time.time()-t)
N = [rows[i] ^ (1 << i) for i in range(n)]
print("rank I+Lambda", rank_rows(N, n), time.time()-t)
# Try: maybe bit columns reversed? test identity row i = bit i?
print("identity rank test", rank_rows([1 << i for i in range(n)], n))
