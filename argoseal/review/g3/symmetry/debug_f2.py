import sys
sys.path.insert(0, "review/g3/symmetry")
from explore import *
from explore_jordan import *
m = 32
cols = []
for j in range(m):
    x = [0]*64; x[j//8] = 1 << (j % 8); y = Lambda(x)
    cols.append(sum(y[i] << (8*i+b) for i in range(64) for b in range(8) if (y[i] >> b) & 1))
rows = [sum(((cols[j] >> i) & 1) << j for j in range(m)) for i in range(m)]
print([bin(r) for r in rows[:4]])
print("rank Lambda", rank_rows(rows, m))
print("rank I+Lambda", rank_rows([rows[i] ^ (1 << i) for i in range(m)], m))
print("LM col0", LM[0][0], LM[1][0], Lambda([1]+[0]*63)[:3])
