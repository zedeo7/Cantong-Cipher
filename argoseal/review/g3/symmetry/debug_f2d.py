import sys, random
sys.path.insert(0, "review/g3/symmetry")
from explore import *

n = 512
cols = []
for j in range(n):
    x = [0]*64; x[j//8] = 1 << (j % 8); y = Lambda(x)
    cols.append(sum(y[i] << (8*i+b) for i in range(64) for b in range(8) if (y[i] >> b) & 1))
rows = [sum(((cols[j] >> i) & 1) << j for j in range(n)) for i in range(n)]

def apply(xb):
    yb = 0
    for i in range(n):
        yb |= ((rows[i] & xb).bit_count() & 1) << i
    return yb

def tobits(x):
    return sum(x[i] << (8*i+b) for i in range(64) for b in range(8) if (x[i] >> b) & 1)

for j in [0, 1, 7, 8, 9, 63, 64, 511]:
    x = [0]*64; x[j//8] = 1 << (j % 8)
    y = Lambda(x)
    print("unit", j, apply(1 << j) == tobits(y))
# random x and x XOR basis
random.seed(1)
x = [random.randrange(256) for _ in range(64)]
xb = tobits(x)
print("random", apply(xb) == tobits(Lambda(x)))
print("linear sum unit", apply(xb) == sum((apply(1 << j) for j in range(n) if (xb >> j) & 1), 0) if False else "skip")
# check XOR of apply units
acc = 0
for j in range(n):
    if (xb >> j) & 1: acc ^= apply(1 << j)
print("sum units", acc == apply(xb))
# inspect cols[0]
y = Lambda([1]+[0]*63)
print("col0 bits", hex(cols[0]), "lambda bits", hex(tobits(y)))
print("row bits contributing", [i for i in range(64) if (cols[0] >> i) & 1][:20])
# check row0 against lambda of all bytes with bit? 
print("row0 pop", rows[0].bit_count())
# accumulate first 8 columns etc
print("unit 1 apply", hex(apply(2)), hex(tobits(Lambda([2]+[0]*63))))
