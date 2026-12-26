# Referee-only independent w=4 brute force of the XOR-differential weight formula.
from collections import Counter


def wgt(a, b, g, w):
    return sum(0 if ((a >> i) & 1) == ((b >> i) & 1) == ((g >> i) & 1) else 1 for i in range(w - 1))


w = 4
N = 1 << w
mism = valid = 0
for a in range(N):
    for b in range(N):
        cnt = Counter((((x ^ a) + (y ^ b)) & (N - 1)) ^ ((x + y) & (N - 1)) for x in range(N) for y in range(N))
        for g in range(N):
            c = cnt.get(g, 0)
            pred = (1 << (2 * w - wgt(a, b, g, w))) if c else 0
            valid += bool(c)
            mism += int(c != pred)
print("w=4 triples", N ** 3, "valid", valid, "formula mismatches", mism)
