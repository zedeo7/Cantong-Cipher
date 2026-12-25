src = open("review/g3/symmetry/symmetry_cert.py", encoding="utf-8").read()
ns = {"__file__": "review/g3/symmetry/symmetry_cert.py"}
exec(src.split("# MAIN")[0], ns)
gmul = ns["gmul"]; matmul = ns["matmul"]; grank = ns["grank"]; M = ns["M"]
N4 = [[M[i][j] ^ (1 if i == j else 0) for j in range(4)] for i in range(4)]
P = [[1 if i == j else 0 for j in range(4)] for i in range(4)]
for k in range(1, 6):
    P = matmul(P, N4)
    print("M+I power", k, "rank", grank(P), "zero", all(v == 0 for row in P for v in row))
import sys
sys.path.insert(0, "review/g3/symmetry")
import importlib.util
# Need tensor_A from namespace (not module-level import because main runs)
tensor_A = ns["tensor_A"]; Lambda = ns["Lambda"]
AM = [[0] * 64 for _ in range(64)]
for j in range(64):
    e = [0] * 64; e[j] = 1
    y = tensor_A(e)
    for i in range(64):
        AM[i][j] = y[i]
NA = [[AM[i][j] ^ (1 if i == j else 0) for j in range(64)] for i in range(64)]
PA = [[1 if i == j else 0 for j in range(64)] for i in range(64)]
for k in range(1, 13):
    PA = matmul(PA, NA)
    print("NA power", k, "rank", grank(PA))
