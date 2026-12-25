src = open("review/g3/symmetry/symmetry_cert.py", encoding="utf-8").read()
ns = {"__file__": "review/g3/symmetry/symmetry_cert.py"}
exec(src.split("# MAIN")[0], ns)
gmul = ns["gmul"]; M = ns["M"]; gxor = ns["gxor"]
N = [[M[i][j] ^ (1 if i == j else 0) for j in range(4)] for i in range(4)]
N2 = [[gxor(gmul(N[i][k], N[k][j]) for k in range(4)) for j in range(4)] for i in range(4)]
print("M+I:", N)
print("(M+I)^2:", N2)
# check structure field is (I+Lambda)RC0
rcx = ns["RC0"]
Lrc = ns["Lambda"](rcx)
print("(I+Lambda)RC0", bytes(a ^ b for a, b in zip(Lrc, rcx)).hex()[:64])
print("expected struct field", "91949133d8ba0911efb528af801d5c8d7cdaddc369bc41efa8e7de1ea34d1afe")
