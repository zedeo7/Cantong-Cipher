src = open("review/g3/symmetry/symmetry_cert.py", encoding="utf-8").read()
ns = {"__file__": "review/g3/symmetry/symmetry_cert.py"}
exec(src.split("# MAIN")[0], ns)
c20, c20inv, p_t, p_t_inv = ns["c20"], ns["c20inv"], ns["p_t"], ns["p_t_inv"]
import random
random.seed(1)
x = [random.randrange(256) for _ in range(64)]
print("c20inv(c20)", c20inv(c20(x)) == x)
print("c20(c20inv)", c20(c20inv(x)) == x)
print("ptinv(pt)", p_t_inv(p_t(x)) == x)
print("pt(ptinv)", p_t(p_t_inv(x)) == x)
# test QR inverse alone
qr, qrinv = ns["qr"], ns["qrinv"]
a, b, c, d = 0x12345678, 0x9abcdef0, 0x0fedcba9, 0x87654321
y = qr(a, b, c, d); print("qr inv", qrinv(*y) == (a, b, c, d))
