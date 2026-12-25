import sys, time, importlib.util, os
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import t64_model as m
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
spec = importlib.util.spec_from_file_location("ref", os.path.join(ROOT, "review", "t64lab", "t64v2_ref.py"))
ref = importlib.util.module_from_spec(spec); spec.loader.exec_module(ref)

x = bytes(range(64))
print("c20 full match", m.c20_rounds(x,20) == ref.c20(x))
print("lam match", m.lam(x) == ref.lam(x))
print("pt full match", m.p_t_rounds(x,20) == ref.p_t(x))
for r in (0,1,2,3,4,6,20):
    y = m.p_t_rounds(x,r)
    print("r",r,"inv",m.p_t_rounds_inv(y,r)==x, "c20c inv", m.c20c_rounds_inv(m.c20c_rounds(x,r),r)==x)

sys.path.insert(0, os.path.join(ROOT, "review", "g3", "_pydeps"))
import z3
print("z3", z3.get_version_string())

def sym_state(prefix="x"):
    return [z3.BitVec(f"{prefix}{i}",32) for i in range(16)]

COL = m.COL_QR
DIAG = m.DIAG_QR

def zqr(w,a,b,c,d):
    A = w[a] + w[b]
    D = z3.RotateLeft(w[d] ^ A, 16)
    C = w[c] + D
    B = z3.RotateLeft(w[b] ^ C, 12)
    A = A + B
    D = z3.RotateLeft(D ^ A, 8)
    C = C + D
    B = z3.RotateLeft(B ^ C, 7)
    w[a] = A; w[b] = B; w[c] = C; w[d] = D

def z20(w, rounds):
    for i in range(rounds):
        for a,b,c,d in (COL if i%2==0 else DIAG):
            zqr(w,a,b,c,d)

def weight(vals):
    bits = []
    for v in vals:
        bits += [z3.Extract(i,i,v)==1 for i in range(32)]
    return z3.Sum([z3.If(b,1,0) for b in bits])

t=time.time()
xstate = sym_state("x")
d = sym_state("d")
w1 = list(xstate); w2 = [xstate[i]^d[i] for i in range(16)]
z20(w1,1); z20(w2,1)
od = [w1[i]^w2[i] for i in range(16)]
s = z3.Solver(); s.set(timeout=60000)
s.add(weight(d)==1)
for W in (1,2,3,4,8,16,32,48,64):
    s.push(); s.add(weight(od)<=W)
    tt=time.time(); res=s.check(); print("W",W,res,round(time.time()-tt,2),flush=True)
    if res==z3.sat:
        mod=s.model(); print("first sat at",W)
        print("d",[hex(mod.eval(d[i]).as_long()) for i in range(16)])
        print("od",[hex(mod.eval(od[i]).as_long()) for i in range(16)])
        print("total time", round(time.time()-t,2))
        break
    s.pop()
