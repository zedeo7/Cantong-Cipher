import sys, time, os
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE); sys.path.insert(0, os.path.join(HERE, "..", "_pydeps"))
import t64_model as m
import z3
print("z3", z3.get_version_string(), flush=True)
COL = m.COL_QR; DIAG = m.DIAG_QR

def zqr(w,a,b,c,d):
    A = w[a] + w[b]; D = z3.RotateLeft(w[d] ^ A, 16); C = w[c] + D
    B = z3.RotateLeft(w[b] ^ C, 12); A = A + B; D = z3.RotateLeft(D ^ A, 8)
    C = C + D; B = z3.RotateLeft(B ^ C, 7)
    w[a] = A; w[b] = B; w[c] = C; w[d] = D

def zr(w, rounds):
    for i in range(rounds):
        for a,b,c,d in (COL if i%2==0 else DIAG):
            zqr(w,a,b,c,d)

def weight(vals):
    bits = []
    for v in vals:
        bits += [z3.Extract(i,i,v)==1 for i in range(32)]
    return z3.Sum([z3.If(b,1,0) for b in bits])

def run(rounds, inword, inbit, Ws, timeout=30000):
    x = [z3.BitVec(f"x{i}",32) for i in range(16)]
    d = [z3.BitVecVal(0,32) for _ in range(16)]
    d[inword] = z3.BitVecVal(1<<inbit,32)
    w1 = list(x); w2 = [x[i]^d[i] for i in range(16)]
    zr(w1,rounds); zr(w2,rounds)
    od = [w1[i]^w2[i] for i in range(16)]
    s = z3.Solver(); s.set(timeout=timeout)
    print(f"== rounds={rounds} inword={inword} inbit={inbit}",flush=True)
    for W in Ws:
        s.push(); s.add(weight(od)<=W)
        t=time.time(); res=s.check(); dt=round(time.time()-t,2)
        print("W",W,res,dt,flush=True)
        if res==z3.sat:
            mod=s.model()
            print("od",[hex(mod.eval(od[i]).as_long()) for i in range(16)],flush=True)
            print("x ",[hex(mod.eval(x[i],model_completion=True).as_long()) for i in range(16)],flush=True)
            s.pop(); return res,W
        s.pop()
    return None,None

if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv)>1 else "1r"
    if mode=="1r":
        run(1,0,31,[1,2,4,8,16,24,32],30000)
    elif mode=="2r":
        run(2,0,31,[1,2,4,8,16,24,32,48,64,96,128],30000)
