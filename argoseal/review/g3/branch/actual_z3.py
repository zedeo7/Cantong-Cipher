#!/usr/bin/env python3
"""Direct bit-vector SMT model of Lambda (all three AES-MDS modes), for a
given upper bound K on wt_byte(x)+wt_byte(Lambda x).  SAT model = witness,
UNSAT = no such input (solver proof only).  UNKNOWN is not a proof."""
import json, os, sys, time
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "_pydeps"))
import z3

def ids(mode,line):
    if mode==0: return [16*n+4*(line>>2)+(line&3) for n in range(4)]
    if mode==1: return [16*(line>>2)+4*n+(line&3) for n in range(4)]
    return [16*(line>>2)+4*(line&3)+n for n in range(4)]

def xtime(v):
    return (v << 1) ^ z3.If((v & 0x80) != 0, z3.BitVecVal(0x1b,8), z3.BitVecVal(0,8))

def mul_const(v,c):
    if c==1: return v
    if c==2: return xtime(v)
    if c==3: return xtime(v) ^ v
    if c==9: return xtime(xtime(xtime(v))) ^ v
    if c==11: return xtime(xtime(xtime(v))) ^ xtime(v) ^ v
    if c==13: return xtime(xtime(xtime(v))) ^ xtime(xtime(v)) ^ v
    if c==14: return xtime(xtime(xtime(v))) ^ xtime(xtime(v)) ^ xtime(v)
    raise ValueError(c)

M=[[2,3,1,1],[1,2,3,1],[1,1,2,3],[3,1,1,2]]

def main():
    K=int(sys.argv[1]) if len(sys.argv)>1 else 19
    timeout=int(sys.argv[2]) if len(sys.argv)>2 else 120000
    kmode=sys.argv[3] if len(sys.argv)>3 else 'all'
    t0=time.time()
    L=[[z3.BitVec('b%d_%d'%(l,i),8) for i in range(64)] for l in range(4)]
    s=z3.Solver(); s.set(timeout=timeout)
    # WLOG a nonzero input coordinate is index 0: S4^3 axis relabellings commute
    # with M^{tensor 3}; the final sigma only relabels output coordinates.
    s.add(L[0][0] != 0)
    for l in range(3):
        for mode in range(3):
            for line in range(16):
                ix=ids(mode,line); v=[L[l][i] for i in ix]
                for row in range(4):
                    terms=[mul_const(v[j],M[row][j]) for j in range(4)]
                    y=terms[0]^terms[1]^terms[2]^terms[3]
                    s.add(L[l+1][ix[row]]==y)
    ax=[z3.If(v!=0,1,0) for v in L[0]]; aw=[z3.If(v!=0,1,0) for v in L[3]]
    s.add(z3.Sum(ax)+z3.Sum(aw)<=K)
    if kmode!='all':
        k=int(kmode); s.add(z3.Sum(ax)==k)
    r=s.check()
    out={'script':os.path.basename(__file__),'solver':'z3 '+z3.get_version_string(),'K':K,'kmode':kmode,
         'timeout_ms':timeout,'result':str(r),'elapsed_s':round(time.time()-t0,3),'model':None}
    if r==z3.sat:
        m=s.model()
        xb=bytes(m.eval(v).as_long() for v in L[0]); ob=bytes(m.eval(v).as_long() for v in L[3])
        out['model']={'x_hex':xb.hex(),'Lx_hex_pre_sigma':ob.hex(),'wt_x':sum(v!=0 for v in xb),'wt_Lx':sum(v!=0 for v in ob)}
    fn=os.path.join(HERE,'actual_z3_K%d_%s_%s.json'%(K,kmode,str(r))); 
    with open(fn,'w') as f: json.dump(out,f,indent=2)
    print(json.dumps(out))

if __name__=='__main__': main()
