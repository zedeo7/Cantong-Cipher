#!/usr/bin/env python3
"""Referee's corrected sequential activity relaxation for Lambda.

Only transition layer l -> l+1 uses mode l (0,1,2), unlike A's 3x3 block.
Everything else is the same MDS line relaxation.  The axis-cyclic WLOG
a0[0]=1 is valid (see referee_checks.py).  SAT says nothing; UNSAT would
give a repaired lower bound with a fresh proof under referee2/.
"""
import json, os, sys, time, hashlib
HERE=os.path.dirname(os.path.abspath(__file__))
ROOT=os.path.abspath(os.path.join(HERE,"..","..",".."))
sys.path.insert(0,os.path.join(ROOT,"review","g3","_pydeps"))
from pysat.solvers import Solver
from pysat.card import CardEnc, EncType

def ids(mode,line):
    if mode==0: return [16*n+4*(line>>2)+(line&3) for n in range(4)]
    if mode==1: return [16*(line>>2)+4*n+(line&3) for n in range(4)]
    return [16*(line>>2)+4*(line&3)+n for n in range(4)]

def build(K):
    N=256; clauses=[ [1] ]; top=N
    for l in range(3):
        md=l
        for line in range(16):
            ii=ids(md,line)
            vs=[1+l*64+i for i in ii]; ov=[1+(l+1)*64+i for i in ii]; allv=vs+ov
            for mask in range(256):
                s=sum((mask>>j)&1 for j in range(8))
                if s==0: continue
                if sum((mask>>j)&1 for j in range(4)) and s>=5: continue
                clauses.append([-(allv[j] if (mask>>j)&1 else -allv[j]) for j in range(8)])
    clauses.append([1+3*64+i for i in range(64)])
    enc=CardEnc.atmost(lits=list(range(1,65))+list(range(193,257)),bound=K,top_id=top,encoding=EncType.totalizer)
    clauses+=enc.clauses; top=enc.nv
    return clauses,top

def main():
    K=int(sys.argv[1]) if len(sys.argv)>1 else 19
    tag=sys.argv[2] if len(sys.argv)>2 else "cadical195"
    t0=time.time(); clauses,top=build(K)
    with Solver(name=tag,with_proof=True) as S:
        for c in clauses: S.add_clause(c)
        r=S.solve(); model=S.get_model() if r else None
        proof=S.get_proof() if not r else None
    out={"K":K,"solver":"PySAT "+tag,"result":"SAT" if r else "UNSAT","elapsed_s":round(time.time()-t0,3),
         "num_original_clauses":len(clauses),"num_vars":top,"proof_lines":None if proof is None else len(proof),
         "encoding":"proper sequential: layer0-mode0, layer1-mode1, layer2-mode2; 48 line constraints; a0[0]=1; endpoints <= K"}
    if r:
        pos={v for v in model if v>0}
        bits=[''.join('1' if 1+l*64+i in pos else '0' for i in range(64)) for l in range(4)]
        out["pattern"]={"bits":bits,"weights":[b.count('1') for b in bits]}
        # Check local allowed-ness of the pattern
        ok=True
        for l in range(3):
            for line in range(16):
                s=sum(bits[l][i]=='1' for i in ids(l,line)); t=sum(bits[l+1][i]=='1' for i in ids(l,line))
                if not ((s==0 and t==0) or (s>0 and s+t>=5)): ok=False
        out["pattern_satisfies_encoding"]=ok
    else:
        stem=f"corrected_activity_K{K}_{tag}"
        cnfpath=os.path.join(HERE,stem+".cnf")
        with open(cnfpath,"w",encoding="ascii",newline="\n") as f:
            f.write("p cnf %d %d\n"%(top,len(clauses)))
            for c in clauses: f.write(" ".join(map(str,c))+" 0\n")
        ppath=cnfpath[:-4]+".drup"
        with open(ppath,"w",encoding="ascii",newline="\n") as f:
            for line in proof: f.write(line+"\n")
        out["cnf"]=os.path.basename(cnfpath); out["proof"]=os.path.basename(ppath)
        out["cnf_sha256"]=hashlib.sha256(open(cnfpath,"rb").read()).hexdigest()
        out["proof_sha256"]=hashlib.sha256(open(ppath,"rb").read()).hexdigest()
    print(json.dumps(out,indent=2))
    with open(os.path.join(HERE,f"corrected_activity_K{K}.json"),"w",encoding="utf-8") as f: json.dump(out,f,indent=2)

if __name__=="__main__": main()
