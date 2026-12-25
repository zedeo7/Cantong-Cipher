#!/usr/bin/env python3
"""CNF activity relaxation with PySAT (correct zero-line semantics).

There are exactly three transitions:
  layer 0 --mode 0--> layer 1 --mode 1--> layer 2 --mode 2--> layer 3.
Transition l uses ONLY mode l (48 line constraints in total, not 144).
Each local MDS transition allows (input line zero AND output line zero) OR
(input-active + output-active >=5).  Endpoint total byte activity <= K.
SAT => only a relaxation pattern (may be algebraically infeasible).
An independently checked UNSAT => rigorous lower bound >=K+1 for Lambda.

History: an earlier version looped over all three modes for each transition,
incorrectly imposing 144 line constraints.  Its UNSAT/DRUP artifacts are kept
only under INVALID_overconstrained_* names and prove nothing about Lambda.
"""
import json, os, sys, time
HERE=os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE),'_pydeps'))
from pysat.solvers import Solver
from pysat.card import CardEnc, EncType

def ids(mode,line):
    if mode==0: return [16*n+4*(line>>2)+(line&3) for n in range(4)]
    if mode==1: return [16*(line>>2)+4*n+(line&3) for n in range(4)]
    return [16*(line>>2)+4*(line&3)+n for n in range(4)]

def main():
    K=int(sys.argv[1]) if len(sys.argv)>1 else 19
    solvername=sys.argv[2] if len(sys.argv)>2 else 'glucose4'
    wantproof=(sys.argv[3] == 'proof') if len(sys.argv)>3 else False
    t0=time.time()
    N=256
    clauses=[]; top=N
    # force nonzero output too (input nonzero already fixed by x0)
    clauses.append([1])  # layer0 cell0 active; coordinate S4^3 symmetry
    for l in range(3):
        mode=l  # transition l applies mode l ONLY
        for line in range(16):
            ii=ids(mode,line); vs=[1+l*64+i for i in ii]
            ov=[1+(l+1)*64+i for i in ii]; allv=vs+ov
            for mask in range(256):
                s=sum((mask>>j)&1 for j in range(8))
                if s==0: continue
                if sum((mask>>j)&1 for j in range(4)) and s>=5: continue
                # block assignment (true bits chosen)
                clauses.append([-(allv[j] if (mask>>j)&1 else -allv[j]) for j in range(8)])
    # output layer nonzero
    clauses.append([1+3*64+i for i in range(64)])
    enc=CardEnc.atmost(lits=list(range(1,65))+list(range(193,257)), bound=K, top_id=top, encoding=EncType.totalizer)
    clauses += enc.clauses; top=enc.nv
    with Solver(name=solvername, with_proof=wantproof) as S:
        for c in clauses: S.add_clause(c)
        r=S.solve(); model=S.get_model() if r else None
        proof=S.get_proof() if (wantproof and not r) else None
    out={'script':os.path.basename(__file__),'K':K,'solver':'PySAT '+solvername,'result':'SAT' if r else 'UNSAT','elapsed_s':round(time.time()-t0,3),'line_constraints':48,'blocking_clauses_expected':7776,'num_original_clauses':len(clauses),'num_vars_including_aux':top,'proof_lines':None if proof is None else len(proof)}
    if proof is not None:
        stem='activity_relaxation_K%d_%s'%(K,solvername)
        cnfpath=os.path.join(HERE,stem+'.cnf')
        with open(cnfpath,'w',encoding='ascii',newline='\n') as f:
            f.write('p cnf %d %d\n'%(top,len(clauses)))
            for c in clauses: f.write(' '.join(map(str,c))+' 0\n')
        ppath=os.path.join(HERE,stem+'.drup')
        with open(ppath,'w',encoding='ascii',newline='\n') as f:
            for line in proof: f.write(line+'\n')
        out['cnf']=os.path.basename(cnfpath); out['proof']=os.path.basename(ppath); out['proof_first_last']=[proof[:3],proof[-3:]]
    if r:
        pos={v for v in model if v>0}
        bits=[''.join('1' if 1+l*64+i in pos else '0' for i in range(64)) for l in range(4)]
        out['pattern']={'bits':bits,'weights':[b.count('1') for b in bits]}
    print(json.dumps(out))
    with open(os.path.join(HERE,'activity_relaxation_sat_K%d_%s.json'%(K,out['result'])),'w') as f: json.dump(out,f,indent=2)
if __name__=='__main__': main()
