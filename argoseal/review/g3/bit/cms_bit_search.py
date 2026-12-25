"""CryptoMiniSat native-XOR search for B_bit(Lambda) <= K, independent bit model."""
import json, os, sys, time
from pathlib import Path
HERE=Path(__file__).resolve().parent
PYDEPS=HERE.parent/'_pydeps'
# pycryptosat is vendored (analysis-only) by the previous independent branch; imported read-only.
CMSDEPS=HERE.parent/'branch_independent'/'_deps'
sys.path.insert(0,str(PYDEPS)); sys.path.insert(0,str(CMSDEPS)); sys.path.insert(0,str(HERE))
os.add_dll_directory(str(PYDEPS)); os.add_dll_directory(str(CMSDEPS))
import pycryptosat
from pysat.card import CardEnc, EncType
import bit_model as BM

def varx(k): return 1+k       # k=0..511 input bits (byte j bit b at 8j+b)
def vary(k): return 513+k     # output bits

def build(K, encoding='totalizer', threads=1, lowbit=None, verbose=1):
    solver=pycryptosat.Solver(threads=threads, verbose=verbose)
    # 512 XOR equations: y_i XOR (sum of contributing x_k) = 0
    for i in range(512):
        lits=[varx(k) for k in range(512) if (BM.COLS[k]>>i)&1]
        assert lits
        solver.add_xor_clause(lits+[vary(i)], False)
    # WLOG first nonzero byte moved to byte 0 by cyclic tensor-axis shifts (weight preserving).
    solver.add_clause([varx(8*0+b) for b in range(8)])
    # optional case split on the lowest set bit of byte0: bits below b are 0, bit b is 1.
    if lowbit is not None:
        for bb in range(lowbit): solver.add_clause([-varx(bb)])
        solver.add_clause([varx(lowbit)])
    enc={'seqcounter':EncType.seqcounter,'totalizer':EncType.totalizer,'cardnetwrk':EncType.cardnetwrk,'bitwise':EncType.bitwise,'native':None}[encoding]
    lits=[varx(k) for k in range(512)]+[vary(k) for k in range(512)]
    if enc is None:
        raise NotImplementedError
    cnf=CardEnc.atmost(lits=lits,bound=K,top_id=1024,encoding=enc)
    for cl in cnf.clauses: solver.add_clause(cl)
    return solver,cnf.nv,len(cnf.clauses)

def main():
    K=int(sys.argv[1]); timeout=float(sys.argv[2]) if len(sys.argv)>2 else 300.0
    threads=int(sys.argv[3]) if len(sys.argv)>3 else 1
    encoding=sys.argv[4] if len(sys.argv)>4 else 'totalizer'
    lowbit=int(sys.argv[5]) if len(sys.argv)>5 else None
    t0=time.time(); solver,nv,ncl=build(K,encoding,threads,lowbit)
    tag=f'cms_bit_k{K}_{encoding}_t{threads}'+(f'_lb{lowbit}' if lowbit is not None else '')
    print(f'[{tag}] built nv~{nv} cardclauses={ncl} in {time.time()-t0:.2f}s',flush=True)
    t1=time.time(); sat,sol=solver.solve(time_limit=timeout); dt=time.time()-t1
    rep={'tag':tag,'k':K,'solver':'pycryptosat 5.19.0 native XOR','encoding':encoding,'threads':threads,'lowbit_case':lowbit,
         'wlog':'x_byte0 != 0 (cyclic tensor-axis shifts only, no scalar normalization)','result':'SAT' if sat else ('UNSAT' if sat is False else 'UNKNOWN'),
         'seconds':round(dt,3),'nvars':nv,'card_clauses':ncl,'proof':'none: Python binding exposes no proof object'}
    if sat:
        xm=0; ym=0
        for k in range(512):
            if sol[varx(k)]: xm|=1<<k
            if sol[vary(k)]: ym|=1<<k
        assert BM.lam_bits(xm)==ym
        xb=[(xm>>(8*j))&255 for j in range(64)]; yb=[(ym>>(8*i))&255 for i in range(64)]
        # independent recompute through SPEC-level byte implementation
        y2=BM.lam(xb); assert y2==yb
        rep.update({'x_hex':bytes(xb).hex(),'y_hex':bytes(yb).hex(),'wt_bit_x':BM.bitwt(xb),'wt_bit_y':BM.bitwt(yb),'sum':BM.bitwt(xb)+BM.bitwt(yb),'wt_byte_x':sum(1 for v in xb if v),'wt_byte_y':sum(1 for v in yb if v)})
        assert rep['sum']<=K
    (HERE/(tag+'.json')).write_text(json.dumps(rep,indent=2),encoding='utf-8')
    print('RESULT_JSON '+json.dumps(rep),flush=True)
    (HERE/(tag+'.log')).write_text('see console json; tag='+tag+'\n'+json.dumps(rep,indent=2)+'\n',encoding='utf-8')
    if sat is None: sys.exit(2)

if __name__=='__main__': main()
