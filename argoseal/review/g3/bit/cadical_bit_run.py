"""Run CaDiCaL195 on bit_k<K>.cnf with DRUP proof logging and wall-clock interruption."""
import sys, time, threading, json
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'_pydeps'))
from pysat.solvers import Cadical195

def main():
    K=int(sys.argv[1]); timeout=float(sys.argv[2]) if len(sys.argv)>2 else 300.0
    path=HERE/f'bit_k{K}.cnf'
    clauses=[]
    for line in open(path,encoding='ascii'):
        if line[0] in 'pc': continue
        a=list(map(int,line.split())); clauses.append(a[:-1])
    t0=time.time()
    with Cadical195(bootstrap_with=clauses, with_proof=True) as s:
        def stop():
            time.sleep(timeout); s.interrupt()
        th=threading.Thread(target=stop,daemon=True); th.start()
        res=s.solve_limited(expect_interrupt=True)
        dt=time.time()-t0
        rep={'k':K,'solver':'CaDiCaL 1.9.5 via pysat','enc':'Tseitin XOR chain CNF + totalizer','timeout_s':timeout,
             'result':'SAT' if res is True else ('UNSAT' if res is False else 'UNKNOWN'),'seconds':round(dt,3)}
        if res is True:
            model=s.get_model(); xb=[]; yb=[]
            for j in range(64):
                v=0
                for b in range(8):
                    if model[8*j+b]>0: v|=1<<b
                xb.append(v)
            for i in range(64):
                v=0
                for b in range(8):
                    if model[512+8*i+b]>0: v|=1<<b
                yb.append(v)
            assert BM_lam(xb)==yb
            rep.update({'x_hex':bytes(xb).hex(),'y_hex':bytes(yb).hex(),'wt_bit_x':sum(v.bit_count() for v in xb),'wt_bit_y':sum(v.bit_count() for v in yb)})
        if res is False:
            proof=s.get_proof()
            (HERE/f'bit_k{K}.drup').write_text('\n'.join(proof)+'\n',encoding='ascii')
            rep['proof']='DRUP (RUP additions only); lines='+str(len(proof))
            rep['proof_file']=str(HERE/f'bit_k{K}.drup')
        (HERE/f'cadical_bit_k{K}.json').write_text(json.dumps(rep,indent=2),encoding='utf-8')
        print('RESULT_JSON '+json.dumps(rep),flush=True)

if __name__=='__main__':
    import bit_model as BM
    BM_lam=BM.lam
    main()
