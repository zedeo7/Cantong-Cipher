"""Build a pure-CNF Tseitin XOR-chain model of bit-weight<=K for Lambda, for proof-logging solvers."""
import sys, json, time
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'_pydeps')); sys.path.insert(0,str(HERE))
from pysat.card import CardEnc, EncType
import bit_model as BM

def build(K):
    clauses=[]
    nxt=1025   # 1..512 x, 513..1024 y
    def new():
        nonlocal nxt
        v=nxt; nxt+=1; return v
    def xor_chain(vs):
        # encode vs[0] xor ... xor vs[-1] == 0
        assert len(vs)>=2
        prev=vs[0]
        for idx in range(1,len(vs)-1):
            b=vs[idx]; z=new()
            clauses.extend([[-prev,-b,-z],[prev,b,-z],[prev,-b,z],[-prev,b,z]])
            prev=z
        last=vs[-1]
        clauses.extend([[-prev,last],[prev,-last]])
    for i in range(512):
        vs=[1+k for k in range(512) if (BM.COLS[k]>>i)&1]+[513+i]
        xor_chain(vs)
    # WLOG: first nonzero byte moved to byte 0 (cyclic axis shifts preserve bit weight)
    clauses.append([1+b for b in range(8)])
    # atmost K over all 1024 x/y bits
    cnf=CardEnc.atmost(lits=list(range(1,1025)), bound=K, top_id=nxt-1, encoding=EncType.totalizer)
    clauses.extend(cnf.clauses); nv=max(nxt-1,cnf.nv)
    path=HERE/f'bit_k{K}.cnf'
    with open(path,'w',encoding='ascii',newline='\n') as f:
        f.write(f'p cnf {nv} {len(clauses)}\n')
        for c in clauses: f.write(' '.join(map(str,c))+' 0\n')
    meta={'k':K,'nvars':nv,'nclauses':len(clauses),'card_nvars_after':cnf.nv,'encoding':'Tseitin XOR chain (4 clauses per 2-input XOR) + totalizer; WLOG x_byte0!=0','cnf':str(path)}
    (HERE/f'bit_k{K}_meta.json').write_text(json.dumps(meta,indent=2),encoding='utf-8')
    print(json.dumps(meta),flush=True)

if __name__=='__main__':
    build(int(sys.argv[1]))
