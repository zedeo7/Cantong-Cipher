#!/usr/bin/env python3
"""Finite heuristic search for low B_byte witnesses (NOT a lower-bound proof)."""
import json, math, os, random, sys, time
HERE = os.path.dirname(os.path.abspath(__file__))
M = [[2,3,1,1],[1,2,3,1],[1,1,2,3],[3,1,1,2]]
MUL = [[0]*256 for _ in range(256)]
for a in range(256):
    for b in range(256):
        aa, bb, r = a, b, 0
        while bb:
            if bb & 1: r ^= aa
            aa = ((aa << 1) & 255) ^ (0x1b if aa & 128 else 0)
            bb >>= 1
        MUL[a][b] = r
# Only the 4 M entries needed.
MM = [[MUL[M[i][j]][v] for v in range(256)] for i in range(4) for j in range(4)]

def mode(x, md):
    y = [0]*64
    for line in range(16):
        if md == 0: ids = [16*n + 4*(line >> 2) + (line & 3) for n in range(4)]
        elif md == 1: ids = [16*(line >> 2) + 4*n + (line & 3) for n in range(4)]
        else: ids = [16*(line >> 2) + 4*(line & 3) + n for n in range(4)]
        v = [x[i] for i in ids]
        for row in range(4):
            off = row*4
            y[ids[row]] = MM[off][v[0]] ^ MM[off+1][v[1]] ^ MM[off+2][v[2]] ^ MM[off+3][v[3]]
    return y

def lam_wt(x):
    y = mode(mode(mode(x,0),1),2)
    return sum(v != 0 for v in y)

_tabs = [list(map(lambda v: v != 0, range(256))) for _ in range(1)]

def main():
    seed = int(sys.argv[1]) if len(sys.argv)>1 else 0
    iters = int(sys.argv[2]) if len(sys.argv)>2 else 100000
    rng = random.Random(seed)
    t0=time.time()
    best=20; bx=bytearray.fromhex('0e090d0b'+'00'*60); besty=lam_wt(bx)
    # multiple temperature-restart annealing chains
    chains=[]
    for c in range(8):
        k=rng.choice([2,3,4,5,6,8,10])
        pos=rng.sample(range(64),k)
        x=bytearray(64)
        for i in pos: x[i]=rng.randrange(1,256)
        chains.append([list(x),k+lam_wt(x)])
    for it in range(iters):
        ci=rng.randrange(len(chains)); ch=chains[ci]
        old=ch[0]; oldscore=ch[1]
        i=rng.randrange(64)
        new=bytearray(old)
        r=rng.random()
        if r<0.45: new[i]=0
        elif r<0.85: new[i]=rng.randrange(1,256)
        else:
            # add/remove two entries occasionally
            j=rng.randrange(64); new[j]=rng.randrange(1,256)
        sc=sum(v!=0 for v in new)+lam_wt(new)
        T=max(0.08, 3.0*(1-it/iters))
        if sc<=oldscore or rng.random()<math.exp((oldscore-sc)/T):
            chains[ci]=[list(new),sc]
            if sc<best:
                best=sc; bx=bytearray(new); besty=lam_wt(new)
                print('NEWBEST',best,bx.hex(), 'ywt',besty,'iter',it,flush=True)
    res={'seed':seed,'iters':iters,'best_sum':best,'best_input_hex':bytes(bx).hex(),'best_output_weight':besty,'elapsed_s':round(time.time()-t0,3)}
    print(json.dumps(res))
    with open(os.path.join(HERE,'heuristic_seed%d.json'%seed),'w') as f: json.dump(res,f,indent=2)
main()
