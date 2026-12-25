import sys, random, time, math, json
sys.path.insert(0,'review/g3/branch_independent')
import lambda_independent as L

COLS=[]
for j in range(64):
    for b in range(8):
        x=[0]*64; x[j]=1<<b
        y=L.lam(x)
        m=0
        for i,v in enumerate(y): m |= v << (8*i)
        COLS.append(m)
assert len(COLS)==512

def yof(xmask):
    y=0; m=xmask
    while m:
        lsb=m & -m; k=lsb.bit_length()-1; y ^= COLS[k]; m ^= lsb
    return y

def wt(xmask): return xmask.bit_count()+yof(xmask).bit_count()

def search(seed, duration=25.0, T0=6.0, T1=0.05):
    rng=random.Random(seed); t0=time.time()
    # random low weight start 6..20 bits
    w=rng.randint(8,24); bits=rng.sample(range(512),w)
    x=0
    for k in bits: x |= 1<<k
    y=yof(x); cur=x.bit_count()+y.bit_count(); best=cur; bestx=x
    T=T0; it=0; acc=0
    while time.time()-t0 < duration:
        it+=1
        k=rng.randrange(512); bit=1<<k
        y2=y ^ COLS[k]; x2=x ^ bit
        new=x2.bit_count()+y2.bit_count()
        d=new-cur
        if d<=0 or rng.random() < math.exp(-d/T):
            x=x2; y=y2; cur=new; acc+=1
            if cur<best:
                best=cur; bestx=x
                # print progress occasionally handled outside
        T=T0*math.exp(-4.0*(time.time()-t0)/duration)+T1
        if it%200000==0:
            # restart from best with perturbation
            x=bestx
            for _ in range(rng.randint(2,8)):
                k=rng.randrange(512); x ^= 1<<k
            y=yof(x); cur=x.bit_count()+y.bit_count()
    return best,bestx,it,acc

if __name__=='__main__':
    dur=float(sys.argv[1]) if len(sys.argv)>1 else 25.0
    seeds=[int(s) for s in sys.argv[2:]] or list(range(8))
    gbest=999; gx=0
    for s in seeds:
        b,bx,it,acc=search(s,dur)
        print('seed',s,'best',b,'iters',it,'accept',acc,'wt(x)',bx.bit_count(),'wt(y)',yof(bx).bit_count(), flush=True)
        if b<gbest: gbest,gx=b,bx
    xbytes=[]
    for j in range(64):
        v=0
        for b in range(8):
            if (gx>>(j*8+b))&1: v|=1<<b
        xbytes.append(v)
    y=L.lam(xbytes)
    print('GBEST',gbest,'x',bytes(xbytes).hex(),'y',bytes(y).hex(),'verify',L.bit_wt(xbytes)+L.bit_wt(y))
