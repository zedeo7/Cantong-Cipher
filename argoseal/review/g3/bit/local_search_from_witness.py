import sys, random, time, math
sys.path.insert(0,'review/g3/branch_independent')
import lambda_independent as L
COLS=[]
for j in range(64):
    for b in range(8):
        x=[0]*64; x[j]=1<<b
        y=L.lam(x); m=0
        for i,v in enumerate(y): m |= v << (8*i)
        COLS.append(m)
def yof(x):
    y=0
    while x:
        l=x&-x; y^=COLS[l.bit_length()-1]; x^=l
    return y
x0=[0]*64; x0[:4]=[0x0e,0x09,0x0d,0x0b]
xm=0
for j,v in enumerate(x0):
    for b in range(8):
        if (v>>b)&1: xm|=1<<(j*8+b)
print('start',xm.bit_count()+yof(xm).bit_count())
rng=random.Random(12345)
gbest=41; gx=xm
for restart in range(30):
    x=xm if restart==0 else gx
    # perturb: toggle a few random bits sometimes
    if restart>0:
        for _ in range(rng.randint(1,4)):
            x ^= 1<<rng.randrange(512)
    y=yof(x); cur=x.bit_count()+y.bit_count()
    T=1.5; t0=time.time()
    while time.time()-t0<4.0:
        k=rng.randrange(512); b=1<<k
        x2=x^b; y2=y^COLS[k]; new=x2.bit_count()+y2.bit_count(); d=new-cur
        if d<=0 or rng.random()<math.exp(-d/T):
            x,y,cur=x2,y2,new
            if cur<gbest:
                gbest=cur; gx=x; print('new best',gbest,'wt_x',x.bit_count(),'wt_y',y.bit_count(), flush=True)
        T=max(0.02, T*0.9998)
print('final',gbest)
xb=[]
for j in range(64):
    v=0
    for b in range(8):
        if (gx>>(j*8+b))&1: v|=1<<b
    xb.append(v)
print(bytes(xb).hex()); print(bytes(L.lam(xb)).hex()); print(L.bit_wt(xb),L.bit_wt(L.lam(xb)),L.wt(xb),L.wt(L.lam(xb)))
