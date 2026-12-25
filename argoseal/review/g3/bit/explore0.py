import sys, random, time, itertools
sys.path.insert(0,'review/g3/branch_independent')
import lambda_independent as L

def ev(x):
    y=L.lam(x); return L.bit_wt(x)+L.bit_wt(y),L.bit_wt(x),L.bit_wt(y)
x=[0]*64; x[:4]=[0x0e,0x09,0x0d,0x0b]
best=(999,None)
for c in range(1,256):
    z=[L.gf_mul(c,v) for v in x]
    e=ev(z)
    if e[0]<best[0]: best=(e[0],c,e,z)
print('best scalar multiple',best[:3], bytes(best[3]).hex())
# also strided witness scalar multiples
x2=[0]*64
for i,v in zip((0,4,8,12),(0x0e,0x09,0x0d,0x0b)): x2[i]=v
best=(999,None)
for c in range(1,256):
    z=[L.gf_mul(c,v) for v in x2]; e=ev(z)
    if e[0]<best[0]: best=(e[0],c,e,z)
print('best strided scalar multiple',best[:3], bytes(best[3]).hex())
