import sys
sys.path.insert(0,'review/g3/branch_independent')
import lambda_independent as L
M=L.M; MI=L.MINV
def vec_col(M,k): return [M[i][k] for i in range(4)]
best=(999,None)
hist={}
for i in range(4):
 for j in range(4):
  for k in range(4):
   for c in range(1,256):
    x=[0]*64
    for a in range(4):
     for b in range(4):
      # x = e_i (axis0) * e_j(axis1) * (c* col_k(MINV))(axis2)
      for d in range(4):
       # index axis0=a, axis1=b, axis2=d -> 16a+4b+d
       val=0
       if a==i and b==j: val=L.gf_mul(c,MI[d][k])
       x[16*a+4*b+d]=val
    y=L.lam(x)
    w=L.bit_wt(x)+L.bit_wt(y)
    hist[w]=hist.get(w,0)+1
    if w<best[0]: best=(w,(i,j,k,c),bytes(x).hex(),bytes(y).hex(),L.bit_wt(x),L.bit_wt(y))
    # also try coordinate permuted orientations? all tensors: input on axis0 line, axis1 line via transpose; but T symmetric under axis perm so equivalent bit weights? output entries permute, so same multiset -> same weight. skip
print('best',best)
print('hist',sorted(hist.items()))
