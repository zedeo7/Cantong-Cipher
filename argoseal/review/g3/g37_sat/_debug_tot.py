import sys
sys.path.insert(0, r"%s")
import g37_model as GM
clauses=[]; nxt=[4]
def newvar():
 v=nxt[0]; nxt[0]+=1; return v
out=GM.add_totalizer_outputs(clauses,newvar,[1,2,3],3)
print("out",out,"nclauses",len(clauses))
for mask in range(8):
 cnt=bin(mask).count("1"); val={i+1:bool(mask>>i&1) for i in range(3)}
 for i,o in enumerate(out): val[o]=cnt>=i+1
 bad=[c for c in clauses if not any((l>0 and val[abs(l)]) or (l<0 and not val[abs(l)]) for l in c)]
 if bad: print("bad",mask,cnt,val,"clause",bad[:3])
