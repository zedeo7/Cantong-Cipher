import sys
sys.path.insert(0, r"%s")
import g37_model as GM
m=GM.build(K=30,cube={'w0':1,'s':4},tseitin=False,byte_ub=True,line_cuts=True)
cl=set(tuple(c) for c in m["clauses"])
for r in m.get("line_cut_records",[])[:2]:
 print(r)
 T=r["T"]
 print("binary related",[c for c in m["clauses"] if len(c)==2 and -T in c][:12])
 print("all T pos",[c for c in m["clauses"] if T in c and len(c)>2][:4])
 print("all -T",[c for c in m["clauses"] if -T in c and len(c)>2][:4])
