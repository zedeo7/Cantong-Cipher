import json,collections
vals=collections.Counter(); 
for line in open("run_C.jsonl",encoding="utf-8"):
    r=json.loads(line)
    if r.get("result")=="minweight_cut": vals[r["minw"]]+=1
print("run_C minw dist",dict(sorted(vals.items())))
# does the witness support pair appear as a cut yet (master coords)?
W=json.load(open("_witness_pair.json")) if False else None
import sys
from pathlib import Path
G3=Path("..").resolve()
sys.path.insert(0,str(G3/'_pydeps')); sys.path.insert(0,str(G3/'bit_milp2')); sys.path.insert(0,str(G3/'g36_decomp'))
import spec_lambda as SL
x=list(SL.witness32()); L=SL.lam_layers(x)
Sw=tuple(i for i in range(64) if x[i]); Uw=tuple(i for i in range(64) if L[3][i])
def trans(S,p): return tuple(sorted(p[i] for i in S))
import master_benders as MB
imgs=set()
for p in MB.TRANSLATIONS: imgs.add((trans(Sw,p),trans(Uw,p)))
found=0
for line in open("run_C.jsonl",encoding="utf-8"):
    r=json.loads(line)
    if r.get("result")=="minweight_cut":
        if (tuple(r["S"]),tuple(r["U"])) in imgs: found+=1; print("witness orbit cut at it",r["it"],"minw",r["minw"])
print("witness orbit images cut in run_C:",found)
