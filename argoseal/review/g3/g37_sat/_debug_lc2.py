import sys,os,itertools
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import g37_model as GM
import spec_lambda as SPEC
mc=GM.build(K=30,cube={'w0':1,'s':4},tseitin=False,byte_ub=True,line_cuts=True)
clset=set(tuple(c) for c in mc["clauses"])
cnt={"bin_pos":0,"pat_missing":0,"long":0,"ge":0,"exp_f":0,"dup":0}
for r in mc["line_cut_records"]:
 l,q=r["l"],r["q"]; ii=SPEC.ids(l,q); ain=[GM.va(l,i) for i in ii]; aout=[GM.va(l+1,i) for i in ii]; I=set(r["I"]); O=set(r["O"])
 if GM.LINE_F.get((len(I),len(O)))!=r["f"]: cnt["exp_f"]+=1
 for i in range(4):
  pat_lit=-ain[i] if i in I else ain[i]; pos_lit=ain[i] if i in I else -ain[i]
  if tuple(sorted((-r["T"],pos_lit))) not in clset: cnt["bin_pos"]+=1
  if pat_lit not in r["pattern"]: cnt["pat_missing"]+=1
 for i in range(4):
  pat_lit=-aout[i] if i in O else aout[i]
  if pat_lit not in r["pattern"]: cnt["pat_missing"]+=1
 if tuple(sorted([r["T"]]+r["pattern"])) not in clset: cnt["long"]+=1
 if tuple(sorted((-r["T"],r["ge"]))) not in clset: cnt["ge"]+=1
 if tuple(sorted(r["pattern"])) in clset: cnt["dup"]+=1
print(cnt)
r=mc["line_cut_records"][0]
print("first long present",tuple(sorted([r["T"]]+r["pattern"])) in clset, "ge",tuple(sorted((-r["T"],r["ge"]))) in clset)
print(r["pattern"])
