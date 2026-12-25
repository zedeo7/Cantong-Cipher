import sys,os,time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "_pydeps"))
from g36_rup_check import parse_dimacs
from pysat.solvers import Cadical195
d=os.path.dirname(os.path.abspath(__file__)); tag="s4_k30_w1_cadical_t900"
nv,base=parse_dimacs(os.path.join(d,tag+".cnf"))
adds=[]; target=None; nline=0
with open(os.path.join(d,tag+".drup")) as f:
 for line in f:
  nline+=1; line=line.strip()
  if not line: continue
  if line.startswith("d "): continue
  c=[int(x) for x in line.split()][:-1]
  if nline==4478: target=c; break
  adds.append(c)
print("base",len(base),"prior_adds",len(adds),"target",target)
t=time.time()
with Cadical195(bootstrap_with=base+adds) as s:
 r=s.solve(assumptions=[-l for l in target]); print("SAT_under_negated_target",r,"seconds",time.time()-t)
