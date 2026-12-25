#!/usr/bin/env python3
"""Independent RUP/DRUP checker (referee2), no import of A's verify_drup.py.

For every addition C it assumes all literals of C false, enqueues the active
unit clauses, and performs unit propagation over occurrence lists, lazily
recomputing clause falsified/true counts when a clause is touched.  Only RUP
steps are accepted (no RAT fallback).  Deletions remove one active clause with
the same normalised literal set.  An empty clause must be derived.
"""
import json, os, sys, time
HERE=os.path.dirname(os.path.abspath(__file__))

def norm(c):
    return tuple(sorted(set(c)))
def taut(c):
    s=set(c)
    return any(-l in s for l in s)
def read_cnf(path):
    clauses=[]; n=0
    for line in open(path,encoding="ascii"):
        if line.startswith("p "): n=int(line.split()[2]); continue
        if line.startswith("c") or not line.strip(): continue
        a=list(map(int,line.split())); assert a[-1]==0
        clauses.append(norm(a[:-1]))
    return n,clauses

def check(cnf_path,proof_path):
    t0=time.time(); n,initial=read_cnf(cnf_path)
    clauses=[]; active=[]; occ={}; keys={}; unit=[]
    def add(c):
        cid=len(clauses); clauses.append(c); active.append(True)
        keys.setdefault(c,[]).append(cid)
        if len(c)==1: unit.append(cid)
        for l in c: occ.setdefault(l,[]).append(cid)
        return cid
    for c in initial: add(c)
    val=[0]*(n+1); trail=[]
    def enqueue(l):
        v=abs(l); s=1 if l>0 else -1
        if v>n: raise RuntimeError("literal out of range: %d"%l)
        if val[v]==0:
            val[v]=s; trail.append(l); return True
        return val[v]==s
    stats={"checks":0,"tautology_additions":0,"added":0,"deleted":0,"delete_missing":0,"touch":0,"propagations":0}
    cur=[0]
    def rup(c):
        stats["checks"]+=1; cur[0]+=1; st=cur[0]
        if taut(c):
            stats["tautology_additions"]+=1; return True
        ok=True
        for l in c:
            if not enqueue(-l): ok=False; break
        if ok:
            for cid in unit:
                if active[cid]:
                    if not enqueue(clauses[cid][0]): ok=False; break
        q=0
        while ok and q<len(trail):
            l=trail[q]; q+=1
            for ll in (l,-l):
                for cid in occ.get(ll,()):
                    if not active[cid]: continue
                    D=clauses[cid]; f=t=0
                    for x in D:
                        vv=val[abs(x)]
                        if vv==0: continue
                        if (vv==1)==(x>0): t+=1
                        else: f+=1
                    stats["touch"]+=1
                    if t: continue
                    if f==len(D):
                        ok=False; break
                    if f==len(D)-1:
                        for x in D:
                            if val[abs(x)]==0:
                                stats["propagations"]+=1
                                if not enqueue(x): ok=False
                                break
                if not ok: break
            if not ok: break
        for l in trail: val[abs(l)]=0
        trail.clear()
        return not ok
    nlines=0; empty=False; failed=None
    for line in open(proof_path,encoding="ascii"):
        a=line.split()
        if not a: continue
        nlines+=1
        if a[0]=='d':
            c=norm(map(int,a[1:-1])); ids=keys.get(c,[])
            while ids:
                cid=ids.pop()
                if active[cid]: active[cid]=False; stats["deleted"]+=1; break
            else: stats["delete_missing"]+=1
            continue
        assert a[-1]=='0'
        c=norm(map(int,a[:-1]))
        if not rup(c):
            failed={"line":nlines,"clause":list(c)}; break
        if len(c)==0:
            empty=True; break
        add(c); stats["added"]+=1
    out={"verified":bool(empty and failed is None),"proof_lines_read":nlines,
         "cnf_vars":n,"cnf_clauses":len(initial),**stats,
         "elapsed_s":round(time.time()-t0,3),"checker":"referee2/independent_rup_check.py"}
    if failed: out["failed"]=failed
    return out

if __name__=="__main__":
    out=check(sys.argv[1],sys.argv[2])
    print(json.dumps(out,indent=2))
    if len(sys.argv)>3:
        open(sys.argv[3],"w",encoding="utf-8").write(json.dumps(out,indent=2)+"\n")
    raise SystemExit(0 if out["verified"] else 1)
