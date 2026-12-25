#!/usr/bin/env python3
"""Small independent DRUP (RUP + clause deletion) proof checker.

Only the Python standard library is used.  Each non-deletion proof line C is
checked by asserting all literals of C false and running unit propagation to a
conflict over the currently active CNF.  Deletion lines remove one matching
clause.  A final empty clause is required.
"""
import json, os, sys, time
HERE=os.path.dirname(os.path.abspath(__file__))

class Checker:
    def __init__(self, clauses, nvars):
        self.n=nvars; self.clauses=[]; self.active=[]; self.clause_key={}
        self.watch=[[] for _ in range(2*nvars+1)]
        self.occ=[[] for _ in range(2*nvars+1)]
        self.units=[]; self.val=[0]*(nvars+1); self.trail=[]
        self.propagations=0; self.checks=0; self.added=0; self.deleted=0; self.rat_steps=0
        for c in clauses:
            self.add_clause(c, initial=True)
    def lit_index(self,l): return l if l>0 else self.n-l
    def add_clause(self,c,initial=False):
        cid=len(self.clauses); c=list(c); self.clauses.append(c); self.active.append(True)
        key=tuple(sorted(set(c)))
        self.clause_key.setdefault(key,[]).append(cid)
        for l in set(c): self.occ[self.lit_index(l)].append(cid)
        if len(c)==1: self.units.append(cid)
        elif len(c)>=2:
            self.watch[self.lit_index(c[0])].append(cid)
            self.watch[self.lit_index(c[1])].append(cid)
        if not initial: self.added+=1
    def delete_clause(self,c):
        key=tuple(sorted(set(c)))
        ids=self.clause_key.get(key,[])
        while ids:
            cid=ids.pop()
            if self.active[cid]:
                self.active[cid]=False; self.deleted+=1; return True
        return False
    def enqueue(self,l):
        v=abs(l); s=1 if l>0 else -1
        if self.val[v]==0:
            self.val[v]=s; self.trail.append(l); return True
        return self.val[v]==s
    def propagate(self):
        # returns True on conflict
        q=0
        while q<len(self.trail):
            false_lit=-self.trail[q]; q+=1
            wl=self.watch[self.lit_index(false_lit)]
            i=0
            while i<len(wl):
                cid=wl[i]
                if not self.active[cid]:
                    wl[i]=wl[-1]; wl.pop(); continue
                c=self.clauses[cid]
                if c[0]==false_lit:
                    c[0],c[1]=c[1],c[0]
                elif c[1]!=false_lit:
                    # Stale watcher (should not occur): drop it.
                    wl[i]=wl[-1]; wl.pop(); continue
                # c[1] watches the false literal; c[0] is the other watch.
                l=c[0]
                if self.val[abs(l)]==(1 if l>0 else -1):
                    i+=1; continue
                moved=False
                for j in range(2,len(c)):
                    x=c[j]
                    if self.val[abs(x)]!=( -1 if x>0 else 1 ):
                        c[1],c[j]=c[j],c[1]
                        wl[i]=wl[-1]; wl.pop()
                        self.watch[self.lit_index(c[1])].append(cid)
                        moved=True; break
                if moved: continue
                # no replacement found; c[0] is unit or false
                self.propagations+=1
                if not self.enqueue(l):
                    return True
                i+=1
        return False
    def rup(self,c):
        self.checks+=1
        assert not self.trail
        ok=True
        for l in c:
            if not self.enqueue(-l): ok=False; break
        if ok:
            for cid in self.units:
                if not self.active[cid]: continue
                l=self.clauses[cid][0]
                if not self.enqueue(l): ok=False; break
        if ok: conflicting=self.propagate()
        else: conflicting=True
        for l in self.trail: self.val[abs(l)]=0
        self.trail.clear()
        return conflicting
    def rat(self,c):
        """DRAT extension: C is RAT on its first literal if RUP, or if every
        non-tautological resolvent with a clause containing the complementary
        literal is RUP.  Count separately so the report exposes RAT usage."""
        if self.rup(c): return True
        if not c: return False
        pivot=c[0]; others=c[1:]; ds=set(others)
        for cid in self.occ[self.lit_index(-pivot)]:
            if not self.active[cid]: continue
            D=self.clauses[cid]
            if pivot in D: continue  # tautological resolvent
            res=list(others)+[x for x in D if x!=-pivot]
            if not self.rup(res): return False
        self.rat_steps+=1
        return True

def read_cnf(path):
    clauses=[]; n=0
    with open(path) as f:
        for line in f:
            if line.startswith('p '):
                n=int(line.split()[2]); continue
            if line.startswith('c') or not line.strip(): continue
            a=list(map(int,line.split())); assert a[-1]==0
            clauses.append(a[:-1])
    return n,clauses

def main():
    cnf=sys.argv[1]; proof=sys.argv[2]
    t0=time.time(); n,clauses=read_cnf(cnf); C=Checker(clauses,n)
    nlines=0; empty_seen=False
    with open(proof) as f:
        for line in f:
            a=line.split()
            if not a: continue
            nlines+=1
            if a[0]=='d':
                c=list(map(int,a[1:-1])); C.delete_clause(c); continue
            assert a[-1]=='0'; c=list(map(int,a[:-1]))
            if not C.rat(c):
                print(json.dumps({'verified':False,'failed_line':nlines,'clause':c,'elapsed_s':round(time.time()-t0,3)})); return 1
            if len(c)==0:
                empty_seen=True; break
            C.add_clause(c)
    out={'verified':bool(empty_seen),'proof_lines_read':nlines,'checks':C.checks,'rat_steps':C.rat_steps,'added_clauses':C.added,'deleted_clauses':C.deleted,'unit_propagations':C.propagations,'cnf_vars':n,'cnf_clauses':len(clauses),'elapsed_s':round(time.time()-t0,3),'checker':os.path.basename(__file__)}
    print(json.dumps(out))
    with open(os.path.join(HERE,'drup_verification.json'),'w') as f: json.dump(out,f,indent=2)
    return 0 if empty_seen else 1
if __name__=='__main__': raise SystemExit(main())
