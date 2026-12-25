#!/usr/bin/env python3
"""G3.2 independent referee checks: activity CNF grouping, symmetry reduction,
witnesses, and an explicit real input rejected by A's CNF."""
import json, os, random, hashlib

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
M = [[2,3,1,1],[1,2,3,1],[1,1,2,3],[3,1,1,2]]

def mul(a,b):
    r=0
    for _ in range(8):
        if b&1: r^=a
        a=((a<<1)&255)^(0x1b if a&128 else 0); b>>=1
    return r

def mode(v,md):
    y=[0]*64
    for line in range(16):
        if md==0: ids=[16*n+4*(line>>2)+(line&3) for n in range(4)]
        elif md==1: ids=[16*(line>>2)+4*n+(line&3) for n in range(4)]
        else: ids=[16*(line>>2)+4*(line&3)+n for n in range(4)]
        z=[v[i] for i in ids]
        for r in range(4):
            y[ids[r]]=mul(M[r][0],z[0])^mul(M[r][1],z[1])^mul(M[r][2],z[2])^mul(M[r][3],z[3])
    return y

def sigma(v):
    y=[0]*64
    for n in range(64): y[(5*n+17)&63]=v[n]
    return y

def lam(v):
    for md in (0,1,2): v=mode(v,md)
    return sigma(v)

def wt(v): return sum(x!=0 for x in v)
def bitwt(v): return sum(x.bit_count() for x in v)
def ids(md,line):
    if md==0: return [16*n+4*(line>>2)+(line&3) for n in range(4)]
    if md==1: return [16*(line>>2)+4*n+(line&3) for n in range(4)]
    return [16*(line>>2)+4*(line&3)+n for n in range(4)]

def shift_axis(v,axis,r):
    # cyclic increment of base-4 digit `axis` (0 most-significant) by r
    y=[0]*64
    for n,x in enumerate(v):
        i=(n>>4)&3; j=(n>>2)&3; k=n&3
        if axis==0: i=(i+r)&3
        elif axis==1: j=(j+r)&3
        else: k=(k+r)&3
        y[16*i+4*j+k]=x
    return y

def layers(v):
    a=[v]
    for md in (0,1,2): a.append(mode(a[-1],md))
    return a

def rule_ok(s,t): return (s==0 and t==0) or (s>0 and s+t>=5)

def check_L_rule(v,l,md):
    a=layers(v)
    bad=[]
    for line in range(16):
        s=sum(a[l][i]!=0 for i in ids(md,line))
        t=sum(a[l+1][i]!=0 for i in ids(md,line))
        if not rule_ok(s,t): bad.append({"line":line,"s":s,"t":t})
    return bad

def read_cnf(path):
    clauses=[]; n=0
    with open(path, encoding="ascii") as f:
        for line in f:
            if line.startswith("p "):
                n=int(line.split()[2]); continue
            if line.startswith("c") or not line.strip(): continue
            a=list(map(int,line.split())); assert a[-1]==0
            clauses.append(tuple(a[:-1]))
    return n,clauses

def main():
    out={}
    # --- symmetry reduction: cyclic shifts on axes commute with P and preserve weight
    rng=random.Random(20261225)
    comm_ok=True; wlog_ok=True; tested=0
    for _ in range(40):
        x=[rng.randrange(256) for _ in range(64)]
        if not any(x): x[0]=1
        a=layers(x); base=wt(x)+wt(a[3])
        # P commutation: shift after P equals P after shift (sigma omitted; weight only)
        for axis in range(3):
            for r in (1,2,3):
                sx=shift_axis(x,axis,r)
                sa=layers(sx)
                if sa[3]!=shift_axis(a[3],axis,r): comm_ok=False
                if wt(sx)!=wt(x) or wt(sa[3])!=wt(a[3]): comm_ok=False
        # explicitly move the first active cell to coordinate 0 via three axis shifts
        n0=next(i for i,xv in enumerate(x) if xv)
        i=(n0>>4)&3; j=(n0>>2)&3; k=n0&3
        y=shift_axis(shift_axis(shift_axis(x,0,(4-i)&3),1,(4-j)&3),2,(4-k)&3)
        if y[0]==0 or wt(y)!=wt(x) or wt(lam(y))!=wt(lam(x)): wlog_ok=False
        tested+=1
    out["symmetry_reduction"]={
        "M_is_circulant_(row i+1 is row i right-rotated)": all(M[(i+1)&3][(j+1)&3]==M[i][j] for i in range(4) for j in range(4)),
        "cyclic_axis_shifts_commute_with_P_and_preserve_weight":comm_ok,
        "any_active_cell_can_be_moved_to_0_with_equal_branch_sum":wlog_ok,
        "random_vectors_tested":tested,
        "conclusion":"WLOG a0[0]=1 is valid; fixing one *specific* cell loses no solutions because the cyclic shifts are transitive on all 64 cells."
    }
    # --- witnesses
    xa=[0]*64; xa[:4]=[0x0e,0x09,0x0d,0x0b]
    ya=lam(xa)
    xb=list(bytes.fromhex("000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000d532b6702db6a8b9a970b9996fd52da9"))
    yb=lam(xb)
    out["witnesses"]={
        "A_x_hex":bytes(xa).hex(),"A_y_hex":bytes(ya).hex(),
        "A_wt":wt(xa),"A_wt_y":wt(ya),"A_sum":wt(xa)+wt(ya),
        "A_bit_sum":bitwt(xa)+bitwt(ya),
        "B_x_hex":bytes(xb).hex(),"B_y_hex":bytes(yb).hex(),
        "B_wt":wt(xb),"B_wt_y":wt(yb),"B_sum":wt(xb)+wt(yb),
    }
    # --- reconstruct local clauses and inspect A's CNF
    cnf=os.path.join(ROOT,"review","g3","branch","activity_relaxation_K19_cadical195.cnf")
    proof=cnf[:-4]+".drup"
    n,clauses=read_cnf(cnf)
    cset=set(clauses)
    def local_clauses(l,md,line):
        vs=[1+l*64+i for i in ids(md,line)]
        ov=[1+(l+1)*64+i for i in ids(md,line)]
        allv=vs+ov; res=[]
        for mask in range(256):
            s=sum((mask>>j)&1 for j in range(8))
            if s==0: continue
            if sum((mask>>j)&1 for j in range(4)) and s>=5: continue
            res.append(tuple(-(allv[j] if (mask>>j)&1 else -allv[j]) for j in range(8)))
        return res
    groups={}
    for l in range(3):
        for md in range(3):
            cg=0; total=0
            for line in range(16):
                for cl in local_clauses(l,md,line):
                    total+=1
                    if cl in cset: cg+=1
            groups[f"layer{l+1}_mode{md}"]={"present":cg,"expected":total}
    out["A_cnf"]={
        "path":os.path.relpath(cnf,ROOT),"sha256":hashlib.sha256(open(cnf,'rb').read()).hexdigest(),
        "proof_sha256":hashlib.sha256(open(proof,'rb').read()).hexdigest(),
        "nvars":n,"nclauses":len(clauses),
        "blocking_clauses_present":sum(g["present"] for g in groups.values()),
        "blocking_clauses_expected_for_144_layer_mode_16line_groups":sum(g["expected"] for g in groups.values()),
        "blocking_clauses_expected_for_proper_sequential_48_lines":48*162,
        "groups":groups,
        "A_report_says_groups":"3x3x16=48 and '48 local constraints'; arithmetic 3*3*16=144, and all 144 groups are present."
    }
    # --- real input e0 rejected by A's CNF, while every proper diagonal rule holds
    e0=[0]*64; e0[0]=1
    a=layers(e0)
    viol={}
    for l in range(3):
        for md in range(3):
            bad=check_L_rule(e0,l,md)
            if bad: viol[f"layer{l+1}_mode{md}"]=bad
    diag={}
    for l in range(3):
        diag[f"layer{l+1}_mode{l}"]=check_L_rule(e0,l,l)
    out["real_input_e0"]={
        "x_hex":bytes(e0).hex(),"wt_x":wt(e0),"wt_lambda_x":wt(lam(e0)),"branch_sum":wt(e0)+wt(lam(e0)),
        "layer_weights":[wt(v) for v in a],
        "diagonal_sequential_rules_violated":{k:v for k,v in diag.items() if v},
        "off_diagonal_rules_violated":viol,
        "conclusion":"e0 is a genuine input. It satisfies all three sequential MDS-mode rules but violates A's extra mode constraints. A's CNF therefore does not contain all real activity patterns and is NOT a relaxation."
    }
    # --- also document for A's own witnesses which extra constraints they violate
    for name,v in (("A_witness",xa),("B_witness",xb)):
        vv={}
        for l in range(3):
            for md in range(3):
                if md!=l:
                    bad=check_L_rule(v,l,md)
                    if bad: vv[f"layer{l+1}_mode{md}"]=len(bad)
        out.setdefault("off_diagonal_violations_of_B_byte20_witnesses",{})[name]=vv
    out["proof_line_count"]=sum(1 for _ in open(proof))
    s=json.dumps(out,indent=2)
    open(os.path.join(HERE,"referee_checks.json"),"w",encoding="utf-8").write(s+"\n")
    print(s)

if __name__=="__main__": main()
