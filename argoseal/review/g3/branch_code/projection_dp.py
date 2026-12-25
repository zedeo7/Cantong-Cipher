"""Second, coarser but independently checkable weight/projection abstraction.

For a nonzero 3-D byte array A let w=|supp(A)| and r_i be the number of
axis-i lines (i.e. pairs of the other two coordinates) meeting supp(A).
Every support satisfies:
  ceil(w/4) <= r_i <= min(w,16),   w^2 <= r_0 r_1 r_2  (Loomis-Whitney).
A transition by an MDS mode l preserves r_l and obeys w+w' >= 5 r_l.
This script exhaustively enumerates all integer states (w,r0,r1,r2) obeying
these necessary conditions and does exact dynamic programming over the three
transitions.  It doesn't assume anything about field values, and any real
input supplies one of the enumerated paths.  Hence the minimum found is a
sound lower bound (possibly weaker than activity_ilp.py).
"""
from __future__ import annotations
import json
from pathlib import Path
HERE=Path(__file__).resolve().parent
states=[]
for w in range(1,65):
    for r0 in range(1,17):
        for r1 in range(1,17):
            for r2 in range(1,17):
                if w*w <= r0*r1*r2 and w<=4*r0 and w<=4*r1 and w<=4*r2 and r0<=w and r1<=w and r2<=w:
                    states.append((w,r0,r1,r2))
print('states',len(states))
# DP: layers 0..3; transition l preserves r_l; cost initial w0 and final w3.
# We only need existence of paths with start cost s and min end.
# state includes (w, r0,r1,r2) and direction is implicit by layer.
INF=10**9
# dp maps full state to minimum starting weight w0 reaching it.
dp={s:s[0] for s in states}
for layer in range(3):
    nd={}
    # index current states by r_layer for transition efficiency
    groups={}
    for s in states:
        groups.setdefault(s[1+layer],[]).append(s)
    # Could be O(states^2); states maybe ~10k. Bucket by r and optimize w threshold.
    # For target t, need predecessor s with same r and s.w + t.w >=5r.
    # keep minimal dp among preds with w >= 5r-t.w.
    for r, group in groups.items():
        # suffix minimum over predecessor w
        byw={}
        for s in group:
            val=dp.get(s,INF)
            if val<byw.get(s[0],INF): byw[s[0]]=val
        # available target states with this r
        maxw=max(byw,default=0)
        suff=[INF]*(maxw+2)
        for w in range(maxw,0,-1):
            suff[w]=min(suff[w+1],byw.get(w,INF))
        for t in group:
            need=5*r-t[0]
            if need<1: need=1
            if need<=maxw:
                v=suff[need]
                if v<nd.get(t,INF): nd[t]=v
    dp=nd
    print('layer',layer+1,'reachable',len(dp))
best=INF; bestpath=None
for s,v in dp.items():
    if v+s[0]<best:
        best=v+s[0]; bestpath=s
res={'num_states':len(states),'minimum_a_plus_d':best,'last_state':bestpath}
(HERE/'projection_dp_result.json').write_text(json.dumps(res,indent=2),encoding='utf-8')
print(json.dumps(res,indent=2))
