import json,collections
vals=collections.Counter(); dims=collections.Counter(); st=collections.Counter()
for t in ("run_A","run_B","run_C"):
    for line in open(t+".jsonl",encoding="utf-8"):
        r=json.loads(line)
        if r.get("result")=="minweight_cut":
            vals[r["minw"]]+=1; dims[r["dim"]]+=1; st[(r["s"],r["t"])]+=1
print("minw values:",dict(sorted(vals.items())))
print("dims:",dict(dims)); print("(s,t):",dict(st))
