import json,collections
c=collections.Counter(); mw=[]
for line in open("run_C.jsonl",encoding="utf-8"):
    r=json.loads(line)
    if r.get("event")=="iter":
        c[r.get("result")]+=1
        if r.get("result")=="minweight_cut": mw.append((r["it"],len(r["S"]),len(r["T"]),r["dim"],r["minw"],r["enum_time"]))
print(c); print("minweight examples:", mw[:25]); print("n",len(mw))
