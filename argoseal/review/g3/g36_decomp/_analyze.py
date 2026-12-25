import json,collections
c=collections.Counter(); kinds=collections.Counter(); objs=collections.Counter()
for line in open("pilot1.jsonl",encoding="utf-8"):
    r=json.loads(line)
    if r.get("event")=="iter":
        c[(r.get("s"),r.get("t"))]+=1; kinds[r.get("result")]+=1; objs[r.get("obj")]+=1
print(c); print(kinds); print(objs)
