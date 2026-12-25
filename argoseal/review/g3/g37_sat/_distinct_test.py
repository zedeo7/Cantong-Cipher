import sys,random,os
from collections import Counter
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bit_milp2"))
import spec_lambda as S
rng=random.Random(1)
for _ in range(5):
 x=[rng.randrange(256) for _ in range(64)]; y=S.lam(x)
 c=Counter(y); print(len(c),sorted(c.values(),reverse=True)[:8],y[:8])
