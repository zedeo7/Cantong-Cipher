import sys
from pathlib import Path
G3=Path("review/g3").resolve(); sys.path.insert(0,str(G3/'_pydeps')); sys.path.insert(0,str(G3/'bit'))
import bit_model as BM
ws=[c.bit_count() for c in BM.COLS]
print('column weights odd:', all(w%2==1 for w in ws), 'min',min(ws),'max',max(ws),'n',len(ws))
print('any even column:', [i for i,w in enumerate(ws) if w%2==0][:10])
