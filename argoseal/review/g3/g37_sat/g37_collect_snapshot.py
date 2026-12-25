import json,glob,os,re,time
D=os.path.dirname(os.path.abspath(__file__))
man=json.load(open(os.path.join(D,'s4_k30_baseline_manifest.json'),encoding='utf-8'))
snap={'generated_local':time.strftime('%Y-%m-%d %H:%M:%S'),'baseline':{'wave':man['wave'],'elapsed_s':man['elapsed_s'],'counts':man['counts']},'enhanced':{},'rup':{}}
b=[]
for w in range(1,9):
 r=json.load(open(os.path.join(D,f's4_k30_w{w}_cadical_t900.json'),encoding='utf-8'))
 p=os.path.join(D,r['proof_file']); add=de=0
 with open(p,'rb') as f:
  for line in f:
   t=line.lstrip()
   if not t: continue
   if t[:1]==b'd': de+=1
   else: add+=1
 b.append({'tag':r['tag'],'w0':w,'s':4,'K':r['K'],'result':r['result'],'solve_s':r['solve_s'],'wall_s':r['wall_s'],'nvars':r['nvars'],'nclauses_total':r['nclauses_total'],'proof_lines':r['proof_lines'],'proof_bytes':r['proof_bytes'],'proof_additions':add,'proof_deletions':de,'proof_sha256':r['proof_sha256'],'proof_file':r['proof_file']})
snap['baseline']['jobs']=b
snap['baseline']['total_proof_lines']=sum(x['proof_lines'] for x in b); snap['baseline']['total_proof_bytes']=sum(x['proof_bytes'] for x in b)
snap['baseline']['total_proof_additions']=sum(x['proof_additions'] for x in b)
e=[]
for w in range(1,9):
 p=os.path.join(D,f's4_k30_w{w}_enh_cadical_t600.json')
 if os.path.exists(p):
  r=json.load(open(p,encoding='utf-8')); e.append({'tag':r['tag'],'w0':w,'result':r['result'],'solve_s':r['solve_s'],'wall_s':r['wall_s'],'nvars':r['nvars'],'nclauses_total':r['nclauses_total'],'proof_lines':r.get('proof_lines'),'proof_bytes':r.get('proof_bytes'),'proof_sha256':r.get('proof_sha256'),'proof_file':r.get('proof_file')})
snap['enhanced']={'n_completed_json':len(e),'counts':{k:sum(1 for x in e if x['result']==k) for k in ('SAT','UNSAT','UNKNOWN')},'jobs':e,'pending_at_snapshot':[w for w in range(1,9) if not os.path.exists(os.path.join(D,f's4_k30_w{w}_enh_cadical_t600.json'))]}
for w in range(1,9):
 p=os.path.join(D,f's4_k30_w{w}_cadical_t900.fastrup.console.log'); txt=open(p,encoding='utf-8',errors='replace').read() if os.path.exists(p) else ''
 ms=re.findall(r'progress lines=(\d+) additions=(\d+) elapsed=([0-9.]+)',txt)
 snap['rup'][f'w{w}']={'last_progress':(int(ms[-1][0]),int(ms[-1][1]),float(ms[-1][2])) if ms else None,'full_check_json_exists':os.path.exists(os.path.join(D,f's4_k30_w{w}_cadical_t900.drup.fastrup.json'))}
for w in range(1,9):
 p=os.path.join(D,f's4_k30_w{w}_cadical_t900.drup.fastrup.json')
 if os.path.exists(p):
  try:
   d=json.load(open(p,encoding='utf-8')); snap['rup'][f'w{w}']['json_summary']={k:d.get(k) for k in ('pass','additions','rup_checked','seconds','error','deletions_applied','deletions_unknown')}
  except Exception as ex: snap['rup'][f'w{w}']['json_error']=str(ex)
snap['audit']={'all_core_pass':json.load(open(os.path.join(D,'g37_model_audit.json'),encoding='utf-8'))['all_core_pass']}
json.dump(snap,open(os.path.join(D,'g37_results_snapshot.json'),'w',encoding='utf-8'),indent=2)
print(json.dumps({'baseline_counts':man['counts'],'baseline_elapsed':man['elapsed_s'],'total_proof_lines':snap['baseline']['total_proof_lines'],'total_proof_MiB':round(snap['baseline']['total_proof_bytes']/1048576,1),'total_additions':snap['baseline']['total_proof_additions'],'enh':snap['enhanced']['counts'],'pending':snap['enhanced']['pending_at_snapshot'],'rup':snap['rup']},indent=2))
