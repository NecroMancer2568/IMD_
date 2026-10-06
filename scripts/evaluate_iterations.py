import argparse,json
from pathlib import Path
p=argparse.ArgumentParser(); p.add_argument('--results',default='results/agent'); p.add_argument('--output',default='results/iteration_metrics.json'); a=p.parse_args()
rows=[]
for f in sorted(Path(a.results).glob('seed_*.json')):
 d=json.loads(f.read_text()); seed=d.get('seed_request_id')
 for h in d.get('history',[]):
  e=h.get('evaluation',{}); rows.append({'seed_request_id':seed,'iteration':h.get('iteration'),'tp':e.get('tp'),'fp':e.get('fp'),'tn':e.get('tn'),'fn':e.get('fn'),'accuracy':e.get('accuracy'),'precision':e.get('precision'),'tpr':e.get('tpr',e.get('recall_tpr')),'fpr':e.get('fpr'),'f1':e.get('f1'),'valid':h.get('validation',{}).get('valid')})
Path(a.output).parent.mkdir(parents=True,exist_ok=True); Path(a.output).write_text(json.dumps(rows,indent=2)); print(f'[OK] {len(rows)} iteration records -> {a.output}')
for i in sorted({r['iteration'] for r in rows if r['iteration'] is not None}):
 x=[r for r in rows if r['iteration']==i]; avg=lambda k: sum(r[k] for r in x if isinstance(r[k],(int,float)))/max(1,len([r for r in x if isinstance(r[k],(int,float))])); print(f'iteration {i}: F1={avg("f1"):.4f} TPR={avg("tpr"):.4f} FPR={avg("fpr"):.4f}')
