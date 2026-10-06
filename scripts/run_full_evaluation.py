import argparse,subprocess,sys
p=argparse.ArgumentParser(); p.add_argument('--limit',type=int,default=500); p.add_argument('--split',choices=['train','test'],default='test'); p.add_argument('--interface',default='auto'); a=p.parse_args()
def run(cmd,sudo=False):
 if sudo: cmd=['sudo']+cmd
 print('\nRUNNING:', ' '.join(cmd)); r=subprocess.run(cmd); r.check_returncode()
run([sys.executable,'scripts/04_replay_csic.py','--split',a.split,'--limit',str(a.limit),'--interface',a.interface],True)
run([sys.executable,'scripts/07_evaluate_final_rules.py']); run([sys.executable,'scripts/08_evaluate_iterations.py'])
print('[OK] Complete evaluation finished.')
