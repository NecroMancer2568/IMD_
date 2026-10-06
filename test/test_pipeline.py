from src.ids_agent.csic import parse_request
from src.ids_agent.rules import parse_rule
from src.ids_agent.evaluator import metrics

def test_http_parser():
 r=parse_request('GET /a?id=1 HTTP/1.1\nHost: localhost\n\n'); assert r['method']=='GET'; assert r['path']=='/a'; assert r['query']=='id=1'
def test_rule_parser():
 r=parse_rule('alert http any any -> any any (msg:"x"; http.uri; content:"admin"; sid:12345; rev:1;)'); assert r['protocol']=='http'; assert r['sid']==12345
def test_metrics():
 r=metrics({'1':'malicious','2':'malicious','3':'benign','4':'benign'},{'1','3'}); assert (r['tp'],r['fp'],r['tn'],r['fn'])==(1,1,1,1); assert r['f1']==0.5
