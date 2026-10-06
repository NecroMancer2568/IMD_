import json
from collections import defaultdict

eve_path = "results/archive/qwen4b_fixed_pcap/eve.json"
gt_path = "data/processed/replay_ground_truth.jsonl"
dataset_path = "data/processed/csic2010_requests.jsonl"
rules_path = "results/archive/qwen4b_fixed_pcap/final.rules"

# --------------------------------------------------------------------
# 1. Parse rules
# --------------------------------------------------------------------
rules = []
with open(rules_path) as f:
    for line in f:
        line = line.strip()
        if line:
            rules.append(line)

print(f"Total Rules: {len(rules)}")

# --------------------------------------------------------------------
# 2. Parse GT & Dataset
# --------------------------------------------------------------------
# We need to map flow_key (src_ip, src_port, dst_ip, dst_port, 'tcp')
# to the GT request

gt_by_flow = {}
with open(gt_path) as f:
    for line in f:
        line = line.strip()
        if not line: continue
        req = json.loads(line)
        # flow key from GT
        key = (req["source_ip"], req["source_port"], req["destination_ip"], req["destination_port"], "tcp")
        gt_by_flow[key] = req

dataset_by_id = {}
with open(dataset_path) as f:
    for line in f:
        line = line.strip()
        if not line: continue
        req = json.loads(line)
        dataset_by_id[req["dataset_id"]] = req

# --------------------------------------------------------------------
# 3. Parse Alerts
# --------------------------------------------------------------------
alerts = []
sid_counts = defaultdict(int)

with open(eve_path) as f:
    for line in f:
        line = line.strip()
        if not line: continue
        try:
            event = json.loads(line)
        except:
            continue
            
        if event.get("event_type") == "alert":
            alerts.append(event)
            sid = event["alert"]["signature_id"]
            sid_counts[sid] += 1

print(f"Total Alerts: {len(alerts)}")
for sid, count in sorted(sid_counts.items()):
    print(f"SID {sid}: {count} alerts")

# --------------------------------------------------------------------
# 4. Map alerts to requests
# --------------------------------------------------------------------
print("\nAlert Mapping:")
malicious_alerts = 0
benign_alerts = 0
unmatched_alerts = 0

tp = 0
fp = 0

alerted_flows = set()

for event in alerts:
    sid = event["alert"]["signature_id"]
    src_ip = event["src_ip"]
    src_port = event["src_port"]
    dst_ip = event["dest_ip"]
    dst_port = event["dest_port"]
    
    flow_key = (src_ip, src_port, dst_ip, dst_port, "tcp")
    
    gt_req = gt_by_flow.get(flow_key)
    if gt_req:
        label = gt_req["label"]
        print(f"Alert SID={sid} mapped to Flow {flow_key} -> CSIC ID={gt_req['request_id']} ({label})")
        if label == "malicious":
            malicious_alerts += 1
            if flow_key not in alerted_flows:
                tp += 1
        else:
            benign_alerts += 1
            if flow_key not in alerted_flows:
                fp += 1
        
        # Look at the actual request
        req_full = dataset_by_id.get(gt_req['request_id'])
        if req_full:
            print(f"    Raw snippet: {req_full['raw'][:60].strip()}...")
            
    else:
        unmatched_alerts += 1
        print(f"Alert SID={sid} unmatched for Flow {flow_key}")
        
    alerted_flows.add(flow_key)

print(f"\nMalicious alerts: {malicious_alerts}")
print(f"Benign alerts: {benign_alerts}")
print(f"Unmatched alerts: {unmatched_alerts}")

print(f"\nIndependent TP: {tp}")
print(f"Independent FP: {fp}")

