import json
import sys
from pathlib import Path
sys.path.insert(0, "src")
from ids_agent.replay import replay

input_file = Path("data/processed/csic2010_requests.jsonl")

req_malicious_get = None
req_malicious_post = None
req_benign_get = None
req_benign_post = None

with input_file.open("r", encoding="utf-8") as f:
    for line in f:
        r = json.loads(line)
        if r["label"] == "malicious" and r["method"] == "GET" and "id=2%2F" in r["raw"]:
            req_malicious_get = r
        elif r["label"] == "malicious" and r["method"] == "POST" and "DROP" in r["raw"]:
            req_malicious_post = r
        elif r["label"] == "benign" and r["method"] == "GET" and not req_benign_get:
            req_benign_get = r
        elif r["label"] == "benign" and r["method"] == "POST" and not req_benign_post:
            req_benign_post = r
        
        if req_malicious_get and req_malicious_post and req_benign_get and req_benign_post:
            break

print("Requests selected:")
print("Malicious GET:", req_malicious_get["dataset_id"] if req_malicious_get else "Not found")
print("Malicious POST:", req_malicious_post["dataset_id"] if req_malicious_post else "Not found")

rows = [req_malicious_get, req_malicious_post, req_benign_get, req_benign_post]
rows = [r for r in rows if r is not None]

pcap_path = "results/pcap/test_replay.pcap"
gt_path = "results/pcap/test_ground_truth.json"

replay(rows, pcap_path, gt_path)
