import subprocess
import json
import os
from collections import defaultdict

cmd = [
    "suricata",
    "-c", "results/semantic_debug/semantic_suricata.yaml",
    "-k", "none",
    "-S", "results/semantic_debug/manual_test.rules",
    "-r", "results/pcap/csic_replay.pcap",
    "-l", "results/semantic_debug/"
]

print("Running Suricata...")
result = subprocess.run(cmd, capture_output=True, text=True)
print(result.stdout)
print(result.stderr)

eve_path = "results/semantic_debug/eve.json"
sid_counts = defaultdict(int)

if os.path.exists(eve_path):
    with open(eve_path) as f:
        for line in f:
            try:
                event = json.loads(line)
                if event.get("event_type") == "alert":
                    sid = event["alert"]["signature_id"]
                    sid_counts[sid] += 1
            except Exception as e:
                pass

print("Alerts per SID:")
for sid, count in sorted(sid_counts.items()):
    print(f"SID {sid}: {count} alerts")
