import subprocess
import os

cmd = [
    "suricata",
    "-r", "results/archive/qwen4b_fixed_pcap/csic_replay.pcap",
    "-S", "results/archive/qwen4b_fixed_pcap/final.rules",
    "-l", "results/archive/qwen4b_fixed_pcap/"
]
print("Running Suricata...")
result = subprocess.run(cmd, capture_output=True, text=True)
print(result.stdout)
print(result.stderr)
print("Done!")
