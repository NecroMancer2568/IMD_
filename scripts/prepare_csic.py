from pathlib import Path
import sys
sys.path.insert(0, "src")
from ids_agent.csic import prepare

n = prepare(
    "data/csic2010/normalTrafficTraining.txt",
    "data/csic2010/normalTrafficTest.txt",
    "data/csic2010/anomalousTrafficTest.txt",
    "data/processed/csic2010_requests.jsonl",
)
print(f"[OK] Prepared {n} CSIC requests.")
