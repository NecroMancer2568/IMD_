import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, "src")

from ids_agent.replay import replay


parser = argparse.ArgumentParser()

parser.add_argument(
    "--split",
    choices=["train", "test"],
    default="test",
)

parser.add_argument(
    "--interface",
    default="auto",
)

parser.add_argument(
    "--host",
    default="127.0.0.1",
)

parser.add_argument(
    "--port",
    type=int,
    default=8080,
)

parser.add_argument(
    "--limit",
    type=int,
    default=None,
    help="Max requests to replay (default: all).",
)

parser.add_argument(
    "--delay",
    type=float,
    default=0.005,
)

args = parser.parse_args()


input_file = Path(
    "data/processed/csic2010_requests.jsonl"
)

if not input_file.exists():
    raise SystemExit(
        f"Dataset not found: {input_file}\n"
        "Run scripts/01_prepare_csic.py first."
    )


# ---------------------------------------------------------
# Load EVERY request from the selected split
# ---------------------------------------------------------

rows = []

with input_file.open(encoding="utf-8") as f:

    for line in f:

        if not line.strip():
            continue

        r = json.loads(line)

        if r["split"] != args.split:
            continue

        rows.append(r)

if args.limit is not None:
    malicious = [
        r for r in rows
        if r["label"] == "malicious"
    ][:args.limit]

    benign = [
        r for r in rows
        if r["label"] == "benign"
    ][:args.limit]

    rows = malicious + benign

if not rows:
    raise SystemExit(
        f"No records found for split={args.split}"
    )


# ---------------------------------------------------------
# Statistics
# ---------------------------------------------------------

malicious = [
    r for r in rows
    if r["label"] == "malicious"
]

benign = [
    r for r in rows
    if r["label"] == "benign"
]


print(
    f"[+] Loaded split={args.split}"
)

print(
    f"    total     = {len(rows)}"
)

print(
    f"    malicious = {len(malicious)}"
)

print(
    f"    benign    = {len(benign)}"
)


# ---------------------------------------------------------
# Replay (limited if --limit was passed)
# ---------------------------------------------------------

pcap_path = Path(
    "results/pcap/csic_replay.pcap"
)

ground_truth_path = Path(
    "data/processed/replay_ground_truth.json"
)

pcap_path.parent.mkdir(
    parents=True,
    exist_ok=True
)

ground_truth_path.parent.mkdir(
    parents=True,
    exist_ok=True
)


gt = replay(
    rows,
    str(pcap_path),
    str(ground_truth_path),
    host=args.host,
    port=args.port,
    interface=args.interface,
    delay=args.delay,
)


print(
    f"[OK] Replayed {len(gt)} requests."
)

print(
    f"[OK] PCAP: {pcap_path}"
)

print(
    f"[OK] Ground truth: {ground_truth_path}"
)