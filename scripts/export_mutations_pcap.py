#!/usr/bin/env python3
"""
CLI script to export mutated requests into PCAP using the hardened replay pipeline.
"""

import argparse
import json
import sys
from pathlib import Path

# Add src to python path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
from ids_agent.replay import replay
from ids_agent.evaluator import evaluate_rule


def main():
    parser = argparse.ArgumentParser(description="Export mutated requests into PCAP with exact flow mappings.")
    parser.add_argument("--input", default="data/processed/research_v1/mutations/attack_mutations_dev.jsonl", help="Input mutation JSONL.")
    parser.add_argument("--output-pcap", default="results/pcap/mutations_replay.pcap", help="Output PCAP path.")
    parser.add_argument("--output-gt", default="results/pcap/mutations_gt.json", help="Output ground truth path.")
    parser.add_argument("--limit", type=int, default=50, help="Max mutation requests to export.")
    parser.add_argument("--test-rule", default=None, help="Optional Suricata rule to test against generated PCAP.")
    args = parser.parse_args()

    input_p = Path(args.input)
    if not input_p.exists():
        print(f"[FAIL] Input mutation file not found: {input_p}")
        sys.exit(1)

    records = []
    with input_p.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                records.append(json.loads(line))
                if args.limit and len(records) >= args.limit:
                    break

    print(f"[+] Loaded {len(records)} mutated requests from {input_p}...")
    print(f"[+] Generating PCAP traffic using hardened Scapy replay...")

    gt = replay(records, args.output_pcap, args.output_gt)

    print()
    print("=" * 70)
    print("PCAP EXPORT COMPLETED")
    print(f"Total Flows Synthesized : {len(gt)}")
    print(f"PCAP Location            : {args.output_pcap}")
    print(f"Ground Truth Location    : {args.output_gt}")
    print("=" * 70)

    if args.test_rule:
        print(f"\n[+] Testing candidate rule with Suricata...")
        print(f"Rule: {args.test_rule}")
        res = evaluate_rule(args.test_rule, args.output_pcap, args.output_gt)
        print(f"Suricata evaluation result:")
        print(f"  TP={res.get('tp')}, FP={res.get('fp')}, TN={res.get('tn')}, FN={res.get('fn')}")
        print(f"  Accuracy={res.get('accuracy', 0):.3f}, Precision={res.get('precision', 0):.3f}, Recall={res.get('recall', 0):.3f}, F1={res.get('f1', 0):.3f}")
        print(f"  Total Alerts={res.get('alerts', 0)}")


if __name__ == "__main__":
    main()
