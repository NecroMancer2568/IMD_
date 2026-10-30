#!/usr/bin/env python3
"""
CLI tool: Discover counterexamples from Suricata evaluation results.
Extracts missed attacks (FN), benign false positives (FP), and successful anchors (TP).
"""

import argparse
import json
import sys
from pathlib import Path

# Add src to python path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from ids_agent.counterexamples import CounterexampleExtractor, CounterexampleStorage
from ids_agent.evaluator import evaluate_rule, extract_sid_from_rule


def main():
    parser = argparse.ArgumentParser(description="Discover and extract counterexamples from rule evaluation.")
    parser.add_argument("--rule", help="Suricata rule string.")
    parser.add_argument("--rule-file", help="Path to file containing Suricata rule.")
    parser.add_argument("--requests", required=True, help="Path to ground truth JSONL requests.")
    parser.add_argument("--pcap", required=True, help="Path to synthesized PCAP.")
    parser.add_argument("--output-dir", default="results/research_v1/counterexamples", help="Output directory.")
    parser.add_argument("--suricata", default="suricata", help="Path to suricata binary.")
    args = parser.parse_args()

    rule_text = args.rule
    if not rule_text and args.rule_file:
        rule_text = Path(args.rule_file).read_text(encoding="utf-8").strip()

    if not rule_text:
        print("[-] Error: Either --rule or --rule-file must be provided.", file=sys.stderr)
        sys.exit(1)

    sid = extract_sid_from_rule(rule_text)
    print(f"[+] Evaluating candidate rule (SID: {sid}) against {args.requests} via {args.pcap}...")

    # Load ground truth requests
    requests_path = Path(args.requests)
    requests = []
    with requests_path.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                requests.append(json.loads(line))

    metrics = evaluate_rule(
        rule=rule_text,
        pcap=args.pcap,
        ground_truth=requests,
        suricata=args.suricata,
        target_sid=sid,
    )

    print(f"[+] Evaluation completed: TP={metrics['tp']}, FP={metrics['fp']}, "
          f"TN={metrics['tn']}, FN={metrics['fn']}, Recall={metrics['recall']:.2f}, FPR={metrics['fpr']:.2f}")

    extractor = CounterexampleExtractor(strict_holdout_guard=True)
    extracted = extractor.extract(
        evaluated_requests=requests,
        eval_metrics=metrics,
        candidate_rule=rule_text,
        candidate_version=1,
    )

    storage = CounterexampleStorage(root_dir=args.output_dir)
    saved = storage.save(
        extracted,
        metadata={
            "candidate_rule": rule_text,
            "candidate_sid": sid,
            "requests_file": args.requests,
            "pcap_file": args.pcap,
            "metrics": {
                "tp": metrics["tp"],
                "fp": metrics["fp"],
                "tn": metrics["tn"],
                "fn": metrics["fn"],
                "recall": metrics["recall"],
                "fpr": metrics["fpr"],
                "f1": metrics["f1"],
            },
        },
    )

    print()
    print("=" * 60)
    print("COUNTEREXAMPLE DISCOVERY SUMMARY")
    print("=" * 60)
    print(f"Missed attacks (FN)         : {len(extracted['missed_attacks'])}")
    print(f"Benign false positives (FP) : {len(extracted['benign_false_positives'])}")
    print(f"Successful anchors (TP)     : {len(extracted['successful_anchors'])}")
    print(f"Artifacts saved in          : {args.output_dir}")
    print("=" * 60)


if __name__ == "__main__":
    main()
