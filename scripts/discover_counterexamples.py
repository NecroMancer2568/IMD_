#!/usr/bin/env python3
"""
CLI tool: Discover counterexamples from Suricata evaluation results.
Extracts missed attacks (FN), benign false positives (FP), and successful anchors (TP).
"""

import argparse
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SURICATA_CONFIG = str(REPO_ROOT / "test_suricata_eve.yaml")

# Add src to python path
sys.path.insert(0, str(REPO_ROOT / "src"))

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
    parser.add_argument("--suricata-config", default=DEFAULT_SURICATA_CONFIG, help="Path to Suricata YAML configuration file.")
    args = parser.parse_args()

    config_path = Path(args.suricata_config) if args.suricata_config else None
    if config_path and not config_path.exists():
        print(f"[-] Error: Suricata configuration file not found: {args.suricata_config}", file=sys.stderr)
        sys.exit(1)

    print(f"[+] Using Suricata configuration: {args.suricata_config}")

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
        config=args.suricata_config,
        target_sid=sid,
    )

    print(f"[+] Evaluation completed: TP={metrics['tp']}, FP={metrics['fp']}, "
          f"TN={metrics['tn']}, FN={metrics['fn']}, Recall={metrics['recall']:.2f}, FPR={metrics['fpr']:.2f}")

    extractor = CounterexampleExtractor(strict_holdout_guard=True)
    counterexamples = extractor.extract(
        evaluated_requests=requests,
        eval_metrics=metrics,
        candidate_rule=rule_text,
        candidate_version=1,
    )

    out_dir = Path(args.output_dir)
    storage = CounterexampleStorage(root_dir=out_dir)
    counts = storage.save_counterexamples(counterexamples, prefix=f"sid_{sid}")

    print(f"[+] Extracted and stored counterexamples in {out_dir}:")
    print(f"    - Missed Attacks (FN)          : {counts['missed_attacks']}")
    print(f"    - Benign False Positives (FP)  : {counts['benign_false_positives']}")
    print(f"    - Successful Anchors (TP)      : {counts['successful_anchors']}")
    print(f"    - Unverified Filtered (Safety) : {counts['unverified_filtered']}")


if __name__ == "__main__":
    main()
