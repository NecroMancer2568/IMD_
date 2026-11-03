#!/usr/bin/env python3
"""
CLI tool: Evaluate a candidate Suricata rule against a PCAP with per-SID attribution.
"""

import argparse
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SURICATA_CONFIG = str(REPO_ROOT / "test_suricata_eve.yaml")

sys.path.insert(0, str(REPO_ROOT / "src"))

from ids_agent.evaluator import evaluate_rule, extract_sid_from_rule


def main():
    parser = argparse.ArgumentParser(description="Evaluate a candidate rule against PCAP traffic.")
    parser.add_argument("--rule", help="Suricata rule string.")
    parser.add_argument("--rule-file", help="Path to rule file.")
    parser.add_argument("--pcap", required=True, help="PCAP traffic file.")
    parser.add_argument("--requests", required=True, help="Ground truth JSON or JSONL file.")
    parser.add_argument("--output", help="Optional output JSON path.")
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
    print(f"[+] Evaluating candidate rule (SID: {sid}) against {args.requests}...")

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

    print()
    print("=" * 60)
    print("CANDIDATE EVALUATION RESULTS")
    print("=" * 60)
    print(f"Candidate SID : {sid}")
    print(f"Total Traffic : {metrics['total']} requests")
    print(f"TP: {metrics['tp']} | FP: {metrics['fp']} | TN: {metrics['tn']} | FN: {metrics['fn']}")
    print(f"Precision     : {metrics['precision']:.4f}")
    print(f"Recall (TPR)  : {metrics['recall']:.4f}")
    print(f"FPR           : {metrics['fpr']:.4f}")
    print(f"F1 Score      : {metrics['f1']:.4f}")
    print("=" * 60)

    if args.output:
        out_p = Path(args.output)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        with out_p.open("w", encoding="utf-8") as f:
            json.dump(metrics, f, indent=2)
        print(f"Detailed metrics saved to: {args.output}")


if __name__ == "__main__":
    main()
