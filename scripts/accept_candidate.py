#!/usr/bin/env python3
"""
CLI tool: Test candidate rule against parent incumbent using AcceptancePolicy.
"""

import argparse
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SURICATA_CONFIG = str(REPO_ROOT / "test_suricata_eve.yaml")

sys.path.insert(0, str(REPO_ROOT / "src"))

from ids_agent.acceptance import AcceptancePolicy, ProtectedPositiveSuite


def main():
    parser = argparse.ArgumentParser(description="Evaluate candidate rule acceptance against parent incumbent.")
    parser.add_argument("--candidate-metrics", required=True, help="Candidate evaluation metrics JSON.")
    parser.add_argument("--candidate-rule", required=True, help="Candidate rule text or path.")
    parser.add_argument("--parent-metrics", help="Parent evaluation metrics JSON (if available).")
    parser.add_argument("--parent-rule", help="Parent rule text or path.")
    parser.add_argument("--candidate-version", type=int, default=2, help="Candidate version.")
    parser.add_argument("--parent-version", type=int, default=1, help="Parent version.")
    parser.add_argument("--max-fpr", type=float, default=0.05, help="FPR budget constraint.")
    parser.add_argument("--max-regression-rate", type=float, default=0.05, help="Max regression rate on protected positives.")
    parser.add_argument("--protected-suite", help="Path to protected positive suite JSONL.")
    parser.add_argument("--output", help="Optional output JSON path for decision.")
    parser.add_argument("--suricata", default="suricata", help="Path to suricata binary.")
    parser.add_argument("--suricata-config", default=DEFAULT_SURICATA_CONFIG, help="Path to Suricata YAML configuration file.")
    args = parser.parse_args()

    config_path = Path(args.suricata_config) if args.suricata_config else None
    if config_path and not config_path.exists():
        print(f"[-] Error: Suricata configuration file not found: {args.suricata_config}", file=sys.stderr)
        sys.exit(1)

    print(f"[+] Using Suricata configuration: {args.suricata_config}")

    cand_metrics = json.loads(Path(args.candidate_metrics).read_text(encoding="utf-8"))
    parent_metrics = json.loads(Path(args.parent_metrics).read_text(encoding="utf-8")) if args.parent_metrics else None

    cand_rule = args.candidate_rule
    if Path(cand_rule).exists():
        cand_rule = Path(cand_rule).read_text(encoding="utf-8").strip()

    parent_rule = args.parent_rule
    if parent_rule and Path(parent_rule).exists():
        parent_rule = Path(parent_rule).read_text(encoding="utf-8").strip()

    protected_suite = ProtectedPositiveSuite(persistence_path=args.protected_suite)
    if args.protected_suite and Path(args.protected_suite).exists():
        protected_suite.load()

    policy = AcceptancePolicy(
        max_fpr=args.max_fpr,
        max_regression_rate=args.max_regression_rate,
        min_detection_improvement=0.0,
        suricata_bin=args.suricata,
        suricata_config=args.suricata_config,
    )

    decision = policy.evaluate_candidate(
        candidate_rule=cand_rule,
        candidate_version=args.candidate_version,
        candidate_metrics=cand_metrics,
        parent_rule=parent_rule,
        parent_version=args.parent_version,
        parent_metrics=parent_metrics,
        protected_suite=protected_suite,
    )

    print()
    print("=" * 60)
    print("CANDIDATE ACCEPTANCE DECISION")
    print("=" * 60)
    print(f"Decision Status   : {decision.status}")
    print(f"Accepted          : {decision.accepted}")
    print(f"Candidate Version : v{decision.candidate_version}")
    if decision.candidate_sid:
        print(f"Candidate SID     : {decision.candidate_sid}")

    print("\nGate Results:")
    for gate, passed in decision.gate_results.items():
        mark = "[PASS]" if passed else "[FAIL]"
        print(f"  {mark} {gate}")

    if decision.reasons:
        print("\nDecision Reasons:")
        for r in decision.reasons:
            print(f"  - {r}")

    if decision.regression_report:
        reg = decision.regression_report
        print(f"\nRegression Analysis:")
        print(f"  Protected Positives Evaluated : {reg.protected_positives_count}")
        print(f"  Lost Detections               : {reg.lost_detections_count}")
        print(f"  Regression Rate               : {reg.regression_rate:.4f} (Max: {args.max_regression_rate:.4f})")
        print(f"  Regression Acceptable         : {reg.acceptable}")
    print("=" * 60)

    if args.output:
        out_p = Path(args.output)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        with out_p.open("w", encoding="utf-8") as f:
            json.dump(decision.to_dict(), f, indent=2)
        print(f"\n[+] Decision recorded to {args.output}")


if __name__ == "__main__":
    main()
