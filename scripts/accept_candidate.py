#!/usr/bin/env python3
"""
CLI tool: Test candidate rule against parent incumbent using AcceptancePolicy.
"""

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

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
    args = parser.parse_args()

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
    print("REGRESSION-AWARE ACCEPTANCE DECISION")
    print("=" * 60)
    print(f"Decision Status   : {decision.status}")
    print(f"Accepted          : {decision.accepted}")
    print(f"Candidate Version : v{decision.candidate_version}")
    print(f"Parent Version    : v{decision.parent_version}")
    print("Gate Verification :")
    for gate, passed in decision.gate_results.items():
        print(f"  - {gate}: {'PASS' if passed else 'FAIL'}")
    print("Decision Reasons  :")
    for r in decision.reasons:
        print(f"  * {r}")
    print("=" * 60)

    if args.output:
        out_p = Path(args.output)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        with out_p.open("w", encoding="utf-8") as f:
            json.dump(decision.to_dict(), f, indent=2)
        print(f"Decision artifact saved to: {args.output}")


if __name__ == "__main__":
    main()
