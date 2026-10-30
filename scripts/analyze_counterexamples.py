#!/usr/bin/env python3
"""
CLI tool: Diagnose and analyze counterexamples against a candidate Suricata rule.
"""

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from ids_agent.counterexamples import (
    Counterexample,
    CounterexampleDiagnoser,
    CounterexampleType,
    DiagnosticCategory,
)


def main():
    parser = argparse.ArgumentParser(description="Analyze and diagnose extracted counterexamples.")
    parser.add_argument("--rule", help="Suricata rule string.")
    parser.add_argument("--rule-file", help="Path to file containing Suricata rule.")
    parser.add_argument("--input-dir", default="results/research_v1/counterexamples", help="Directory with counterexample JSONLs.")
    parser.add_argument("--output", default="results/research_v1/reports/counterexample_analysis.json", help="Path to output report JSON.")
    args = parser.parse_args()

    rule_text = args.rule
    if not rule_text and args.rule_file:
        rule_text = Path(args.rule_file).read_text(encoding="utf-8").strip()

    if not rule_text:
        print("[-] Error: Either --rule or --rule-file must be provided.", file=sys.stderr)
        sys.exit(1)

    in_dir = Path(args.input_dir)
    diagnoser = CounterexampleDiagnoser()

    counterexamples = {"missed_attacks": [], "benign_false_positives": [], "successful_anchors": []}

    for key in ["missed_attacks", "benign_false_positives", "successful_anchors"]:
        f_path = in_dir / f"{key}.jsonl"
        if f_path.exists():
            with f_path.open("r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if line:
                        d = json.loads(line)
                        ce = Counterexample(
                            counterexample_id=d["counterexample_id"],
                            candidate_rule_sid=d.get("candidate_rule_sid"),
                            candidate_version=d.get("candidate_version", 1),
                            counterexample_type=CounterexampleType(d["counterexample_type"]),
                            request_id=d["request_id"],
                            parent_id=d.get("parent_id"),
                            parent_group_id=d.get("parent_group_id"),
                            mutation_operator=d.get("mutation_operator"),
                            operator_split=d.get("operator_split"),
                            expected_label=d.get("expected_label", "malicious"),
                            observed_alert=d.get("observed_alert", False),
                            target_http_buffer=d.get("target_http_buffer", "http.uri"),
                            failure_reason=d.get("failure_reason", ""),
                            semantic_validation_status=d.get("semantic_validation_status", "verified_equivalent"),
                            research_partition=d.get("research_partition", "feedback"),
                            raw_request=d.get("raw_request", ""),
                            method=d.get("method", "GET"),
                            uri=d.get("uri", "/"),
                            body=d.get("body", ""),
                            headers=d.get("headers", {}),
                        )
                        counterexamples[key].append(ce)

    diagnosed = diagnoser.diagnose_all(counterexamples, rule_text)

    # Aggregate diagnostic stats
    fn_categories = Counter(ce.diagnosis.value for ce in diagnosed["missed_attacks"])
    fp_categories = Counter(ce.diagnosis.value for ce in diagnosed["benign_false_positives"])

    report = {
        "candidate_rule": rule_text,
        "total_missed_attacks": len(diagnosed["missed_attacks"]),
        "total_benign_fps": len(diagnosed["benign_false_positives"]),
        "total_successful_anchors": len(diagnosed["successful_anchors"]),
        "missed_attack_diagnostic_breakdown": dict(fn_categories),
        "benign_fp_diagnostic_breakdown": dict(fp_categories),
        "sample_diagnoses": [
            ce.to_dict() for ce in (diagnosed["missed_attacks"][:3] + diagnosed["benign_false_positives"][:3])
        ],
    }

    out_p = Path(args.output)
    out_p.parent.mkdir(parents=True, exist_ok=True)
    with out_p.open("w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    print("=" * 60)
    print("COUNTEREXAMPLE DIAGNOSIS REPORT")
    print("=" * 60)
    print("Missed Attack (FN) Diagnoses:")
    for cat, cnt in fn_categories.items():
        print(f"  - {cat}: {cnt}")
    print("Benign False Positive (FP) Diagnoses:")
    for cat, cnt in fp_categories.items():
        print(f"  - {cat}: {cnt}")
    print(f"Report saved to: {args.output}")
    print("=" * 60)


if __name__ == "__main__":
    main()
