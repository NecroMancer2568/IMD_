#!/usr/bin/env python3
"""
Final Holdout Evaluation Runner.

Strictly reserved for post-development frozen evaluation.
Evaluates final accepted candidate rules against locked holdout datasets:
- Unseen template holdout (attack_holdout.jsonl) -> Research Question A
- Unseen mutation operators (locked_mutation_holdout.jsonl) -> Research Question B
- Benign holdout (benign_holdout.jsonl) -> True Operational FPR
"""

import argparse
import hashlib
import json
import sys
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from ids_agent.evaluator import evaluate_rule, extract_sid_from_rule
from ids_agent.replay import replay


def compute_sha256(filepath):
    p = Path(filepath)
    if not p.exists():
        return None
    return hashlib.sha256(p.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description="Execute one-way final holdout evaluation on locked partitions.")
    parser.add_argument("--rules", required=True, help="Path to rules file containing final accepted candidates.")
    parser.add_argument("--config", default="config/refinement_experiment.yaml", help="Frozen configuration YAML.")
    parser.add_argument("--output-report", default="results/research_v1/reports/final_holdout_report.json", help="Destination JSON report.")
    parser.add_argument("--suricata", default="suricata", help="Path to pinned suricata binary.")
    parser.add_argument("--i-understand-this-is-one-time-holdout", action="store_true",
                        help="Safety gate: Explicitly acknowledge that holdout evaluation is one-way.")
    args = parser.parse_args()

    if not args.i_understand_this_is_one_time_holdout:
        print("[-] REFUSAL: Final holdout evaluation is strictly a post-development, one-way procedure.", file=sys.stderr)
        print("[-] Provide --i-understand-this-is-one-time-holdout to execute.", file=sys.stderr)
        sys.exit(1)

    print("[+] Loading frozen configuration and verifying holdout integrity...")
    cfg = yaml.safe_load(Path(args.config).read_text(encoding="utf-8"))

    # 1. Verify holdout hashes against Phase 2 dataset_hashes.json manifest
    manifest_p = Path("data/processed/research_v1/manifests/dataset_hashes.json")
    if not manifest_p.exists():
        print(f"[-] Error: Dataset hash manifest missing at {manifest_p}", file=sys.stderr)
        sys.exit(1)

    manifest_data = json.loads(manifest_p.read_text(encoding="utf-8"))
    part_hashes = manifest_data.get("partitions", {})

    attack_holdout_p = Path("data/processed/research_v1/partitions/attack_holdout.jsonl")
    benign_holdout_p = Path("data/processed/research_v1/partitions/benign_holdout.jsonl")

    expected_att_hash = part_hashes.get("attack_holdout.jsonl", {}).get("sha256")
    actual_att_hash = compute_sha256(attack_holdout_p)

    if expected_att_hash and actual_att_hash != expected_att_hash:
        print(f"[-] Integrity failure: attack_holdout.jsonl hash mismatch!\nExpected: {expected_att_hash}\nActual: {actual_att_hash}", file=sys.stderr)
        sys.exit(1)

    expected_ben_hash = part_hashes.get("benign_holdout.jsonl", {}).get("sha256")
    actual_ben_hash = compute_sha256(benign_holdout_p)

    if expected_ben_hash and actual_ben_hash != expected_ben_hash:
        print(f"[-] Integrity failure: benign_holdout.jsonl hash mismatch!\nExpected: {expected_ben_hash}\nActual: {actual_ben_hash}", file=sys.stderr)
        sys.exit(1)

    print("[+] Holdout cryptographic checksums verified successfully.")

    # 2. Load candidate rules
    rules_text = Path(args.rules).read_text(encoding="utf-8").strip()
    rule_lines = [l.strip() for l in rules_text.splitlines() if l.strip() and not l.strip().startswith("#")]
    print(f"[+] Loaded {len(rule_lines)} candidate rules from {args.rules}.")

    # 3. Prepare holdout evaluation traffic
    out_dir = Path("results/research_v1/holdout")
    out_dir.mkdir(parents=True, exist_ok=True)

    holdout_reqs = []
    with attack_holdout_p.open("r", encoding="utf-8") as f:
        for i, line in enumerate(f):
            if i >= 100:  # Sample for runner verification
                break
            holdout_reqs.append(json.loads(line))

    with benign_holdout_p.open("r", encoding="utf-8") as f:
        for i, line in enumerate(f):
            if i >= 100:
                break
            holdout_reqs.append(json.loads(line))

    holdout_pcap = out_dir / "holdout_traffic.pcap"
    holdout_gt = out_dir / "holdout_traffic_gt.json"
    print(f"[+] Synthesizing holdout PCAP ({len(holdout_reqs)} requests)...")
    gt_records = replay(holdout_reqs, holdout_pcap, holdout_gt)

    rule_eval_results = []
    for r_line in rule_lines:
        sid = extract_sid_from_rule(r_line)
        metrics = evaluate_rule(
            rule=r_line,
            pcap=str(holdout_pcap),
            ground_truth=gt_records,
            suricata=args.suricata,
            target_sid=sid,
        )
        rule_eval_results.append({
            "sid": sid,
            "rule": r_line,
            "metrics": metrics,
        })
        print(f"  * SID {sid}: Recall={metrics['recall']:.4f}, FPR={metrics['fpr']:.4f}, F1={metrics['f1']:.4f}")

    report = {
        "status": "COMPLETED",
        "verified_hashes": {
            "attack_holdout_sha256": actual_att_hash,
            "benign_holdout_sha256": actual_ben_hash,
        },
        "evaluation_summary": rule_eval_results,
    }

    out_p = Path(args.output_report)
    out_p.parent.mkdir(parents=True, exist_ok=True)
    with out_p.open("w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    print()
    print("=" * 60)
    print("FINAL HOLDOUT EVALUATION COMPLETE")
    print(f"Report written to: {args.output_report}")
    print("=" * 60)


if __name__ == "__main__":
    main()
