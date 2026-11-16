"""
Execution script for Step 6.12 Controlled Refinement Pilot across E0-E5.
Uses confirmed SQLi seed attack_seed_72167 and canonical discovery replay traffic.
Preserves strict isolation: zero blind registration traffic is touched.
"""

import argparse
import json
import os
import sys
import yaml
from pathlib import Path

from src.ids_agent.acceptance.policy import AcceptancePolicy
from src.ids_agent.acceptance.stratified_evaluator import compute_stratified_metrics
from src.ids_agent.llm import LLMClient
from src.ids_agent.refinement.engine import RefinementEngine
from src.ids_agent.refinement.history import CandidateHistoryTracker
from src.ids_agent.refinement.schemas import RefinementMode

DEFAULT_SURICATA_CONFIG = "test_suricata_eve.yaml"


def main():
    parser = argparse.ArgumentParser(description="Run Step 6.12 controlled LLM refinement pilot across E0-E5.")
    parser.add_argument("--modes", nargs="+", default=["E0", "E1", "E2", "E3", "E4", "E5"], help="Experimental modes.")
    parser.add_argument("--seed-id", default="attack_seed_72167", help="Mandatory SQLi seed dataset_id.")
    parser.add_argument("--max-iterations", type=int, default=5, help="Maximum refinement iterations per mode.")
    parser.add_argument("--suricata", default="suricata", help="Path to Suricata binary.")
    parser.add_argument("--suricata-config", default=DEFAULT_SURICATA_CONFIG, help="Suricata configuration file.")
    parser.add_argument("--output-dir", default="results/research_v1/experiments/pilot_step6_12", help="Output directory.")
    args = parser.parse_args()

    exp_dir = Path(args.output_dir)
    exp_dir.mkdir(parents=True, exist_ok=True)

    # 1. Load mandatory seed attack_seed_72167
    seed_file = Path("data/processed/research_v1/partitions/attack_seed.jsonl")
    seed_req = None
    with seed_file.open(encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            if r.get("dataset_id") == args.seed_id:
                seed_req = r
                break

    if not seed_req:
        print(f"[-] Error: Seed {args.seed_id} not found in {seed_file}", file=sys.stderr)
        sys.exit(1)

    print(f"[+] Loaded verified SQLi seed: {seed_req.get('dataset_id')} (Group: {seed_req.get('group_id')})")
    print(f"    Method: {seed_req.get('method')}, URI: {seed_req.get('path') or seed_req.get('uri')}")

    # 2. Load canonical discovery replay traffic (N=60)
    disc_gt_file = Path("data/processed/research_v1/experiments/step6_11_family_ground_truth/discovery_family_gt.json")
    disc_gt_data = json.loads(disc_gt_file.read_text(encoding="utf-8"))
    discovery_requests = disc_gt_data["requests"]
    discovery_pcap = "results/research_v1/experiments/pilot_step6_9/experiment_discovery.pcap"

    print(f"[+] Loaded discovery cohort: {len(discovery_requests)} requests from {disc_gt_file}")
    print(f"    PCAP: {discovery_pcap}")

    # 3. Initialize LLMClient
    print("[+] Initializing LLMClient (Ollama qwen2.5:3b)...")
    llm = LLMClient()

    results_by_mode = {}

    for mode_str in args.modes:
        mode = RefinementMode(mode_str)
        print(f"\n==================================================")
        print(f"[+] Running Step 6.12 Condition {mode.value}...")
        print(f"==================================================")

        mode_dir = exp_dir / mode.value
        mode_dir.mkdir(parents=True, exist_ok=True)

        history_tracker = CandidateHistoryTracker(root_dir=str(mode_dir))
        policy = AcceptancePolicy(
            max_fpr=0.05,
            max_regression_rate=0.05,
            min_true_positives=1,
            suricata_bin=args.suricata,
            suricata_config=args.suricata_config,
            target_family="sql_injection",
            min_target_precision=0.50,
        )

        engine = RefinementEngine(
            llm=llm,
            rag=None,
            suricata=args.suricata,
            suricata_config=args.suricata_config,
            acceptance_policy=policy,
            history_tracker=history_tracker,
            target_family="sql_injection",
        )

        max_iter = 0 if mode == RefinementMode.E0_ZERO_SHOT else args.max_iterations

        res = engine.run_refinement(
            seed_request=seed_req,
            discovery_requests=discovery_requests,
            discovery_pcap=discovery_pcap,
            acceptance_requests=None,
            acceptance_pcap=None,
            mode=mode,
            max_iterations=max_iter,
        )

        # Re-compute rigorous stratified metrics for all candidates in this mode
        history = res.get("history", [])
        annotated_history = []
        gt_map = {r["request_id"]: r for r in discovery_requests}

        for cand in history:
            cand_dict = cand if isinstance(cand, dict) else cand.to_dict()
            disc_metrics = cand_dict.get("discovery_metrics") or cand_dict.get("metrics") or {}
            decisions = disc_metrics.get("decisions", [])
            annotated_decs = []
            for d in decisions:
                r_gt = gt_map.get(d["request_id"], {})
                d_copy = dict(d)
                d_copy["attack_family"] = r_gt.get("attack_family")
                annotated_decs.append(d_copy)

            strat = compute_stratified_metrics(
                annotated_decs,
                target_family="sql_injection",
                candidate_id=cand_dict.get("candidate_id"),
                evaluation_partition="discovery",
            )
            cand_dict["stratified_discovery_metrics"] = strat
            annotated_history.append(cand_dict)

        res["history"] = annotated_history
        results_by_mode[mode.value] = res

        print(f"[+] Condition {mode.value} finished with status: {res.get('status')}")
        print(f"    Candidates evaluated: {len(annotated_history)}")
        acc = res.get("accepted_rule")
        if acc:
            print(f"    ACCEPTED INCUMBENT: {acc.get('candidate_id')} (v{acc.get('candidate_version')})")
            print(f"    Rule text: {acc.get('rule_text')}")
        else:
            print(f"    No accepted incumbent established.")

    summary_file = exp_dir / "step6_12_pilot_summary.json"
    summary_file.write_text(json.dumps(results_by_mode, indent=2), encoding="utf-8")
    print(f"\n[+] Step 6.12 pilot execution completed. Summary saved to {summary_file}")


if __name__ == "__main__":
    main()

