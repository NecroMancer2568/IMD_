#!/usr/bin/env python3
"""
CLI tool: Run closed-loop counterexample-guided rule refinement for a seed attack request.
Supports experimental modes E0 through E5.
"""

import argparse
import json
import sys
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SURICATA_CONFIG = str(REPO_ROOT / "test_suricata_eve.yaml")

sys.path.insert(0, str(REPO_ROOT / "src"))

from ids_agent.acceptance import AcceptancePolicy
from ids_agent.llm import LLMClient
from ids_agent.rag import HybridRAG
from ids_agent.refinement import CandidateHistoryTracker, RefinementEngine, RefinementMode
from ids_agent.replay import replay


def main():
    parser = argparse.ArgumentParser(description="Run closed-loop IDS rule refinement.")
    parser.add_argument("--mode", default="E5", choices=["E0", "E1", "E2", "E3", "E4", "E5"], help="Experiment mode.")
    parser.add_argument("--seed-index", type=int, default=0, help="Index of seed request in attack_seed partition.")
    parser.add_argument("--max-iterations", type=int, default=3, help="Maximum refinement iterations.")
    parser.add_argument("--config", default="config/refinement_experiment.yaml", help="Configuration YAML.")
    parser.add_argument("--output-dir", default="results/research_v1/refinement", help="Output directory.")
    parser.add_argument("--suricata", default="suricata", help="Path to suricata binary.")
    parser.add_argument("--suricata-config", default=DEFAULT_SURICATA_CONFIG, help="Path to Suricata YAML configuration file.")
    args = parser.parse_args()

    config_path = Path(args.suricata_config) if args.suricata_config else None
    if config_path and not config_path.exists():
        print(f"[-] Error: Suricata configuration file not found: {args.suricata_config}", file=sys.stderr)
        sys.exit(1)

    print(f"[+] Using Suricata configuration: {args.suricata_config}")

    # Load configuration
    cfg_path = Path(args.config)
    cfg = yaml.safe_load(cfg_path.read_text(encoding="utf-8")) if cfg_path.exists() else {}

    eval_cfg = cfg.get("evaluation", {})
    acc_cfg = cfg.get("acceptance", {})
    ce_cfg = cfg.get("counterexamples", {})

    disc_part = Path(eval_cfg.get("development_feedback_partition", "data/processed/research_v1/partitions/attack_feedback_discovery.jsonl"))
    acc_part = Path(eval_cfg.get("development_acceptance_partition", "data/processed/research_v1/partitions/attack_feedback_acceptance.jsonl"))
    benign_disc = Path(eval_cfg.get("benign_feedback_partition", "data/processed/research_v1/partitions/benign_dev_discovery.jsonl"))
    benign_acc = Path(eval_cfg.get("benign_acceptance_partition", "data/processed/research_v1/partitions/benign_dev_acceptance.jsonl"))
    seed_part = Path("data/processed/research_v1/partitions/attack_seed.jsonl")

    # Load seed request
    seeds = []
    with seed_part.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                seeds.append(json.loads(line))

    if args.seed_index >= len(seeds):
        print(f"[-] Error: Seed index {args.seed_index} out of range (max {len(seeds)-1}).", file=sys.stderr)
        sys.exit(1)

    seed_req = seeds[args.seed_index]
    print(f"[+] Selected attack seed #{args.seed_index}: {seed_req.get('method')} {seed_req.get('path')} (Group: {seed_req.get('group_id')})")

    # Load discovery traffic subset (e.g. 50 attack + 50 benign)
    discovery_reqs = []
    with disc_part.open("r", encoding="utf-8") as f:
        for i, line in enumerate(f):
            if i >= 50:
                break
            discovery_reqs.append(json.loads(line))

    with benign_disc.open("r", encoding="utf-8") as f:
        for i, line in enumerate(f):
            if i >= 50:
                break
            discovery_reqs.append(json.loads(line))

    # Load acceptance traffic subset (e.g. 50 attack + 50 benign)
    acceptance_reqs = []
    with acc_part.open("r", encoding="utf-8") as f:
        for i, line in enumerate(f):
            if i >= 50:
                break
            acceptance_reqs.append(json.loads(line))

    with benign_acc.open("r", encoding="utf-8") as f:
        for i, line in enumerate(f):
            if i >= 50:
                break
            acceptance_reqs.append(json.loads(line))

    # Synthesize PCAPs
    out_dir = Path(args.output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    disc_pcap = out_dir / "traffic_discovery.pcap"
    disc_gt = out_dir / "traffic_discovery_gt.json"
    acc_pcap = out_dir / "traffic_acceptance.pcap"
    acc_gt = out_dir / "traffic_acceptance_gt.json"

    print(f"[+] Synthesizing discovery PCAP ({len(discovery_reqs)} requests)...")
    disc_gt_records = replay(discovery_reqs, disc_pcap, disc_gt)

    print(f"[+] Synthesizing acceptance PCAP ({len(acceptance_reqs)} requests)...")
    acc_gt_records = replay(acceptance_reqs, acc_pcap, acc_gt)

    # Initialize RAG and LLM
    rag = None
    if Path("data/rules/suricata.rules").exists():
        try:
            rag = HybridRAG()
            rag.load()
        except Exception as e:
            print(f"[!] Warning: RAG initialization skipped: {e}")

    llm = LLMClient()
    policy = AcceptancePolicy(
        max_fpr=acc_cfg.get("max_fpr", 0.05),
        max_regression_rate=acc_cfg.get("max_regression_rate", 0.05),
        min_detection_improvement=acc_cfg.get("min_detection_improvement", 0.0),
        suricata_bin=args.suricata,
        suricata_config=args.suricata_config,
    )
    history_tracker = CandidateHistoryTracker(root_dir=args.output_dir)

    engine = RefinementEngine(
        llm=llm,
        rag=rag,
        suricata=args.suricata,
        suricata_config=args.suricata_config,
        acceptance_policy=policy,
        history_tracker=history_tracker,
        max_attack_examples=ce_cfg.get("max_attack_examples", 5),
        max_benign_examples=ce_cfg.get("max_benign_examples", 5),
        max_anchors=ce_cfg.get("max_successful_anchors", 3),
        max_prompt_tokens=ce_cfg.get("max_prompt_tokens", 4000),
    )

    mode = RefinementMode(args.mode)
    print(f"[+] Starting refinement in mode {mode.value} (max {args.max_iterations} iterations)...")
    result = engine.run_refinement(
        seed_request=seed_req,
        discovery_requests=disc_gt_records,
        discovery_pcap=str(disc_pcap),
        acceptance_requests=acc_gt_records,
        acceptance_pcap=str(acc_pcap),
        mode=mode,
        max_iterations=args.max_iterations,
    )

    acc_rule = result.get("accepted_rule")
    print()
    print("=" * 60)
    print(f"REFINEMENT EXPERIMENT COMPLETED ({args.mode})")
    print("=" * 60)
    if acc_rule:
        print(f"Accepted Rule Version : v{acc_rule['candidate_version']}")
        print(f"Candidate SID         : {acc_rule['sid']}")
        print(f"Rule Text             : {acc_rule['rule_text']}")
        metrics = acc_rule.get("metrics", {})
        print(f"Acceptance Metrics    : Recall={metrics.get('recall', 0.0):.4f}, "
              f"FPR={metrics.get('fpr', 0.0):.4f}, F1={metrics.get('f1', 0.0):.4f}")
    else:
        print("[-] No candidate rule was accepted.")
    print(f"Iterations Completed  : {result.get('iterations_completed')}")
    print(f"Candidates Tracked    : {len(result.get('history', []))}")
    print("=" * 60)


if __name__ == "__main__":
    main()
