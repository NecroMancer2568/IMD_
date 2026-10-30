#!/usr/bin/env python3
"""
CLI tool: Run comparative experiments across E0 - E5 refinement configurations.
Generates comprehensive comparative performance and cost reports.
"""

import argparse
import json
import sys
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from ids_agent.acceptance import AcceptancePolicy
from ids_agent.llm import LLMClient
from ids_agent.rag import HybridRAG
from ids_agent.refinement import CandidateHistoryTracker, RefinementEngine, RefinementMode
from ids_agent.replay import replay


class MockLLMClient:
    """Deterministic mock LLM client for testing and simulation."""
    def __init__(self):
        self.call_count = 0

    def chat(self, system, prompt):
        self.call_count += 1
        # Extract sid from prompt if possible
        import re
        m = re.search(r"sid:(\d+);", prompt)
        sid = m.group(1) if m else "9900001"
        return f'alert http 127.0.0.1 any -> 127.0.0.1 8080 (msg:"Refined Detection Rule"; http.uri; content:"/tienda1/"; sid:{sid}; rev:1;)'

    def extract_rule(self, text):
        return text.strip()


def main():
    parser = argparse.ArgumentParser(description="Run comparative experiments across E0 - E5.")
    parser.add_argument("--modes", nargs="+", default=["E0", "E1", "E2", "E3", "E4", "E5"], help="List of modes to run.")
    parser.add_argument("--seeds-limit", type=int, default=3, help="Number of seed requests to test.")
    parser.add_argument("--max-iterations", type=int, default=2, help="Max iterations per seed.")
    parser.add_argument("--config", default="config/refinement_experiment.yaml", help="Configuration YAML.")
    parser.add_argument("--output-report", default="results/research_v1/reports/refinement_comparison.json", help="Path to output JSON.")
    parser.add_argument("--mock-llm", action="store_true", help="Use deterministic mock LLM for local integration test.")
    parser.add_argument("--suricata", default="suricata", help="Path to suricata binary.")
    args = parser.parse_args()

    cfg_path = Path(args.config)
    cfg = yaml.safe_load(cfg_path.read_text(encoding="utf-8")) if cfg_path.exists() else {}
    acc_cfg = cfg.get("acceptance", {})

    seed_part = Path("data/processed/research_v1/partitions/attack_seed.jsonl")
    disc_part = Path("data/processed/research_v1/partitions/attack_feedback_discovery.jsonl")
    acc_part = Path("data/processed/research_v1/partitions/attack_feedback_acceptance.jsonl")
    benign_disc = Path("data/processed/research_v1/partitions/benign_dev_discovery.jsonl")
    benign_acc = Path("data/processed/research_v1/partitions/benign_dev_acceptance.jsonl")

    # Load seeds from distinct groups
    seeds = []
    seen_groups = set()
    with seed_part.open("r", encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            gid = r.get("group_id")
            if gid not in seen_groups:
                seen_groups.add(gid)
                seeds.append(r)
                if len(seeds) >= args.seeds_limit:
                    break

    print(f"[+] Loaded {len(seeds)} attack seeds from distinct template groups.")

    # Prepare discovery and acceptance sample traffic
    discovery_reqs = []
    with disc_part.open("r", encoding="utf-8") as f:
        for i, line in enumerate(f):
            if i >= 30:
                break
            discovery_reqs.append(json.loads(line))
    with benign_disc.open("r", encoding="utf-8") as f:
        for i, line in enumerate(f):
            if i >= 30:
                break
            discovery_reqs.append(json.loads(line))

    acceptance_reqs = []
    with acc_part.open("r", encoding="utf-8") as f:
        for i, line in enumerate(f):
            if i >= 30:
                break
            acceptance_reqs.append(json.loads(line))
    with benign_acc.open("r", encoding="utf-8") as f:
        for i, line in enumerate(f):
            if i >= 30:
                break
            acceptance_reqs.append(json.loads(line))

    # Replay PCAPs
    exp_dir = Path("results/research_v1/experiments")
    exp_dir.mkdir(parents=True, exist_ok=True)
    disc_pcap = exp_dir / "experiment_discovery.pcap"
    disc_gt = exp_dir / "experiment_discovery_gt.json"
    acc_pcap = exp_dir / "experiment_acceptance.pcap"
    acc_gt = exp_dir / "experiment_acceptance_gt.json"

    print("[+] Synthesizing experiment discovery PCAP...")
    disc_gt_records = replay(discovery_reqs, disc_pcap, disc_gt)
    print("[+] Synthesizing experiment acceptance PCAP...")
    acc_gt_records = replay(acceptance_reqs, acc_pcap, acc_gt)

    llm = MockLLMClient() if args.mock_llm else LLMClient()
    rag = None
    if Path("data/rules/suricata.rules").exists():
        try:
            rag = HybridRAG()
            rag.load()
        except Exception:
            pass

    results_by_mode = {}

    for mode_str in args.modes:
        mode = RefinementMode(mode_str)
        print(f"\n[+] Running Experiment Condition {mode.value}...")
        mode_dir = exp_dir / mode.value
        mode_dir.mkdir(parents=True, exist_ok=True)

        history_tracker = CandidateHistoryTracker(root_dir=str(mode_dir))
        policy = AcceptancePolicy(
            max_fpr=acc_cfg.get("max_fpr", 0.05),
            max_regression_rate=acc_cfg.get("max_regression_rate", 0.05),
            suricata_bin=args.suricata,
        )

        engine = RefinementEngine(
            llm=llm,
            rag=rag,
            suricata=args.suricata,
            acceptance_policy=policy,
            history_tracker=history_tracker,
        )

        seed_results = []
        for s_idx, seed_req in enumerate(seeds):
            print(f"  * Seed #{s_idx + 1}/{len(seeds)} (Group: {seed_req.get('group_id')})...")
            res = engine.run_refinement(
                seed_request=seed_req,
                discovery_requests=disc_gt_records,
                discovery_pcap=str(disc_pcap),
                acceptance_requests=acc_gt_records,
                acceptance_pcap=str(acc_pcap),
                mode=mode,
                max_iterations=args.max_iterations,
            )
            seed_results.append(res)

        # Aggregate metrics across seeds
        total_accepted = 0
        total_candidates = 0
        recalls = []
        fprs = []
        f1s = []

        for sr in seed_results:
            acc = sr.get("accepted_rule")
            if acc:
                total_accepted += 1
                m = acc.get("metrics", {})
                recalls.append(m.get("recall", 0.0))
                fprs.append(m.get("fpr", 0.0))
                f1s.append(m.get("f1", 0.0))
            total_candidates += len(sr.get("history", []))

        avg_recall = sum(recalls) / len(recalls) if recalls else 0.0
        avg_fpr = sum(fprs) / len(fprs) if fprs else 0.0
        avg_f1 = sum(f1s) / len(f1s) if f1s else 0.0

        results_by_mode[mode.value] = {
            "mode": mode.value,
            "seeds_tested": len(seeds),
            "total_candidates_generated": total_candidates,
            "rules_accepted": total_accepted,
            "mean_recall": float(avg_recall),
            "mean_fpr": float(avg_fpr),
            "mean_f1": float(avg_f1),
            "seed_results": seed_results,
        }

    # Save comparative report
    out_rep = Path(args.output_report)
    out_rep.parent.mkdir(parents=True, exist_ok=True)
    with out_rep.open("w", encoding="utf-8") as f:
        json.dump(results_by_mode, f, indent=2)

    print()
    print("=" * 70)
    print("COMPARATIVE REFINEMENT EXPERIMENTS SUMMARY")
    print("=" * 70)
    print(f"{'Mode':<8} | {'Seeds':<6} | {'Candidates':<11} | {'Accepted':<9} | {'Recall':<8} | {'FPR':<8} | {'F1':<8}")
    print("-" * 70)
    for m_val, m_res in results_by_mode.items():
        print(f"{m_val:<8} | {m_res['seeds_tested']:<6} | {m_res['total_candidates_generated']:<11} | "
              f"{m_res['rules_accepted']:<9} | {m_res['mean_recall']:<8.4f} | {m_res['mean_fpr']:<8.4f} | {m_res['mean_f1']:<8.4f}")
    print("=" * 70)
    print(f"Report saved to: {args.output_report}")


if __name__ == "__main__":
    main()
