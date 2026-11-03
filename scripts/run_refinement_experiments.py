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

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SURICATA_CONFIG = str(REPO_ROOT / "test_suricata_eve.yaml")

sys.path.insert(0, str(REPO_ROOT / "src"))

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
    parser.add_argument("--seed-id", default=None, help="Specific attack seed dataset_id to test (e.g. attack_seed_72001 or attack_seed_72065).")
    parser.add_argument("--seeds-limit", type=int, default=3, help="Number of seed requests to test if --seed-id not set.")
    parser.add_argument("--max-iterations", type=int, default=2, help="Max iterations per seed.")
    parser.add_argument("--config", default="config/refinement_experiment.yaml", help="Configuration YAML.")
    parser.add_argument("--output-report", default="results/research_v1/reports/refinement_comparison.json", help="Path to output JSON.")
    parser.add_argument("--output-dir", default="results/research_v1/experiments", help="Base directory for experiment outputs.")
    parser.add_argument("--mock-llm", action="store_true", help="Use deterministic mock LLM for local integration test.")
    parser.add_argument("--suricata", default="suricata", help="Path to suricata binary.")
    parser.add_argument("--suricata-config", default=DEFAULT_SURICATA_CONFIG, help="Path to Suricata YAML configuration file.")
    args = parser.parse_args()

    config_path = Path(args.suricata_config) if args.suricata_config else None
    if config_path and not config_path.exists():
        print(f"[-] Error: Suricata configuration file not found: {args.suricata_config}", file=sys.stderr)
        sys.exit(1)

    print(f"[+] Using Suricata configuration: {args.suricata_config}")

    cfg_path = Path(args.config)
    cfg = yaml.safe_load(cfg_path.read_text(encoding="utf-8")) if cfg_path.exists() else {}
    acc_cfg = cfg.get("acceptance", {})

    seed_part = Path("data/processed/research_v1/partitions/attack_seed.jsonl")
    disc_part = Path("data/processed/research_v1/partitions/attack_feedback_discovery.jsonl")
    acc_part = Path("data/processed/research_v1/partitions/attack_feedback_acceptance.jsonl")
    benign_disc = Path("data/processed/research_v1/partitions/benign_dev_discovery.jsonl")
    benign_acc = Path("data/processed/research_v1/partitions/benign_dev_acceptance.jsonl")

    # Load seeds from distinct groups or specific seed_id
    seeds = []
    seen_groups = set()
    with seed_part.open("r", encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            if args.seed_id:
                if r.get("dataset_id") == args.seed_id:
                    seeds.append(r)
                    break
            else:
                gid = r.get("group_id")
                if gid not in seen_groups:
                    seen_groups.add(gid)
                    seeds.append(r)
                    if len(seeds) >= args.seeds_limit:
                        break

    if not seeds:
        print(f"[-] Error: No seeds matched criteria (seed_id={args.seed_id})", file=sys.stderr)
        sys.exit(1)

    print(f"[+] Loaded {len(seeds)} attack seed(s): {[s.get('dataset_id') for s in seeds]}")

    # Prepare discovery and acceptance sample traffic
    # Step 6.8: Ensure discovery requests are selected from the pure SQLi group (f9ca5b682a2fe9a3)
    # and acceptance/validation requests from pure cross-endpoint SQLi group (f7a5a6e57b15fd31)
    discovery_reqs = []
    with disc_part.open("r", encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            if r.get("group_id") == "f9ca5b682a2fe9a3":
                discovery_reqs.append(r)
                if len(discovery_reqs) >= 30:
                    break
    # If not enough from f9ca, take remaining from discovery partition
    if len(discovery_reqs) < 30:
        with disc_part.open("r", encoding="utf-8") as f:
            for line in f:
                r = json.loads(line)
                if r not in discovery_reqs:
                    discovery_reqs.append(r)
                if len(discovery_reqs) >= 30:
                    break

    with benign_disc.open("r", encoding="utf-8") as f:
        for i, line in enumerate(f):
            if i >= 30:
                break
            discovery_reqs.append(json.loads(line))

    acceptance_reqs = []
    with acc_part.open("r", encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            if r.get("group_id") == "f7a5a6e57b15fd31":
                acceptance_reqs.append(r)
                if len(acceptance_reqs) >= 30:
                    break
    if len(acceptance_reqs) < 30:
        with acc_part.open("r", encoding="utf-8") as f:
            for line in f:
                r = json.loads(line)
                if r not in acceptance_reqs:
                    acceptance_reqs.append(r)
                if len(acceptance_reqs) >= 30:
                    break

    with benign_acc.open("r", encoding="utf-8") as f:
        for i, line in enumerate(f):
            if i >= 30:
                break
            acceptance_reqs.append(json.loads(line))

    # Replay PCAPs
    exp_dir = Path(args.output_dir)
    exp_dir.mkdir(parents=True, exist_ok=True)
    disc_pcap = exp_dir / "experiment_discovery.pcap"
    disc_gt = exp_dir / "experiment_discovery_gt.json"
    acc_pcap = exp_dir / "experiment_acceptance.pcap"
    acc_gt = exp_dir / "experiment_acceptance_gt.json"

    print("[+] Synthesizing Step 6.8 discovery PCAP...")
    disc_gt_records = replay(discovery_reqs, disc_pcap, disc_gt)

    print("[+] Synthesizing Step 6.8 generalization-validation PCAP...")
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
            suricata_config=args.suricata_config,
        )

        engine = RefinementEngine(
            llm=llm,
            rag=rag,
            suricata=args.suricata,
            suricata_config=args.suricata_config,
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

        # Aggregate metrics across candidates and seeds
        total_accepted = 0
        total_candidates = 0
        evaluated_candidates = 0
        lint_rejected_candidates = 0
        syntax_rejected_candidates = 0
        policy_rejected_candidates = 0
        initial_generation_attempts = 0
        initial_syntax_correction_attempts = 0
        bootstrap_refinement_attempts = 0
        normal_refinement_attempts = 0
        bootstrap_iterations_completed = 0
        incumbent_established = False
        budget_exhausted = False

        recalls = []
        fprs = []
        f1s = []

        for sr in seed_results:
            acc = sr.get("accepted_rule")
            if acc:
                total_accepted += 1
                incumbent_established = True
            if sr.get("status") == "no_valid_incumbent" and mode != RefinementMode.E0_ZERO_SHOT:
                budget_exhausted = True
            elif mode == RefinementMode.E0_ZERO_SHOT:
                budget_exhausted = None
            history = sr.get("history", [])
            total_candidates += len(history)

            for cand in history:
                cand_dict = cand.to_dict() if hasattr(cand, "to_dict") else (cand if isinstance(cand, dict) else vars(cand))
                eval_st = cand_dict.get("evaluation_status")
                lint_rep = cand_dict.get("lint_report") or {}
                iter_idx = cand_dict.get("iteration", 0)
                retry_att = cand_dict.get("retry_attempt", 0)
                is_boot = cand_dict.get("is_bootstrap", False)

                if iter_idx == 0:
                    if retry_att == 0:
                        initial_generation_attempts += 1
                    else:
                        initial_syntax_correction_attempts += 1
                else:
                    if is_boot:
                        bootstrap_refinement_attempts += 1
                    else:
                        normal_refinement_attempts += 1

                if not lint_rep.get("valid", True) or eval_st == "not_run_lint_blocked":
                    lint_rejected_candidates += 1
                elif eval_st == "syntax_failed" or cand_dict.get("syntax_validation_status") == "failed":
                    syntax_rejected_candidates += 1
                elif eval_st == "completed":
                    evaluated_candidates += 1
                    if not cand_dict.get("accepted", False):
                        policy_rejected_candidates += 1
                    m = cand_dict.get("metrics") or {}
                    if "recall" in m and m.get("recall") is not None:
                        recalls.append(float(m.get("recall", 0.0)))
                        fprs.append(float(m.get("fpr", 0.0)))
                        f1s.append(float(m.get("f1", 0.0)))

            if not incumbent_established:
                bootstrap_iterations_completed = sr.get("iterations_completed", 0)

        # Accurate representation: If 0 candidates were evaluated, mean metrics are None/null
        avg_recall = (sum(recalls) / len(recalls)) if recalls else None
        avg_fpr = (sum(fprs) / len(fprs)) if fprs else None
        avg_f1 = (sum(f1s) / len(f1s)) if f1s else None

        results_by_mode[mode.value] = {
            "mode": mode.value,
            "seeds_tested": len(seeds),
            "total_candidates_generated": total_candidates,
            "initial_generation_attempts": initial_generation_attempts,
            "initial_syntax_correction_attempts": initial_syntax_correction_attempts,
            "bootstrap_refinement_attempts": bootstrap_refinement_attempts,
            "normal_refinement_attempts": normal_refinement_attempts,
            "candidates_evaluated": evaluated_candidates,
            "candidates_lint_rejected": lint_rejected_candidates,
            "candidates_syntax_rejected": syntax_rejected_candidates,
            "candidates_policy_rejected": policy_rejected_candidates,
            "rules_accepted": total_accepted,
            "bootstrap_iterations_completed": bootstrap_iterations_completed,
            "incumbent_established": incumbent_established,
            "budget_exhausted": budget_exhausted,
            "mean_recall": avg_recall,
            "mean_fpr": avg_fpr,
            "mean_f1": avg_f1,
            "seed_results": seed_results,
        }

    # Save comparative report
    out_rep = Path(args.output_report)
    out_rep.parent.mkdir(parents=True, exist_ok=True)
    with out_rep.open("w", encoding="utf-8") as f:
        def serialize_obj(obj):
            if hasattr(obj, 'to_dict'):
                return obj.to_dict()
            if hasattr(obj, '__dict__'):
                return obj.__dict__
            return str(obj)

        json.dump(results_by_mode, f, indent=2, default=serialize_obj)

    print()
    print("=" * 70)
    print("COMPARATIVE REFINEMENT EXPERIMENTS SUMMARY")
    print("=" * 70)
    print(f"{'Mode':<8} | {'Seeds':<6} | {'Generated':<10} | {'Evaluated':<10} | {'Accepted':<9} | {'Recall':<8} | {'FPR':<8} | {'F1':<8}")
    print("-" * 70)
    for m_val, m_res in results_by_mode.items():
        rec_str = f"{m_res['mean_recall']:.4f}" if m_res['mean_recall'] is not None else "N/A"
        fpr_str = f"{m_res['mean_fpr']:.4f}" if m_res['mean_fpr'] is not None else "N/A"
        f1_str = f"{m_res['mean_f1']:.4f}" if m_res['mean_f1'] is not None else "N/A"
        print(f"{m_val:<8} | {m_res['seeds_tested']:<6} | {m_res['total_candidates_generated']:<10} | "
              f"{m_res['candidates_evaluated']:<10} | {m_res['rules_accepted']:<9} | {rec_str:<8} | {fpr_str:<8} | {f1_str:<8}")
    print("=" * 70)
    print(f"Report saved to: {args.output_report}")


if __name__ == "__main__":
    main()
