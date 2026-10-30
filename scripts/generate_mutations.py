#!/usr/bin/env python3
"""
CLI script to generate attack mutations and benign near-misses.
"""

import argparse
import json
import sys
from pathlib import Path

# Add src to python path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
from ids_agent.mutation import MutationEngine, OperatorSplit


def load_jsonl(path, limit=None):
    recs = []
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                recs.append(json.loads(line))
                if limit and len(recs) >= limit:
                    break
    return recs


def write_jsonl(records, path):
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("w", encoding="utf-8") as f:
        for r in records:
            f.write(json.dumps(r.to_dict(), ensure_ascii=False) + "\n")
    return p.stat().st_size


def main():
    parser = argparse.ArgumentParser(description="Generate rule-conditioned or independent mutations.")
    parser.add_argument("--root", default="data/processed/research_v1", help="Dataset root directory.")
    parser.add_argument("--rule", default=None, help="Candidate Suricata rule for rule-conditioning.")
    parser.add_argument("--limit-parents", type=int, default=100, help="Max parent requests to process per category.")
    parser.add_argument("--max-per-parent", type=int, default=5, help="Max mutations per parent request.")
    parser.add_argument("--seed", type=int, default=42, help="Deterministic random seed.")
    args = parser.parse_args()

    root = Path(args.root)
    partitions_dir = root / "partitions"
    mutations_dir = root / "mutations"
    reports_dir = root / "reports"

    mutations_dir.mkdir(parents=True, exist_ok=True)
    reports_dir.mkdir(parents=True, exist_ok=True)

    engine = MutationEngine(random_seed=args.seed)

    print("=" * 70)
    print("MUTATION ENGINE GENERATION")
    print(f"Random Seed     : {args.seed}")
    print(f"Limit Parents   : {args.limit_parents}")
    print(f"Rule Conditioned: {'YES: ' + args.rule if args.rule else 'NO (Rule-Independent)'}")
    print("=" * 70)

    # 1. Attack Dev Mutations (Development Operators on Attack Seeds)
    seeds_file = partitions_dir / "attack_seed.jsonl"
    if not seeds_file.exists():
        seeds_file = partitions_dir / "attack_seeds.jsonl"
    if seeds_file.exists():
        seeds = load_jsonl(seeds_file, limit=args.limit_parents)
        print(f"[+] Loaded {len(seeds)} attack seed parent requests...")
        attack_muts_dev, summary_dev = engine.generate_attack_mutations(
            seeds,
            max_mutations_per_parent=args.max_per_parent,
            operator_split=OperatorSplit.DEVELOPMENT,
            candidate_rule=args.rule,
            max_composition_depth=2,
        )
        out_attack_dev = mutations_dir / "attack_mutations_dev.jsonl"
        sz_dev = write_jsonl(attack_muts_dev, out_attack_dev)
        print(f"  - Generated {len(attack_muts_dev)} unique attack dev mutations ({sz_dev} bytes)")
    else:
        attack_muts_dev, summary_dev = [], {}

    # 2. Benign Near-Misses (on Benign Dev)
    benign_dev_file = partitions_dir / "benign_dev.jsonl"
    if benign_dev_file.exists():
        benign_dev = load_jsonl(benign_dev_file, limit=args.limit_parents)
        print(f"[+] Loaded {len(benign_dev)} benign dev parent requests...")
        nearmisses, summary_nearmiss = engine.generate_benign_nearmisses(
            benign_dev,
            max_nearmisses_per_parent=3,
            candidate_rule=args.rule,
        )
        out_nearmiss = mutations_dir / "benign_nearmisses_dev.jsonl"
        sz_nm = write_jsonl(nearmisses, out_nearmiss)
        print(f"  - Generated {len(nearmisses)} unique benign near-misses ({sz_nm} bytes)")
    else:
        nearmisses, summary_nearmiss = [], {}

    # 3. Locked Holdout Mutations (Unseen Operators on Attack Holdout)
    holdout_file = partitions_dir / "attack_holdout.jsonl"
    if holdout_file.exists():
        holdouts = load_jsonl(holdout_file, limit=args.limit_parents)
        print(f"[+] Loaded {len(holdouts)} attack holdout parent requests (LOCKED)...")
        holdout_muts, summary_holdout = engine.generate_attack_mutations(
            holdouts,
            max_mutations_per_parent=args.max_per_parent,
            operator_split=OperatorSplit.LOCKED_HOLDOUT,
            candidate_rule=args.rule,
            max_composition_depth=1,
        )
        out_holdout = mutations_dir / "locked_mutation_holdout.jsonl"
        sz_ho = write_jsonl(holdout_muts, out_holdout)
        print(f"  - Generated {len(holdout_muts)} locked holdout mutations ({sz_ho} bytes)")
    else:
        holdout_muts, summary_holdout = [], {}

    # Write mutation statistics report
    full_report = {
        "random_seed": args.seed,
        "rule_conditioned": bool(args.rule),
        "candidate_rule": args.rule,
        "attack_dev_summary": summary_dev,
        "benign_nearmiss_summary": summary_nearmiss,
        "locked_holdout_summary": summary_holdout,
        "total_mutations_generated": len(attack_muts_dev) + len(nearmisses) + len(holdout_muts),
    }
    report_file = reports_dir / "mutation_statistics.json"
    report_file.write_text(json.dumps(full_report, indent=2), encoding="utf-8")
    print(f"[+] Wrote mutation report to: {report_file}")
    print("=" * 70)


if __name__ == "__main__":
    main()
