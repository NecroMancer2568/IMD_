#!/usr/bin/env python3
"""
CLI script to prepare research datasets under data/processed/research_v1/
"""

import argparse
import json
import sys
from pathlib import Path

# Add src to python path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
from ids_agent.dataset import prepare_research_dataset


def main():
    parser = argparse.ArgumentParser(description="Prepare CSIC-2010 research dataset partitions and manifests.")
    parser.add_argument("--csic-dir", default="data/csic2010", help="Directory containing raw CSIC files.")
    parser.add_argument("--output-root", default="data/processed/research_v1", help="Destination root directory.")
    parser.add_argument("--seed", type=int, default=42, help="Deterministic random seed.")
    args = parser.parse_args()

    print(f"[+] Preparing research dataset from {args.csic_dir} -> {args.output_root} (seed={args.seed})...")
    res = prepare_research_dataset(
        csic_dir=args.csic_dir,
        output_root=args.output_root,
        random_seed=args.seed,
    )

    stats = res["statistics"]
    print()
    print("=" * 70)
    print("DATASET PREPARATION COMPLETED SUCCESSFULLY")
    print("=" * 70)
    print(f"Total requests processed : {stats['total_requests']}")
    print(f"  Attack Seeds           : {stats['attack_seed_count']} ({stats['attack_seed_groups']} groups)")
    print(f"  Attack Feedback        : {stats['attack_feedback_count']} ({stats['attack_feedback_groups']} groups)")
    print(f"  Attack Holdout (Locked): {stats['attack_holdout_count']} ({stats['attack_holdout_groups']} groups)")
    print(f"  Benign Development     : {stats['benign_dev_count']}")
    print(f"  Benign Holdout (Locked): {stats['benign_holdout_count']}")
    print("=" * 70)
    print(f"Artifacts generated in: {args.output_root}")


if __name__ == "__main__":
    main()
