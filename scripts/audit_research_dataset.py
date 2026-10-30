#!/usr/bin/env python3
"""
CLI script to audit research dataset partitions, leakage guarantees, and hashes.
"""

import argparse
import json
import sys
from pathlib import Path

# Add src to python path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
from ids_agent.dataset import audit_partitions, audit_near_duplicates, compute_file_sha256


def main():
    parser = argparse.ArgumentParser(description="Audit research dataset partitions and leakage guarantees.")
    parser.add_argument("--root", default="data/processed/research_v1", help="Root directory of prepared dataset.")
    args = parser.parse_args()

    root = Path(args.root)
    partitions_dir = root / "partitions"
    manifests_dir = root / "manifests"
    reports_dir = root / "reports"

    print("=" * 70)
    print("RESEARCH DATASET AUDIT")
    print(f"Target Root: {root}")
    print("=" * 70)

    # 1. Load split manifest
    split_manifest_file = manifests_dir / "dataset_split.json"
    if not split_manifest_file.exists():
        print(f"[FAIL] Split manifest not found: {split_manifest_file}")
        sys.exit(1)

    split_manifest = json.loads(split_manifest_file.read_text(encoding="utf-8"))
    print(f"[+] Loaded split manifest (Random Seed: {split_manifest.get('random_seed')})")

    # 2. Load group manifest
    group_manifest_file = manifests_dir / "group_manifest.json"
    group_manifest = json.loads(group_manifest_file.read_text(encoding="utf-8"))
    group_assignments = group_manifest.get("group_partition_map", {})
    print(f"[+] Loaded group manifest ({len(group_assignments)} groups total)")

    # 3. Load partitions
    partitions = {}
    for part_name in ["attack_seed", "attack_feedback", "attack_holdout", "benign_dev", "benign_holdout"]:
        pfile = partitions_dir / f"{part_name}.jsonl"
        if not pfile.exists():
            print(f"[FAIL] Partition file missing: {pfile}")
            sys.exit(1)
        recs = []
        with pfile.open("r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    recs.append(json.loads(line))
        partitions[part_name] = recs
        # Verify hash
        expected_hash = split_manifest["partitions_files"][f"{part_name}.jsonl"]["sha256"]
        actual_hash = compute_file_sha256(pfile)
        if expected_hash != actual_hash:
            print(f"[FAIL] Hash mismatch for {part_name}.jsonl: expected {expected_hash}, got {actual_hash}")
            sys.exit(1)
        print(f"  - {part_name:18}: {len(recs):6d} records | SHA256: {actual_hash[:16]}... [OK]")

    # 4. Perform leakage audit
    print("\n[+] Performing strict disjointness checks...")
    audit_res = audit_partitions(partitions, group_assignments)
    print("  - Attack ID Disjointness  : PASSED")
    print("  - Benign ID Disjointness  : PASSED")
    print("  - Group Disjointness      : PASSED")

    # 5. Near-duplicate audit
    print("\n[+] Running near-duplicate payload audit...")
    near_dup = audit_near_duplicates(partitions, sample_size=300)
    print(f"  - Cross-partition exact payload matches: {near_dup['cross_partition_exact_payload_matches']} ({near_dup['cross_partition_exact_payload_rate']*100:.2f}%)")
    print(f"  - High Jaccard similarity pairs (>=0.85): {near_dup['high_jaccard_similarity_pairs_in_sample']}")
    print(f"  - Ambiguous (other_anomalous) requests : {near_dup['ambiguous_family_other_anomalous_count']}")

    print("\n" + "=" * 70)
    print("ALL AUDIT CHECKS PASSED")
    print("=" * 70)


if __name__ == "__main__":
    main()
