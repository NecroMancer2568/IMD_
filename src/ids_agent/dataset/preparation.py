"""
Research dataset preparation pipeline orchestrator.
"""

from pathlib import Path
from ..csic import parse_blocks, parse_request
from .manifests import compute_file_sha256, generate_manifests
from .partitioning import partition_dataset
from .leakage_audit import audit_partitions, audit_near_duplicates


def load_source_dataset(filepath, source_file, label, start_id=0):
    blocks = parse_blocks(filepath)
    records = []
    current_id = start_id
    for b in blocks:
        r = parse_request(b)
        if r["method"] == "UNKNOWN":
            continue
        r["dataset_id"] = current_id
        r["source_file"] = source_file
        r["label"] = label
        records.append(r)
        current_id += 1
    return records, current_id


def prepare_research_dataset(
    csic_dir="data/csic2010",
    output_root="data/processed/research_v1",
    random_seed=42,
    seed_ratio=0.60,
    feedback_ratio=0.20,
    holdout_ratio=0.20,
):
    """
    Run complete dataset preparation pipeline:
    1. Verify and hash source CSIC files.
    2. Parse and assign continuous global IDs.
    3. Perform group-wise stratified partitioning.
    4. Run leakage assertions and near-duplicate audit.
    5. Export JSONL partitions, manifests, and reports.
    """
    csic_path = Path(csic_dir)
    train_normal_p = csic_path / "normalTrafficTraining.txt"
    test_normal_p = csic_path / "normalTrafficTest.txt"
    test_anomalous_p = csic_path / "anomalousTrafficTest.txt"

    if not (train_normal_p.exists() and test_normal_p.exists() and test_anomalous_p.exists()):
        raise FileNotFoundError(f"One or more CSIC-2010 source files missing in {csic_dir}")

    source_hashes = {
        "normalTrafficTraining.txt": {
            "size": train_normal_p.stat().st_size,
            "sha256": compute_file_sha256(train_normal_p),
        },
        "normalTrafficTest.txt": {
            "size": test_normal_p.stat().st_size,
            "sha256": compute_file_sha256(test_normal_p),
        },
        "anomalousTrafficTest.txt": {
            "size": test_anomalous_p.stat().st_size,
            "sha256": compute_file_sha256(test_anomalous_p),
        },
    }

    # Load records
    all_requests = []
    reqs, next_id = load_source_dataset(train_normal_p, "normalTrafficTraining.txt", "benign", 0)
    all_requests.extend(reqs)
    reqs, next_id = load_source_dataset(test_normal_p, "normalTrafficTest.txt", "benign", next_id)
    all_requests.extend(reqs)
    reqs, next_id = load_source_dataset(test_anomalous_p, "anomalousTrafficTest.txt", "malicious", next_id)
    all_requests.extend(reqs)

    # Partition dataset
    partitions, group_assignments, stats = partition_dataset(
        all_requests,
        random_seed=random_seed,
        seed_ratio=seed_ratio,
        feedback_ratio=feedback_ratio,
        holdout_ratio=holdout_ratio,
    )

    # Run leakage and near-duplicate audit
    audit_results = audit_partitions(partitions, group_assignments)
    near_dup_results = audit_near_duplicates(partitions)

    # Generate manifests and reports
    manifest_dirs = generate_manifests(
        partitions,
        group_assignments,
        source_hashes,
        audit_results,
        near_dup_results,
        output_root,
        random_seed=random_seed,
    )

    return {
        "statistics": stats,
        "source_hashes": source_hashes,
        "audit_results": audit_results,
        "near_dup_results": near_dup_results,
        "output_dirs": manifest_dirs,
    }
