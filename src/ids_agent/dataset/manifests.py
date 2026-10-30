"""
Manifest and hash generation for research datasets.
"""

import hashlib
import json
from collections import Counter
from pathlib import Path


def compute_file_sha256(filepath):
    p = Path(filepath)
    if not p.exists():
        return None
    return hashlib.sha256(p.read_bytes()).hexdigest()


def generate_manifests(
    partitions,
    group_assignments,
    source_file_hashes,
    audit_results,
    near_dup_results,
    output_root,
    random_seed=42,
):
    """
    Generate all machine-readable manifests and quality reports.
    """
    root = Path(output_root)
    manifests_dir = root / "manifests"
    reports_dir = root / "reports"
    partitions_dir = root / "partitions"

    manifests_dir.mkdir(parents=True, exist_ok=True)
    reports_dir.mkdir(parents=True, exist_ok=True)
    partitions_dir.mkdir(parents=True, exist_ok=True)

    # 1. Write partition JSONLs
    partition_hashes = {}
    for part_name, records in partitions.items():
        out_file = partitions_dir / f"{part_name}.jsonl"
        with out_file.open("w", encoding="utf-8") as f:
            for r in records:
                f.write(json.dumps(r, ensure_ascii=False) + "\n")
        partition_hashes[f"{part_name}.jsonl"] = {
            "path": str(out_file.relative_to(root)),
            "records_count": len(records),
            "size_bytes": out_file.stat().st_size,
            "sha256": compute_file_sha256(out_file),
        }

    # 2. Dataset Split Manifest
    split_manifest = {
        "schema_version": "1.0",
        "description": "Group-wise research dataset partition split for CSIC-2010.",
        "random_seed": random_seed,
        "partitions_summary": {
            part: len(records) for part, records in partitions.items()
        },
        "source_files": source_file_hashes,
        "partitions_files": partition_hashes,
    }
    (manifests_dir / "dataset_split.json").write_text(
        json.dumps(split_manifest, indent=2), encoding="utf-8"
    )

    # 3. Group Manifest
    group_sizes = Counter()
    group_families = {}
    for records in partitions.values():
        for r in records:
            gid = r.get("group_id")
            if gid:
                group_sizes[gid] += 1
                group_families[gid] = r.get("inferred_family")

    group_manifest = {
        "schema_version": "1.0",
        "total_groups": len(group_assignments),
        "group_partition_map": group_assignments,
        "group_details": {
            gid: {
                "partition": part,
                "size": group_sizes[gid],
                "inferred_family": group_families.get(gid, "unknown"),
            }
            for gid, part in group_assignments.items()
        },
    }
    (manifests_dir / "group_manifest.json").write_text(
        json.dumps(group_manifest, indent=2), encoding="utf-8"
    )

    # 4. Mutation Operator Split Manifest (Operator-family separation)
    operator_split = {
        "schema_version": "1.0",
        "description": "Operator-family separation for testing generalization to unseen mutations (Question B).",
        "operator_partitions": {
            "development": {
                "description": "Operators used during initial development and rule generation.",
                "operators": [
                    "case_variation_sql",
                    "case_variation_header",
                    "url_encoding_unreserved",
                    "whitespace_inline_space",
                    "param_reorder_independent",
                ],
            },
            "feedback": {
                "description": "Operators used during empirical closed-loop rule refinement.",
                "operators": [
                    "whitespace_tab_newline",
                    "comment_inline_sql",
                    "url_encoding_hex_case",
                    "benign_nearmiss_token_overlap",
                    "combined_dev_depth2",
                ],
            },
            "locked_holdout": {
                "description": "Unseen mutation operator families strictly reserved for final evaluation. Never exposed to Qwen.",
                "operators": [
                    "url_double_encoding",
                    "comment_line_sql",
                    "whitespace_null_byte",
                    "combined_unseen_depth2",
                ],
            },
        },
    }
    (manifests_dir / "mutation_operator_split.json").write_text(
        json.dumps(operator_split, indent=2), encoding="utf-8"
    )

    # 5. Dataset Hashes Manifest
    hashes_manifest = {
        "source_files": source_file_hashes,
        "partitions": partition_hashes,
    }
    (manifests_dir / "dataset_hashes.json").write_text(
        json.dumps(hashes_manifest, indent=2), encoding="utf-8"
    )

    # 6. Reports
    # a. Dataset Statistics
    family_distribution = Counter()
    for records in partitions.values():
        for r in records:
            family_distribution[(r["research_partition"], r["inferred_family"])] += 1

    stats_report = {
        "total_requests": sum(len(p) for p in partitions.values()),
        "partition_counts": {k: len(v) for k, v in partitions.items()},
        "family_breakdown": {
            f"{part}::{fam}": count
            for (part, fam), count in sorted(family_distribution.items())
        },
        "anomalous_total": sum(len(partitions[p]) for p in ["attack_seed", "attack_feedback", "attack_holdout"]),
        "benign_total": sum(len(partitions[p]) for p in ["benign_dev", "benign_holdout"]),
    }
    (reports_dir / "dataset_statistics.json").write_text(
        json.dumps(stats_report, indent=2), encoding="utf-8"
    )

    # b. Grouping Quality Report
    size_values = list(group_sizes.values())
    grouping_report = {
        "total_anomalous_groups": len(group_assignments),
        "group_size_min": min(size_values) if size_values else 0,
        "group_size_max": max(size_values) if size_values else 0,
        "group_size_avg": round(sum(size_values) / max(len(size_values), 1), 2),
        "groups_per_partition": {
            part: sum(1 for g in group_assignments.values() if g == part)
            for part in ["attack_seed", "attack_feedback", "attack_holdout"]
        },
        "near_duplicate_audit": near_dup_results,
    }
    (reports_dir / "grouping_quality.json").write_text(
        json.dumps(grouping_report, indent=2), encoding="utf-8"
    )

    # c. Leakage Audit Report
    (reports_dir / "leakage_audit.json").write_text(
        json.dumps(audit_results, indent=2), encoding="utf-8"
    )

    return {
        "manifests_dir": str(manifests_dir),
        "reports_dir": str(reports_dir),
        "partitions_dir": str(partitions_dir),
    }
