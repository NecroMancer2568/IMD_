"""
Group-wise dataset partitioning.

Partitions attack requests by template groups to prevent near-duplicate leakage.
Maintains strict separation between:
- Attack Seeds (60% groups)
- Attack Feedback (20% groups)
- Locked Attack Holdout (20% groups)
- Benign Development (100% of normalTrafficTraining.txt)
- Locked Benign Holdout (100% of normalTrafficTest.txt)
"""

import random
from collections import defaultdict
from .grouping import infer_family, extract_param_keys, compute_group_id, normalize_path


def partition_dataset(
    all_requests,
    random_seed=42,
    seed_ratio=0.60,
    feedback_ratio=0.20,
    holdout_ratio=0.20,
):
    """
    Partition requests into research splits preserving groups.
    
    Returns:
        dict:
            partitions: dict of partition_name -> list of structured records
            group_assignments: dict of group_id -> partition_name
            statistics: dict of summary statistics
    """
    rng = random.Random(random_seed)

    # Separate anomalous and benign requests
    anomalous_requests = []
    train_benign = []
    test_benign = []

    for r in all_requests:
        lbl = r.get("label")
        src_file = r.get("source_file", "")
        if lbl == "malicious":
            anomalous_requests.append(r)
        elif lbl == "benign":
            if "Training" in src_file:
                train_benign.append(r)
            else:
                test_benign.append(r)
        else:
            raise ValueError(f"Unknown label: {lbl} in record {r.get('dataset_id')}")

    # Group anomalous requests
    anomalous_groups = defaultdict(list)
    family_to_groups = defaultdict(list)

    for r in anomalous_requests:
        fam = infer_family(r.get("target", ""), r.get("body", ""))
        r["inferred_family"] = fam
        params = extract_param_keys(r.get("query", ""), r.get("body", ""))
        gid = compute_group_id(r.get("method", "GET"), r.get("path", ""), fam, params)
        r["group_id"] = gid
        if gid not in anomalous_groups:
            family_to_groups[fam].append(gid)
        anomalous_groups[gid].append(r)

    # Group-wise stratified partition across families
    group_assignments = {}

    for fam, gids in sorted(family_to_groups.items()):
        # Sort first for deterministic shuffling
        sorted_gids = sorted(gids)
        rng.shuffle(sorted_gids)
        n = len(sorted_gids)

        n_seed = int(round(seed_ratio * n))
        n_fb = int(round(feedback_ratio * n))
        if n >= 3:
            n_seed = max(1, min(n - 2, n_seed))
            n_fb = max(1, min(n - n_seed - 1, n_fb))
        n_hold = n - n_seed - n_fb

        for gid in sorted_gids[:n_seed]:
            group_assignments[gid] = "attack_seed"
        for gid in sorted_gids[n_seed : n_seed + n_fb]:
            group_assignments[gid] = "attack_feedback"
        for gid in sorted_gids[n_seed + n_fb :]:
            group_assignments[gid] = "attack_holdout"

    # Assemble partitions with research record schema
    partitions = {
        "attack_seed": [],
        "attack_feedback": [],
        "attack_holdout": [],
        "benign_dev": [],
        "benign_holdout": [],
    }

    # Format anomalous records
    for gid, reqs in anomalous_groups.items():
        part = group_assignments[gid]
        for r in reqs:
            orig_id = r.get("dataset_id")
            rec = {
                "dataset_id": f"{part}_{orig_id}",
                "original_dataset_id": orig_id,
                "method": r.get("method", "UNKNOWN"),
                "target": r.get("target", ""),
                "path": r.get("path", ""),
                "query": r.get("query", ""),
                "body": r.get("body", ""),
                "headers": r.get("headers", {}),
                "raw": r.get("raw", ""),
                "label": "malicious",
                "inferred_family": r.get("inferred_family", "other_anomalous"),
                "group_id": gid,
                "original_split": r.get("source_file", "anomalousTrafficTest.txt"),
                "research_partition": part,
                "label_source": "csic_test_anomalous",
                "family_source": "heuristic_inferred",
                "semantic_validation_status": "original_labeled_sample",
            }
            partitions[part].append(rec)

    # Format benign train records
    for r in train_benign:
        orig_id = r.get("dataset_id")
        rec = {
            "dataset_id": f"benign_dev_{orig_id}",
            "original_dataset_id": orig_id,
            "method": r.get("method", "UNKNOWN"),
            "target": r.get("target", ""),
            "path": r.get("path", ""),
            "query": r.get("query", ""),
            "body": r.get("body", ""),
            "headers": r.get("headers", {}),
            "raw": r.get("raw", ""),
            "label": "benign",
            "inferred_family": "benign",
            "group_id": "benign_train_normal",
            "original_split": "normalTrafficTraining.txt",
            "research_partition": "benign_dev",
            "label_source": "csic_train_normal",
            "family_source": "official_benign",
            "semantic_validation_status": "original_labeled_sample",
        }
        partitions["benign_dev"].append(rec)

    # Format benign test records
    for r in test_benign:
        orig_id = r.get("dataset_id")
        rec = {
            "dataset_id": f"benign_holdout_{orig_id}",
            "original_dataset_id": orig_id,
            "method": r.get("method", "UNKNOWN"),
            "target": r.get("target", ""),
            "path": r.get("path", ""),
            "query": r.get("query", ""),
            "body": r.get("body", ""),
            "headers": r.get("headers", {}),
            "raw": r.get("raw", ""),
            "label": "benign",
            "inferred_family": "benign",
            "group_id": "benign_test_normal",
            "original_split": "normalTrafficTest.txt",
            "research_partition": "benign_holdout",
            "label_source": "csic_test_normal",
            "family_source": "official_benign",
            "semantic_validation_status": "original_labeled_sample",
        }
        partitions["benign_holdout"].append(rec)

    statistics = {
        "random_seed": random_seed,
        "attack_seed_count": len(partitions["attack_seed"]),
        "attack_feedback_count": len(partitions["attack_feedback"]),
        "attack_holdout_count": len(partitions["attack_holdout"]),
        "benign_dev_count": len(partitions["benign_dev"]),
        "benign_holdout_count": len(partitions["benign_holdout"]),
        "total_requests": sum(len(p) for p in partitions.values()),
        "total_attack_groups": len(anomalous_groups),
        "attack_seed_groups": sum(1 for g in group_assignments.values() if g == "attack_seed"),
        "attack_feedback_groups": sum(1 for g in group_assignments.values() if g == "attack_feedback"),
        "attack_holdout_groups": sum(1 for g in group_assignments.values() if g == "attack_holdout"),
    }

    return partitions, group_assignments, statistics


def partition_feedback_and_acceptance(
    feedback_requests,
    benign_dev_requests,
    discovery_group_ratio=0.5,
    random_seed=42,
):
    """
    Split non-holdout development traffic into distinct discovery and acceptance subsets.
    
    Guarantees:
    - Group-wise disjointness: No template group in discovery appears in acceptance.
    - Zero holdout contamination: Only uses eligible non-holdout development/feedback requests.
    - Independent test partitions for Phase 4 counterexample feedback and Phase 5 candidate acceptance.
    """
    rng = random.Random(random_seed)

    # Group anomalous feedback requests
    groups = defaultdict(list)
    for r in feedback_requests:
        gid = r.get("group_id", "unknown")
        groups[gid].append(r)

    # Deterministic sort with stratification by inferred family
    sorted_group_ids = sorted(
        groups.keys(),
        key=lambda g: (groups[g][0].get("inferred_family", ""), g)
    )
    rng.shuffle(sorted_group_ids)

    n_disc = int(len(sorted_group_ids) * discovery_group_ratio)
    discovery_groups = set(sorted_group_ids[:n_disc])
    acceptance_groups = set(sorted_group_ids[n_disc:])

    attack_feedback_discovery = []
    attack_feedback_acceptance = []

    for gid, reqs in groups.items():
        if gid in discovery_groups:
            for r in reqs:
                item = dict(r)
                item["research_partition"] = "attack_feedback_discovery"
                attack_feedback_discovery.append(item)
        else:
            for r in reqs:
                item = dict(r)
                item["research_partition"] = "attack_feedback_acceptance"
                attack_feedback_acceptance.append(item)

    # Partition benign development traffic
    benign_list = list(benign_dev_requests)
    n_benign_disc = len(benign_list) // 2
    benign_dev_discovery = []
    benign_dev_acceptance = []

    for r in benign_list[:n_benign_disc]:
        item = dict(r)
        item["research_partition"] = "benign_dev_discovery"
        benign_dev_discovery.append(item)

    for r in benign_list[n_benign_disc:]:
        item = dict(r)
        item["research_partition"] = "benign_dev_acceptance"
        benign_dev_acceptance.append(item)

    return {
        "attack_feedback_discovery": attack_feedback_discovery,
        "attack_feedback_acceptance": attack_feedback_acceptance,
        "benign_dev_discovery": benign_dev_discovery,
        "benign_dev_acceptance": benign_dev_acceptance,
        "discovery_groups": discovery_groups,
        "acceptance_groups": acceptance_groups,
    }
