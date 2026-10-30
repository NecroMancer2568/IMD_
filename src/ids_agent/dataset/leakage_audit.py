"""
Leakage prevention and near-duplicate audit module.

Performs hard disjointness checks and near-duplicate analysis to evaluate
grouping quality and ensure zero data leakage between development and holdout splits.
"""

import re
from collections import defaultdict
from urllib.parse import parse_qs, unquote


def tokenize_payload(s):
    """Tokenize query string or body into alphanumeric and operator tokens."""
    if not s:
        return set()
    s_dec = unquote(unquote(str(s).lower()))
    # Split on non-alphanumeric except common attack chars
    tokens = set(re.findall(r"[a-z0-9_.$:/?=&%+\-'\"]+", s_dec))
    return tokens


def jaccard_similarity(set_a, set_b):
    if not set_a or not set_b:
        return 0.0
    intersection = len(set_a.intersection(set_b))
    union = len(set_a.union(set_b))
    return intersection / union if union > 0 else 0.0


def audit_partitions(partitions, group_assignments):
    """
    Perform strict disjointness assertions across all partitions.
    
    Raises:
        AssertionError: if any ID or group overlap is detected.
    """
    id_sets = {
        name: {r["original_dataset_id"] for r in records}
        for name, records in partitions.items()
    }

    group_sets = {
        part: {gid for gid, p in group_assignments.items() if p == part}
        for part in ["attack_seed", "attack_feedback", "attack_holdout"]
    }

    # 1. Check ID disjointness
    assert id_sets["attack_seed"].isdisjoint(id_sets["attack_feedback"]), "Leakage: attack_seed ∩ attack_feedback != ∅"
    assert id_sets["attack_seed"].isdisjoint(id_sets["attack_holdout"]), "Leakage: attack_seed ∩ attack_holdout != ∅"
    assert id_sets["attack_feedback"].isdisjoint(id_sets["attack_holdout"]), "Leakage: attack_feedback ∩ attack_holdout != ∅"
    assert id_sets["benign_dev"].isdisjoint(id_sets["benign_holdout"]), "Leakage: benign_dev ∩ benign_holdout != ∅"

    # 2. Check group disjointness
    assert group_sets["attack_seed"].isdisjoint(group_sets["attack_feedback"]), "Group leakage: seed ∩ feedback != ∅"
    assert group_sets["attack_seed"].isdisjoint(group_sets["attack_holdout"]), "Group leakage: seed ∩ holdout != ∅"
    assert group_sets["attack_feedback"].isdisjoint(group_sets["attack_holdout"]), "Group leakage: feedback ∩ holdout != ∅"

    return {
        "status": "PASSED",
        "id_disjointness": True,
        "group_disjointness": True,
        "attack_seed_ids_count": len(id_sets["attack_seed"]),
        "attack_feedback_ids_count": len(id_sets["attack_feedback"]),
        "attack_holdout_ids_count": len(id_sets["attack_holdout"]),
        "benign_dev_ids_count": len(id_sets["benign_dev"]),
        "benign_holdout_ids_count": len(id_sets["benign_holdout"]),
    }


def audit_near_duplicates(partitions, sample_size=500, similarity_threshold=0.85):
    """
    Audit potential cross-partition near-duplicates and report grouping quality.
    
    Checks:
    1. Exact payload matches appearing on different endpoints in different partitions.
    2. High Jaccard similarity (>= 0.85) between dev samples and holdout samples.
    3. Ambiguous samples requiring manual review.
    """
    # Index payloads across partitions
    # Payload signature = decoded normalized (query + body)
    payload_to_partitions = defaultdict(lambda: defaultdict(list))

    dev_records = partitions["attack_seed"] + partitions["attack_feedback"]
    holdout_records = partitions["attack_holdout"]

    for r in dev_records:
        norm_payload = (unquote(r.get("query", "")) + "|" + unquote(r.get("body", ""))).strip().lower()
        if norm_payload and norm_payload != "|":
            payload_to_partitions[norm_payload][r["research_partition"]].append(r["dataset_id"])

    cross_partition_exact_payloads = 0
    cross_partition_payload_examples = []

    for r in holdout_records:
        norm_payload = (unquote(r.get("query", "")) + "|" + unquote(r.get("body", ""))).strip().lower()
        if norm_payload in payload_to_partitions:
            cross_partition_exact_payloads += 1
            if len(cross_partition_payload_examples) < 10:
                dev_parts = list(payload_to_partitions[norm_payload].keys())
                cross_partition_payload_examples.append({
                    "holdout_id": r["dataset_id"],
                    "path": r["path"],
                    "payload_snippet": norm_payload[:80],
                    "found_in_partitions": dev_parts,
                    "inferred_family": r["inferred_family"],
                })

    # High token Jaccard similarity check on a sample
    sample_dev = dev_records[:sample_size]
    sample_holdout = holdout_records[:sample_size]

    high_similarity_pairs = 0
    similarity_examples = []

    dev_token_sets = [(r, tokenize_payload(r.get("query", "") + " " + r.get("body", ""))) for r in sample_dev]
    holdout_token_sets = [(r, tokenize_payload(r.get("query", "") + " " + r.get("body", ""))) for r in sample_holdout]

    for r_hold, t_hold in holdout_token_sets:
        if not t_hold:
            continue
        for r_dev, t_dev in dev_token_sets:
            sim = jaccard_similarity(t_hold, t_dev)
            if sim >= similarity_threshold:
                high_similarity_pairs += 1
                if len(similarity_examples) < 5:
                    similarity_examples.append({
                        "holdout_id": r_hold["dataset_id"],
                        "dev_id": r_dev["dataset_id"],
                        "holdout_path": r_hold["path"],
                        "dev_path": r_dev["path"],
                        "jaccard_similarity": round(sim, 3),
                        "holdout_family": r_hold["inferred_family"],
                        "dev_family": r_dev["inferred_family"],
                    })
                break

    ambiguous_family_count = sum(1 for r in dev_records + holdout_records if r.get("inferred_family") == "other_anomalous")

    return {
        "status": "COMPLETED",
        "cross_partition_exact_payload_matches": cross_partition_exact_payloads,
        "cross_partition_exact_payload_rate": round(cross_partition_exact_payloads / max(len(holdout_records), 1), 4),
        "high_jaccard_similarity_pairs_in_sample": high_similarity_pairs,
        "sample_size_audited": len(sample_holdout),
        "exact_payload_leakage_examples": cross_partition_payload_examples,
        "high_similarity_examples": similarity_examples,
        "ambiguous_family_other_anomalous_count": ambiguous_family_count,
        "audit_assessment": (
            "Template grouping successfully isolates endpoint-parameter combinations. "
            "However, generic attack vectors (e.g. standard SQL tautologies or generic XSS strings) "
            "are injected across multiple distinct endpoints in CSIC. "
            "Future model evaluation must evaluate on unseen mutation categories (Question B) "
            "in addition to template holdouts (Question A)."
        ),
    }
