"""
Stratified evaluation metrics calculator for Step 6.10, Step 6.11, and Step 6.11.1.
Calculates target-family metrics, non-target attack accounting, broad binary metrics,
zero-denominator handling, and Wilson score confidence intervals.
"""

import math
from typing import Any, Dict, List, Optional, Tuple


def wilson_score_interval(successes: int, total: int, confidence: float = 0.95) -> Tuple[Optional[float], Optional[float]]:
    """
    Computes Wilson score confidence interval for a binomial proportion.
    Accurate for small sample sizes and proportions near 0 or 1.
    Note: Assumes independent samples. When samples share payload templates or groups,
    request-level Wilson intervals should be interpreted with awareness of clustering.
    """
    if total <= 0:
        return (None, None)
    z = 1.96 if confidence == 0.95 else 1.645
    p = successes / total
    denom = 1.0 + (z**2) / total
    center = (p + (z**2) / (2 * total)) / denom
    spread = z * math.sqrt((p * (1.0 - p) + (z**2) / (4 * total)) / total) / denom
    lower = max(0.0, center - spread)
    upper = min(1.0, center + spread)
    return (round(lower, 4), round(upper, 4))


def compute_stratified_metrics(
    decisions: List[Dict[str, Any]],
    target_family: str = "sql_injection",
    candidate_id: Optional[str] = None,
    evaluation_partition: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Computes rigorous stratified metrics according to Step 6.11.1 metric contract:
    1. Target-Family metrics:
       - SQLi TP, FN, Recall, 95% Wilson CI.
       - Benign FP, TN, FPR, 95% Wilson CI (calculated strictly on benign requests).
       - Non-target malicious alerts (XSS, SSI, etc.) tracked as non_target_alert_positives.
       - Ambiguous alerts tracked separately as ambiguous_alert_positives (never given TP credit).
       - Primary Target Precision: target_tp / (target_tp + known_non_target_alert_positives).
         where known_non_target_alert_positives = benign_fp + non_target_malicious_alerts.
       - Broad Precision (target vs benign only): target_tp / (target_tp + benign_fp) preserved for reference.
       - Target F1 using primary target precision.
    2. Zero-division handling: precision is None/null if no predicted positives (precision_defined=False).
    3. Non-target attack breakdown (alerts and misses per attack family).
    4. Broad binary metrics across all malicious vs benign.
    """
    # Counters for target family
    target_tp = 0
    target_fn = 0

    # Counters for benign
    benign_fp = 0
    benign_tn = 0

    # Breakdown of non-target attacks and ambiguous requests
    non_target_breakdown: Dict[str, Dict[str, Any]] = {}
    ambiguous_excluded_count = 0
    ambiguous_alert_count = 0
    non_target_malicious_alerts = 0

    # Broad binary counters
    broad_tp = 0
    broad_fn = 0
    broad_fp = 0
    broad_tn = 0

    seen_requests = set()

    for d in decisions:
        req_id = d.get("request_id")
        if req_id in seen_requests:
            # Deduplicate by request_id so multiple EVE events do not inflate counts
            continue
        if req_id:
            seen_requests.add(req_id)

        label = d.get("label")
        alerted = bool(d.get("alerted"))
        fam = d.get("attack_family") or ("benign" if label == "benign" else "ambiguous_or_unclassified")

        # Broad binary evaluation
        if label == "malicious":
            if alerted:
                broad_tp += 1
            else:
                broad_fn += 1
        else:
            if alerted:
                broad_fp += 1
            else:
                broad_tn += 1

        # Stratified evaluation
        if fam == target_family:
            if alerted:
                target_tp += 1
            else:
                target_fn += 1
        elif fam == "benign":
            if alerted:
                benign_fp += 1
            else:
                benign_tn += 1
        else:
            # Non-target attack or ambiguous
            if fam == "ambiguous_or_unclassified":
                ambiguous_excluded_count += 1
                if alerted:
                    ambiguous_alert_count += 1
            else:
                # Confirmed non-target malicious family (XSS, SSI, other_malicious, etc.)
                if alerted:
                    non_target_malicious_alerts += 1

            if fam not in non_target_breakdown:
                non_target_breakdown[fam] = {"total": 0, "alerted": 0, "missed": 0, "alert_rate": 0.0}
            non_target_breakdown[fam]["total"] += 1
            if alerted:
                non_target_breakdown[fam]["alerted"] += 1
            else:
                non_target_breakdown[fam]["missed"] += 1

    # Compute alert rates for non-target families
    for fam_name, stats in non_target_breakdown.items():
        tot = stats["total"]
        stats["alert_rate"] = round(stats["alerted"] / tot, 4) if tot > 0 else 0.0

    # Target-family metric calculations
    target_pos_denom = target_tp + target_fn
    target_neg_denom = benign_fp + benign_tn

    # Step 6.11.1 Precision Definitions:
    # Known non-target alert positives = benign FP + confirmed non-target malicious alerts
    known_non_target_alert_positives = benign_fp + non_target_malicious_alerts
    primary_pred_positives = target_tp + known_non_target_alert_positives
    benign_only_pred_positives = target_tp + benign_fp

    target_recall = target_tp / target_pos_denom if target_pos_denom > 0 else 0.0
    recall_ci = wilson_score_interval(target_tp, target_pos_denom)

    # Primary Target Precision (Step 6.11.1 contract)
    if primary_pred_positives > 0:
        target_precision = target_tp / primary_pred_positives
        precision_defined = True
    else:
        target_precision = None
        precision_defined = False

    # Benign-only Target Precision (Step 6.11 legacy comparison metric)
    if benign_only_pred_positives > 0:
        target_precision_benign_only = target_tp / benign_only_pred_positives
    else:
        target_precision_benign_only = None

    # Benign FPR (calculated strictly on benign requests)
    target_fpr = benign_fp / target_neg_denom if target_neg_denom > 0 else 0.0
    fpr_ci = wilson_score_interval(benign_fp, target_neg_denom)

    if precision_defined and target_precision is not None and (target_precision + target_recall) > 0:
        target_f1 = (2 * target_precision * target_recall) / (target_precision + target_recall)
    else:
        target_f1 = 0.0

    # Broad binary metric calculations
    broad_pos_denom = broad_tp + broad_fn
    broad_neg_denom = broad_fp + broad_tn
    broad_recall = broad_tp / broad_pos_denom if broad_pos_denom > 0 else 0.0
    broad_pred_pos = broad_tp + broad_fp
    broad_precision = broad_tp / broad_pred_pos if broad_pred_pos > 0 else 0.0
    broad_fpr = broad_fp / broad_neg_denom if broad_neg_denom > 0 else 0.0
    broad_f1 = (2 * broad_precision * broad_recall) / (broad_precision + broad_recall) if (broad_precision + broad_recall) > 0 else 0.0

    return {
        "candidate_id": candidate_id,
        "evaluation_partition": evaluation_partition,
        "target_family": target_family,
        "sample_size": len(seen_requests) if seen_requests else len(decisions),
        "target_family_metrics": {
            "target_tp": target_tp,
            "target_fn": target_fn,
            "positive_denominator": target_pos_denom,
            "benign_fp": benign_fp,
            "benign_tn": benign_tn,
            "negative_denominator": target_neg_denom,
            "target_recall": float(target_recall),
            "target_recall_ci95": recall_ci,
            "target_precision": float(target_precision) if target_precision is not None else None,
            "target_precision_benign_only": float(target_precision_benign_only) if target_precision_benign_only is not None else None,
            "precision_defined": precision_defined,
            "known_non_target_alert_positives": known_non_target_alert_positives,
            "non_target_malicious_alerts": non_target_malicious_alerts,
            "ambiguous_alert_positives": ambiguous_alert_count,
            "benign_fpr": float(target_fpr),
            "benign_fpr_ci95": fpr_ci,
            "target_f1": float(target_f1),
            "ambiguous_excluded_count": ambiguous_excluded_count,
        },
        "non_target_attack_breakdown": non_target_breakdown,
        "broad_binary_metrics": {
            "broad_tp": broad_tp,
            "broad_fn": broad_fn,
            "broad_fp": broad_fp,
            "broad_tn": broad_tn,
            "positive_denominator": broad_pos_denom,
            "negative_denominator": broad_neg_denom,
            "broad_recall": float(broad_recall),
            "broad_precision": float(broad_precision),
            "broad_fpr": float(broad_fpr),
            "broad_f1": float(broad_f1),
        },
    }
