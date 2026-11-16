"""
Mandatory unit tests for Step 6.11.1 corrected precision and metric contract.
"""

import pytest
from src.ids_agent.acceptance.stratified_evaluator import compute_stratified_metrics, wilson_score_interval


def test_mandatory_1_sqli_10_non_target_alerts():
    """
    Mandatory test case from Step 6.11.1 Phase 2.5:
    - 1 confirmed SQLi request triggers an alert.
    - 10 confirmed XSS/SSI requests trigger alerts.
    - No benign request triggers an alert.
    Expected:
    - SQLi recall = 100% for the one SQLi example.
    - SQLi precision = 1/11 on those determinate predicted positives.
    - Benign FPR = 0%.
    - Non-target-family alerts = 10.
    """
    decisions = [
        # 1 confirmed SQLi alert
        {"request_id": "sqli_01", "label": "malicious", "attack_family": "sql_injection", "alerted": True},
        # 5 XSS alerts
        {"request_id": "xss_01", "label": "malicious", "attack_family": "cross_site_scripting", "alerted": True},
        {"request_id": "xss_02", "label": "malicious", "attack_family": "cross_site_scripting", "alerted": True},
        {"request_id": "xss_03", "label": "malicious", "attack_family": "cross_site_scripting", "alerted": True},
        {"request_id": "xss_04", "label": "malicious", "attack_family": "cross_site_scripting", "alerted": True},
        {"request_id": "xss_05", "label": "malicious", "attack_family": "cross_site_scripting", "alerted": True},
        # 5 SSI alerts
        {"request_id": "ssi_01", "label": "malicious", "attack_family": "server_side_include", "alerted": True},
        {"request_id": "ssi_02", "label": "malicious", "attack_family": "server_side_include", "alerted": True},
        {"request_id": "ssi_03", "label": "malicious", "attack_family": "server_side_include", "alerted": True},
        {"request_id": "ssi_04", "label": "malicious", "attack_family": "server_side_include", "alerted": True},
        {"request_id": "ssi_05", "label": "malicious", "attack_family": "server_side_include", "alerted": True},
        # 10 benign requests (none alerted)
    ] + [
        {"request_id": f"benign_{i}", "label": "benign", "attack_family": "benign", "alerted": False}
        for i in range(1, 11)
    ]

    metrics = compute_stratified_metrics(decisions, target_family="sql_injection", candidate_id="cand_test_p2")
    tf = metrics["target_family_metrics"]

    assert tf["target_tp"] == 1
    assert tf["target_fn"] == 0
    assert tf["positive_denominator"] == 1
    assert tf["target_recall"] == 1.0

    assert tf["non_target_malicious_alerts"] == 10
    assert tf["known_non_target_alert_positives"] == 10  # 0 benign FP + 10 non-target alerts
    assert tf["benign_fp"] == 0
    assert tf["benign_tn"] == 10
    assert tf["benign_fpr"] == 0.0

    # Primary SQLi precision = 1 / (1 + 10) = 1/11
    assert tf["precision_defined"] is True
    assert tf["target_precision"] == pytest.approx(1 / 11)

    # Legacy benign-only precision (which excluded non-target alerts) would have been 1.0
    assert tf["target_precision_benign_only"] == 1.0


def test_zero_alerts_handling():
    """Verify zero alerts behavior across target, non-target, and benign."""
    decisions = [
        {"request_id": "sqli_01", "label": "malicious", "attack_family": "sql_injection", "alerted": False},
        {"request_id": "xss_01", "label": "malicious", "attack_family": "cross_site_scripting", "alerted": False},
        {"request_id": "benign_01", "label": "benign", "attack_family": "benign", "alerted": False},
    ]

    metrics = compute_stratified_metrics(decisions, target_family="sql_injection")
    tf = metrics["target_family_metrics"]

    assert tf["target_tp"] == 0
    assert tf["target_fn"] == 1
    assert tf["target_recall"] == 0.0
    assert tf["precision_defined"] is False
    assert tf["target_precision"] is None
    assert tf["target_f1"] == 0.0
    assert tf["benign_fpr"] == 0.0


def test_ambiguous_only_alerts():
    """Verify ambiguous requests alerted are not counted as SQLi TP and not in known non-target FP."""
    decisions = [
        {"request_id": "sqli_01", "label": "malicious", "attack_family": "sql_injection", "alerted": False},
        {"request_id": "amb_01", "label": "malicious", "attack_family": "ambiguous_or_unclassified", "alerted": True},
        {"request_id": "benign_01", "label": "benign", "attack_family": "benign", "alerted": False},
    ]

    metrics = compute_stratified_metrics(decisions, target_family="sql_injection")
    tf = metrics["target_family_metrics"]

    assert tf["target_tp"] == 0
    assert tf["ambiguous_alert_positives"] == 1
    assert tf["ambiguous_excluded_count"] == 1
    assert tf["precision_defined"] is False
    assert tf["target_precision"] is None
    assert tf["target_recall"] == 0.0


def test_duplicate_eve_events_deduplication():
    """Verify multiple log decisions for the same request_id are deduplicated."""
    decisions = [
        {"request_id": "sqli_01", "label": "malicious", "attack_family": "sql_injection", "alerted": True},
        {"request_id": "sqli_01", "label": "malicious", "attack_family": "sql_injection", "alerted": True},
        {"request_id": "sqli_01", "label": "malicious", "attack_family": "sql_injection", "alerted": True},
        {"request_id": "benign_01", "label": "benign", "attack_family": "benign", "alerted": False},
    ]

    metrics = compute_stratified_metrics(decisions, target_family="sql_injection")
    assert metrics["sample_size"] == 2
    assert metrics["target_family_metrics"]["target_tp"] == 1
    assert metrics["target_family_metrics"]["positive_denominator"] == 1


def test_missing_ground_truth_records():
    """Verify unannotated requests fallback cleanly without crash."""
    decisions = [
        {"request_id": "req_missing_fam", "label": "malicious", "alerted": True},
        {"request_id": "benign_01", "label": "benign", "alerted": False},
    ]

    metrics = compute_stratified_metrics(decisions, target_family="sql_injection")
    # Missing family on malicious falls back to ambiguous_or_unclassified
    tf = metrics["target_family_metrics"]
    assert tf["target_tp"] == 0
    assert tf["ambiguous_excluded_count"] == 1
    assert tf["ambiguous_alert_positives"] == 1

