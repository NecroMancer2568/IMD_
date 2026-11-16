"""
Integration tests for Step 6.11 stratified evaluation and acceptance hardening.
"""

import pytest
from src.ids_agent.acceptance.policy import AcceptancePolicy
from src.ids_agent.acceptance.regression import RegressionAnalyzer
from src.ids_agent.acceptance.stratified_evaluator import compute_stratified_metrics, wilson_score_interval
from src.ids_agent.counterexamples.extraction import CounterexampleExtractor


def test_wilson_score_interval_properties():
    """Verify Wilson score confidence interval boundaries and symmetry."""
    low, high = wilson_score_interval(0, 30)
    assert low == 0.0
    assert 0.0 < high < 0.15

    low_full, high_full = wilson_score_interval(30, 30)
    assert 0.85 < low_full < 1.0
    assert high_full == 1.0

    low_mid, high_mid = wilson_score_interval(15, 30)
    assert 0.3 < low_mid < 0.5
    assert 0.5 < high_mid < 0.7


def test_ambiguous_only_alert_rejection():
    """
    Verify that a rule alerting strictly on an ambiguous request (e.g. attack_feedback_72066)
    achieves target_tp = 0 and is strictly rejected by the acceptance gate.
    """
    decisions = [
        {"request_id": "attack_feedback_72066", "label": "malicious", "attack_family": "ambiguous_or_unclassified", "alerted": True},
        {"request_id": "sqli_01", "label": "malicious", "attack_family": "sql_injection", "alerted": False},
        {"request_id": "benign_01", "label": "benign", "attack_family": "benign", "alerted": False},
    ]

    metrics = compute_stratified_metrics(decisions, target_family="sql_injection", candidate_id="cand_ambig")
    tf = metrics["target_family_metrics"]

    assert tf["target_tp"] == 0
    assert tf["target_fn"] == 1
    assert tf["ambiguous_excluded_count"] == 1
    assert tf["target_recall"] == 0.0
    assert tf["precision_defined"] is False
    assert tf["target_precision"] is None

    # Merge stratified metrics into acceptance dict
    eval_dict = {
        "tp": metrics["broad_binary_metrics"]["broad_tp"],
        "target_tp": tf["target_tp"],
        "benign_fp": tf["benign_fp"],
        "benign_fpr": tf["benign_fpr"],
        "fpr": metrics["broad_binary_metrics"]["broad_fpr"],
        "total": metrics["sample_size"],
        "alerts": 1,
        "decisions": decisions,
        "target_sid": 9900001,
    }

    policy = AcceptancePolicy(min_true_positives=1, require_suricata_validation=False, target_family="sql_injection")
    decision = policy.evaluate_candidate(
        candidate_rule='alert http any any -> any any (msg:"Ambig rule"; sid:9900001; rev:1;)',
        candidate_version=1,
        candidate_metrics=eval_dict,
    )

    assert decision.accepted is False
    assert "failing minimum detection threshold (1)" in decision.reasons[0]


def test_non_target_attack_isolation_from_benign_fpr():
    """
    Verify that alerts on non-target attacks (XSS, SSI) do not inflate benign FPR
    and do not count as target TP.
    """
    decisions = [
        {"request_id": "ssi_01", "label": "malicious", "attack_family": "server_side_include", "alerted": True},
        {"request_id": "xss_01", "label": "malicious", "attack_family": "cross_site_scripting", "alerted": True},
        {"request_id": "sqli_01", "label": "malicious", "attack_family": "sql_injection", "alerted": True},
        {"request_id": "ben_01", "label": "benign", "attack_family": "benign", "alerted": False},
        {"request_id": "ben_02", "label": "benign", "attack_family": "benign", "alerted": False},
    ]

    metrics = compute_stratified_metrics(decisions, target_family="sql_injection")
    tf = metrics["target_family_metrics"]

    assert tf["target_tp"] == 1
    assert tf["benign_fp"] == 0
    assert tf["benign_fpr"] == 0.0
    # Step 6.11.1 corrected primary target precision accounts for confirmed non-target alerts (1 TP / (1 TP + 2 non-target alert positives)):
    assert tf["target_precision"] == pytest.approx(1 / 3)
    # Legacy benign-only precision (target vs benign only):
    assert tf["target_precision_benign_only"] == 1.0

    breakdown = metrics["non_target_attack_breakdown"]
    assert breakdown["server_side_include"]["alerted"] == 1
    assert breakdown["cross_site_scripting"]["alerted"] == 1


def test_target_family_counterexample_filtering():
    """
    Verify that CounterexampleExtractor filters missed attacks to target_family only.
    """
    evaluated_requests = [
        {"request_id": "sqli_fn", "label": "malicious", "attack_family": "sql_injection", "research_partition": "attack_feedback_discovery", "semantic_validation_status": "verified_equivalent"},
        {"request_id": "xss_fn", "label": "malicious", "attack_family": "cross_site_scripting", "research_partition": "attack_feedback_discovery", "semantic_validation_status": "verified_equivalent"},
        {"request_id": "ben_fp", "label": "benign", "attack_family": "benign", "research_partition": "benign_dev_discovery", "semantic_validation_status": "verified_equivalent"},
    ]

    eval_metrics = {
        "decisions": [
            {"request_id": "sqli_fn", "label": "malicious", "attack_family": "sql_injection", "alerted": False, "decision": "FN"},
            {"request_id": "xss_fn", "label": "malicious", "attack_family": "cross_site_scripting", "alerted": False, "decision": "FN"},
            {"request_id": "ben_fp", "label": "benign", "attack_family": "benign", "alerted": True, "decision": "FP"},
        ]
    }

    extractor = CounterexampleExtractor()
    extracted = extractor.extract(
        evaluated_requests=evaluated_requests,
        eval_metrics=eval_metrics,
        candidate_rule='alert http any any -> any any (msg:"Test"; sid:9900001; rev:1;)',
        target_family="sql_injection",
    )

    # Only sqli_fn should be present in missed_attacks
    assert len(extracted["missed_attacks"]) == 1
    assert extracted["missed_attacks"][0].request_id == "sqli_fn"
    assert len(extracted["benign_false_positives"]) == 1
    assert extracted["benign_false_positives"][0].request_id == "ben_fp"


def test_stratified_regression_analyzer_isolation():
    """
    Verify that dropping detections on non-target attacks does not count as a target regression.
    """
    parent_decisions = [
        {"request_id": "sqli_01", "label": "malicious", "attack_family": "sql_injection", "alerted": True},
        {"request_id": "xss_01", "label": "malicious", "attack_family": "cross_site_scripting", "alerted": True},
    ]

    # Candidate drops XSS alert but preserves SQLi alert
    cand_decisions = [
        {"request_id": "sqli_01", "label": "malicious", "attack_family": "sql_injection", "alerted": True},
        {"request_id": "xss_01", "label": "malicious", "attack_family": "cross_site_scripting", "alerted": False},
    ]

    analyzer = RegressionAnalyzer(target_family="sql_injection")
    report = analyzer.analyze(candidate_decisions=cand_decisions, parent_decisions=parent_decisions)

    assert report.regression_count == 0
    assert report.regression_rate == 0.0
    assert len(report.lost_positive_ids) == 0

