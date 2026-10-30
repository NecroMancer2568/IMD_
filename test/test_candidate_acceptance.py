"""
Unit tests for regression-aware candidate acceptance gates (Section 16.4 Cases A - F).
"""

import pytest
from src.ids_agent.acceptance import AcceptancePolicy, ProtectedPositiveSuite


def test_case_a_improved_detection_no_fp_accepted():
    """Case A: Improved detection without additional false positives -> ACCEPT."""
    parent_decisions = [{"request_id": f"mal_{i}", "label": "malicious", "alerted": True} for i in range(8)]
    parent_decisions += [{"request_id": f"mal_{i}", "label": "malicious", "alerted": False} for i in range(8, 10)]
    parent_decisions += [{"request_id": f"ben_{i}", "label": "benign", "alerted": False} for i in range(10)]

    parent_metrics = {
        "tp": 8, "fn": 2, "fp": 0, "tn": 10, "total": 20,
        "tpr": 0.8, "recall": 0.8, "fpr": 0.0, "f1": 0.8888,
        "decisions": parent_decisions,
        "target_sid": 9900001,
    }

    cand_decisions = [{"request_id": f"mal_{i}", "label": "malicious", "alerted": True} for i in range(10)]
    cand_decisions += [{"request_id": f"ben_{i}", "label": "benign", "alerted": False} for i in range(10)]

    cand_metrics = {
        "tp": 10, "fn": 0, "fp": 0, "tn": 10, "total": 20,
        "tpr": 1.0, "recall": 1.0, "fpr": 0.0, "f1": 1.0,
        "decisions": cand_decisions,
        "target_sid": 9900002,
    }

    policy = AcceptancePolicy(max_fpr=0.05, max_regression_rate=0.05, require_suricata_validation=False)
    rule = 'alert http any any -> any any (msg:"Test"; sid:9900002; rev:1;)'
    parent_rule = 'alert http any any -> any any (msg:"Parent"; sid:9900001; rev:1;)'

    decision = policy.evaluate_candidate(
        candidate_rule=rule,
        candidate_version=2,
        candidate_metrics=cand_metrics,
        parent_rule=parent_rule,
        parent_version=1,
        parent_metrics=parent_metrics,
    )

    assert decision.accepted is True
    assert decision.status == "ACCEPTED"
    assert decision.gate_results["gate3_false_positive_constraint"] is True
    assert decision.gate_results["gate4_positive_preservation"] is True
    assert decision.gate_results["gate5_generalization_improvement"] is True


def test_case_b_improved_recall_unacceptable_fp_rejected():
    """Case B: Improved recall but unacceptable false positives -> REJECT."""
    parent_metrics = {
        "tp": 8, "fn": 2, "fp": 0, "tn": 10, "total": 20,
        "tpr": 0.8, "recall": 0.8, "fpr": 0.0, "f1": 0.8888,
        "decisions": [],
        "target_sid": 9900001,
    }

    cand_metrics = {
        "tp": 10, "fn": 0, "fp": 4, "tn": 6, "total": 20,
        "tpr": 1.0, "recall": 1.0, "fpr": 0.40, "f1": 0.8333,
        "decisions": [],
        "target_sid": 9900002,
    }

    policy = AcceptancePolicy(max_fpr=0.05, require_suricata_validation=False)
    decision = policy.evaluate_candidate(
        candidate_rule='alert http any any -> any any (msg:"Test"; sid:9900002; rev:1;)',
        candidate_version=2,
        candidate_metrics=cand_metrics,
        parent_metrics=parent_metrics,
    )

    assert decision.accepted is False
    assert decision.status == "REJECTED"
    assert decision.gate_results["gate3_false_positive_constraint"] is False
    assert any("budget" in r.lower() for r in decision.reasons)


def test_case_c_regression_on_protected_positives_rejected():
    """Case C: Improved aggregate score but regression on protected positives -> REJECT."""
    protected_suite = ProtectedPositiveSuite()
    # 5 protected detections
    for i in range(5):
        protected_suite.add_detections(
            [{"dataset_id": f"prot_{i}", "label": "malicious"}],
            rule_version=1,
            sid=9900001,
        )

    # Candidate misses 3 of the 5 protected detections (regression_rate = 3/5 = 0.60 > 0.05)
    cand_decisions = [
        {"request_id": "prot_0", "label": "malicious", "alerted": True},
        {"request_id": "prot_1", "label": "malicious", "alerted": True},
        {"request_id": "prot_2", "label": "malicious", "alerted": False},
        {"request_id": "prot_3", "label": "malicious", "alerted": False},
        {"request_id": "prot_4", "label": "malicious", "alerted": False},
    ]
    # Plus 10 new malicious detections
    for i in range(10):
        cand_decisions.append({"request_id": f"new_mal_{i}", "label": "malicious", "alerted": True})

    cand_metrics = {
        "tp": 12, "fn": 3, "fp": 0, "tn": 10, "total": 25,
        "tpr": 0.8, "recall": 0.8, "fpr": 0.0, "f1": 0.88,
        "decisions": cand_decisions,
        "target_sid": 9900002,
    }

    policy = AcceptancePolicy(max_regression_rate=0.05, require_suricata_validation=False)
    decision = policy.evaluate_candidate(
        candidate_rule='alert http any any -> any any (msg:"Test"; sid:9900002; rev:1;)',
        candidate_version=2,
        candidate_metrics=cand_metrics,
        protected_suite=protected_suite,
    )

    assert decision.accepted is False
    assert decision.status == "REJECTED"
    assert decision.gate_results["gate4_positive_preservation"] is False
    assert any("regression" in r.lower() for r in decision.reasons)


def test_case_d_invalid_evaluation_unevaluable():
    """Case D: Invalid evaluation (crash or 0 requests) -> UNEVALUABLE."""
    cand_metrics = {
        "total": 0,
        "evaluation_failed": True,
        "decisions": [],
    }
    policy = AcceptancePolicy(require_suricata_validation=False)
    decision = policy.evaluate_candidate(
        candidate_rule='alert http any any -> any any (msg:"Test"; sid:9900002; rev:1;)',
        candidate_version=2,
        candidate_metrics=cand_metrics,
    )

    assert decision.accepted is False
    assert decision.status == "UNEVALUABLE"
    assert decision.gate_results["gate2_evaluation_validity"] is False


def test_case_e_syntax_invalid_rejected():
    """Case E: Syntax invalid rule -> REJECT."""
    policy = AcceptancePolicy(require_suricata_validation=True)
    # Empty or malformed rule
    decision = policy.evaluate_candidate(
        candidate_rule="invalid suricata rule syntax ???",
        candidate_version=2,
        candidate_metrics={"total": 20, "decisions": []},
    )
    assert decision.accepted is False
    assert decision.status == "REJECTED"
    assert decision.gate_results["gate1_structural_validity"] is False


def test_case_f_equal_performance_tied():
    """Case F: Equal-performance candidate -> TIED (incumbent retained)."""
    parent_metrics = {
        "tp": 5, "fn": 5, "fp": 0, "tn": 10, "total": 20,
        "tpr": 0.5, "recall": 0.5, "fpr": 0.0, "f1": 0.6666,
        "decisions": [{"request_id": f"req_{i}", "label": "malicious", "alerted": i < 5} for i in range(10)],
        "target_sid": 9900001,
    }
    cand_metrics = {
        "tp": 5, "fn": 5, "fp": 0, "tn": 10, "total": 20,
        "tpr": 0.5, "recall": 0.5, "fpr": 0.0, "f1": 0.6666,
        "decisions": [{"request_id": f"req_{i}", "label": "malicious", "alerted": i < 5} for i in range(10)],
        "target_sid": 9900002,
    }

    policy = AcceptancePolicy(min_detection_improvement=0.0, require_suricata_validation=False)
    decision = policy.evaluate_candidate(
        candidate_rule='alert http any any -> any any (msg:"Test"; sid:9900002; rev:1;)',
        candidate_version=2,
        candidate_metrics=cand_metrics,
        parent_metrics=parent_metrics,
    )

    assert decision.accepted is False
    assert decision.status == "TIED"
    assert any("incumbent retained" in r.lower() for r in decision.reasons)
