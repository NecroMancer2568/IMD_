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
    # When testing structural syntax validation specifically, disable require_semantic_lint
    policy = AcceptancePolicy(require_suricata_validation=True, require_semantic_lint=False)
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


# ==============================================================================
# Step 6.5 Part C & D Regression Tests: Non-Vacuous Acceptance & Regression Metrics
# ==============================================================================

def test_zero_alert_rule_rejected():
    """Zero-alert rule rejected at Gate 3 non-vacuous detection."""
    policy = AcceptancePolicy(min_true_positives=1, require_suricata_validation=False)
    metrics = {"total": 60, "tp": 0, "fp": 0, "tn": 30, "fn": 30, "alerts": 0, "fpr": 0.0, "decisions": []}
    decision = policy.evaluate_candidate(
        candidate_rule='alert http any any -> any any (msg:"Test"; sid:9900001; rev:1;)',
        candidate_version=1,
        candidate_metrics=metrics,
    )
    assert decision.accepted is False
    assert decision.gate_results["gate3_non_vacuous_detection"] is False
    assert any("minimum detection threshold" in r for r in decision.reasons)


def test_zero_tp_initial_rule_rejected():
    """Zero-TP initial rule rejected despite passing FPR constraint."""
    policy = AcceptancePolicy(min_true_positives=1, max_fpr=0.05, require_suricata_validation=False)
    # TP=0, FP=1 (FPR=0.0333 <= 0.05) - exactly the Step 6.4 v1 outcome
    metrics = {"total": 60, "tp": 0, "fp": 1, "tn": 29, "fn": 30, "alerts": 1, "fpr": 0.0333, "decisions": []}
    decision = policy.evaluate_candidate(
        candidate_rule='alert http any any -> any any (msg:"Test"; sid:9900001; rev:1;)',
        candidate_version=1,
        candidate_metrics=metrics,
    )
    assert decision.accepted is False
    assert decision.gate_results["gate3_non_vacuous_detection"] is False


def test_fpr_improvement_without_tp_not_accepted():
    """FPR improvement (0.0333 -> 0.0000) without any TP is NOT accepted."""
    policy = AcceptancePolicy(min_true_positives=1, require_suricata_validation=False)
    parent_metrics = {"total": 60, "tp": 0, "fp": 1, "tn": 29, "fn": 30, "alerts": 1, "fpr": 0.0333, "decisions": []}
    cand_metrics = {"total": 60, "tp": 0, "fp": 0, "tn": 30, "fn": 30, "alerts": 0, "fpr": 0.0, "decisions": []}
    decision = policy.evaluate_candidate(
        candidate_rule='alert http any any -> any any (msg:"Refined"; sid:9900002; rev:1;)',
        candidate_version=2,
        candidate_metrics=cand_metrics,
        parent_metrics=parent_metrics,
    )
    assert decision.accepted is False
    assert decision.gate_results["gate3_non_vacuous_detection"] is False


def test_recall_regression_rejected():
    """Recall regression (TP dropped from 5 to 3) is rejected."""
    policy = AcceptancePolicy(min_true_positives=1, max_regression_rate=0.05, require_suricata_validation=False)
    parent_decisions = [{"request_id": f"req_{i}", "label": "malicious", "alerted": True} for i in range(5)]
    parent_decisions += [{"request_id": f"req_{i}", "label": "malicious", "alerted": False} for i in range(5, 10)]
    parent_decisions += [{"request_id": f"ben_{i}", "label": "benign", "alerted": False} for i in range(10)]
    parent_metrics = {"total": 20, "tp": 5, "fp": 0, "tn": 10, "fn": 5, "tpr": 0.5, "fpr": 0.0, "f1": 0.6667, "decisions": parent_decisions}

    # Candidate loses req_0 and req_1 (regressions)
    cand_decisions = [{"request_id": f"req_{i}", "label": "malicious", "alerted": i in (2, 3, 4)} for i in range(10)]
    cand_decisions += [{"request_id": f"ben_{i}", "label": "benign", "alerted": False} for i in range(10)]
    cand_metrics = {"total": 20, "tp": 3, "fp": 0, "tn": 10, "fn": 7, "tpr": 0.3, "fpr": 0.0, "f1": 0.4615, "decisions": cand_decisions}

    decision = policy.evaluate_candidate(
        candidate_rule='alert http any any -> any any (msg:"Refined"; sid:9900002; rev:1;)',
        candidate_version=2,
        candidate_metrics=cand_metrics,
        parent_metrics=parent_metrics,
    )
    assert decision.accepted is False
    assert decision.gate_results["gate4_positive_preservation"] is False
    assert decision.regression_report.regression_count == 2
    assert decision.regression_report.tp_lost == 2


def test_recall_preserved_lower_fpr_accepted():
    """Recall preserved with lower FPR is accepted."""
    policy = AcceptancePolicy(min_true_positives=1, max_fpr=0.05, require_suricata_validation=False)
    parent_decisions = [{"request_id": f"req_{i}", "label": "malicious", "alerted": True} for i in range(5)]
    parent_decisions += [{"request_id": f"ben_{i}", "label": "benign", "alerted": i == 0} for i in range(10)]
    parent_metrics = {"total": 15, "tp": 5, "fp": 1, "tn": 9, "fn": 0, "tpr": 1.0, "fpr": 0.1, "f1": 0.909, "decisions": parent_decisions}

    # Candidate preserves all 5 malicious detections and removes the false positive
    cand_decisions = [{"request_id": f"req_{i}", "label": "malicious", "alerted": True} for i in range(5)]
    cand_decisions += [{"request_id": f"ben_{i}", "label": "benign", "alerted": False} for i in range(10)]
    cand_metrics = {"total": 15, "tp": 5, "fp": 0, "tn": 10, "fn": 0, "tpr": 1.0, "fpr": 0.0, "f1": 1.0, "decisions": cand_decisions}

    decision = policy.evaluate_candidate(
        candidate_rule='alert http any any -> any any (msg:"Refined"; sid:9900002; rev:1;)',
        candidate_version=2,
        candidate_metrics=cand_metrics,
        parent_metrics=parent_metrics,
    )
    assert decision.accepted is True
    assert decision.status == "ACCEPTED"
    assert decision.regression_report.fp_removed == 1
    assert decision.regression_report.tp_lost == 0
    assert decision.regression_report.budget_satisfied is True
