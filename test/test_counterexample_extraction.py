"""
Unit tests for counterexample extraction (Section 16.1).
"""

import pytest
from src.ids_agent.counterexamples.extraction import CounterexampleExtractor
from src.ids_agent.counterexamples.schemas import CounterexampleType


def test_malicious_unalerted_becomes_fn():
    requests = [{
        "dataset_id": "req_001",
        "label": "malicious",
        "method": "GET",
        "path": "/attack",
        "research_partition": "attack_feedback_discovery",
        "semantic_validation_status": "verified_equivalent",
    }]
    metrics = {
        "decisions": [{
            "request_id": "req_001",
            "label": "malicious",
            "alerted": False,
            "decision": "FN",
            "sids": [],
        }]
    }
    extractor = CounterexampleExtractor()
    extracted = extractor.extract(requests, metrics, 'alert http any any -> any any (msg:"Test"; sid:9900001; rev:1;)')
    assert len(extracted["missed_attacks"]) == 1
    ce = extracted["missed_attacks"][0]
    assert ce.counterexample_type == CounterexampleType.MISSED_ATTACK
    assert ce.request_id == "req_001"
    assert ce.observed_alert is False


def test_benign_alerted_becomes_fp():
    requests = [{
        "dataset_id": "req_002",
        "label": "benign",
        "method": "GET",
        "path": "/normal",
        "research_partition": "benign_dev_discovery",
        "semantic_validation_status": "verified_equivalent",
    }]
    metrics = {
        "decisions": [{
            "request_id": "req_002",
            "label": "benign",
            "alerted": True,
            "decision": "FP",
            "sids": [9900001],
        }]
    }
    extractor = CounterexampleExtractor()
    extracted = extractor.extract(requests, metrics, 'alert http any any -> any any (msg:"Test"; sid:9900001; rev:1;)')
    assert len(extracted["benign_false_positives"]) == 1
    ce = extracted["benign_false_positives"][0]
    assert ce.counterexample_type == CounterexampleType.BENIGN_FALSE_POSITIVE
    assert ce.request_id == "req_002"
    assert ce.observed_alert is True


def test_malicious_alerted_becomes_anchor():
    requests = [{
        "dataset_id": "req_003",
        "label": "malicious",
        "method": "POST",
        "path": "/login",
        "research_partition": "attack_feedback_discovery",
        "semantic_validation_status": "verified_equivalent",
    }]
    metrics = {
        "decisions": [{
            "request_id": "req_003",
            "label": "malicious",
            "alerted": True,
            "decision": "TP",
            "sids": [9900001],
        }]
    }
    extractor = CounterexampleExtractor()
    extracted = extractor.extract(requests, metrics, 'alert http any any -> any any (msg:"Test"; sid:9900001; rev:1;)')
    assert len(extracted["successful_anchors"]) == 1
    ce = extracted["successful_anchors"][0]
    assert ce.counterexample_type == CounterexampleType.SUCCESSFUL_ANCHOR
    assert ce.request_id == "req_003"
    assert ce.observed_alert is True


def test_unverified_mutations_excluded():
    requests = [{
        "dataset_id": "req_unverified",
        "label": "malicious",
        "method": "GET",
        "path": "/attack",
        "research_partition": "attack_feedback_discovery",
        "semantic_validation_status": "requires_manual_review",
    }]
    metrics = {
        "decisions": [{
            "request_id": "req_unverified",
            "label": "malicious",
            "alerted": False,
            "decision": "FN",
            "sids": [],
        }]
    }
    extractor = CounterexampleExtractor()
    extracted = extractor.extract(requests, metrics, 'alert http any any -> any any (msg:"Test"; sid:9900001; rev:1;)')
    assert len(extracted["missed_attacks"]) == 0


def test_holdout_guard_raises_on_holdout_partition():
    requests = [{
        "dataset_id": "req_leak",
        "label": "malicious",
        "method": "GET",
        "path": "/attack",
        "research_partition": "attack_holdout",
        "semantic_validation_status": "verified_equivalent",
    }]
    metrics = {
        "decisions": [{
            "request_id": "req_leak",
            "label": "malicious",
            "alerted": False,
            "decision": "FN",
            "sids": [],
        }]
    }
    extractor = CounterexampleExtractor(strict_holdout_guard=True)
    with pytest.raises(AssertionError, match="HOLDOUT LEAKAGE DETECTED"):
        extractor.extract(requests, metrics, 'alert http any any -> any any (msg:"Test"; sid:9900001; rev:1;)')


def test_provenance_preservation():
    requests = [{
        "dataset_id": "mut_123",
        "parent_id": "csic_0042",
        "group_id": "grp_abc",
        "mutation_operator": "case_variation_sql",
        "operator_split": "development",
        "mutation_parameters": {"casing": "alternating"},
        "label": "malicious",
        "method": "POST",
        "path": "/edit",
        "body": "user=admin",
        "research_partition": "attack_feedback_discovery",
        "semantic_validation_status": "verified_equivalent",
    }]
    metrics = {
        "decisions": [{
            "request_id": "mut_123",
            "label": "malicious",
            "alerted": False,
            "decision": "FN",
            "sids": [],
        }]
    }
    extractor = CounterexampleExtractor()
    extracted = extractor.extract(requests, metrics, 'alert http any any -> any any (msg:"Test"; sid:9900001; rev:1;)')
    ce = extracted["missed_attacks"][0]
    assert ce.parent_id == "csic_0042"
    assert ce.parent_group_id == "grp_abc"
    assert ce.mutation_operator == "case_variation_sql"
    assert ce.operator_split == "development"
    assert ce.mutation_parameters == {"casing": "alternating"}
