"""
Unit and integration tests for Bootstrap Refinement (Step 6.6).
"""

import json
import pytest
from src.ids_agent.acceptance import AcceptancePolicy
from src.ids_agent.refinement import CandidateHistoryTracker, RefinementEngine, RefinementMode


class SequenceMockLLM:
    """
    Mock LLM that returns rules from a predefined sequence.
    """
    def __init__(self, rules_sequence):
        self.rules_sequence = rules_sequence
        self.call_count = 0
        self.prompts_received = []

    def chat(self, system, prompt):
        self.call_count += 1
        self.prompts_received.append(prompt)
        idx = min(self.call_count - 1, len(self.rules_sequence) - 1)
        return self.rules_sequence[idx]

    def extract_rule(self, text):
        return text.strip()


def mock_evaluator_factory(rules_tp_map):
    """
    Returns a mock evaluate_rule function that sets TP/FP based on rule substrings.
    """
    def mock_evaluate_rule(rule, pcap, ground_truth, suricata="suricata", target_sid=None, config=None):
        decisions = []
        # Find matching specification
        spec = {"tp": 0, "fp": 0}
        for sub, s in rules_tp_map.items():
            if sub in rule:
                spec = s
                break

        assigned_tp = 0
        assigned_fp = 0
        for r in ground_truth:
            req_id = r.get("dataset_id") or r.get("request_id")
            label = r.get("label")
            if label == "malicious":
                if assigned_tp < spec["tp"]:
                    assigned_tp += 1
                    dec = "TP"
                    alerted = True
                else:
                    dec = "FN"
                    alerted = False
            else:
                if assigned_fp < spec["fp"]:
                    assigned_fp += 1
                    dec = "FP"
                    alerted = True
                else:
                    dec = "TN"
                    alerted = False

            decisions.append({
                "request_id": req_id,
                "label": label,
                "alerted": alerted,
                "decision": dec,
                "sids": [target_sid] if alerted and target_sid else [],
            })

        tp = assigned_tp
        fp = assigned_fp
        fn = sum(1 for d in decisions if d["decision"] == "FN")
        tn = sum(1 for d in decisions if d["decision"] == "TN")
        tot = tp + fp + tn + fn
        return {
            "tp": tp, "fp": fp, "tn": tn, "fn": fn, "total": tot,
            "accuracy": (tp + tn) / tot if tot else 0.0,
            "precision": tp / (tp + fp) if (tp + fp) else 0.0,
            "recall": tp / (tp + fn) if (tp + fn) else 0.0,
            "tpr": tp / (tp + fn) if (tp + fn) else 0.0,
            "fpr": fp / (fp + tn) if (fp + tn) else 0.0,
            "f1": (2 * tp) / (2 * tp + fp + fn) if (2 * tp + fp + fn) else 0.0,
            "alerts": tp + fp,
            "decisions": decisions,
            "target_sid": target_sid,
        }

    return mock_evaluate_rule


@pytest.fixture
def sample_ground_truth():
    disc_reqs = [
        {"dataset_id": f"disc_att_{i}", "label": "malicious", "method": "GET", "path": "/tienda1/publico/anadir.jsp", "query": f"id={i}", "body": ""} for i in range(10)
    ] + [
        {"dataset_id": f"disc_ben_{i}", "label": "benign", "method": "GET", "path": "/tienda1/index.jsp", "query": "", "body": ""} for i in range(10)
    ]
    acc_reqs = [
        {"dataset_id": f"acc_att_{i}", "label": "malicious", "method": "GET", "path": "/tienda1/publico/anadir.jsp", "query": f"id={i}", "body": ""} for i in range(10)
    ] + [
        {"dataset_id": f"acc_ben_{i}", "label": "benign", "method": "GET", "path": "/tienda1/index.jsp", "query": "", "body": ""} for i in range(10)
    ]
    seed_req = {
        "dataset_id": "seed_01",
        "method": "POST",
        "path": "http://localhost:8080/tienda1/publico/anadir.jsp",
        "query": "",
        "body": "id=2&nombre=Jam%F3n",
        "raw": "POST /tienda1/publico/anadir.jsp HTTP/1.1\r\n\r\nid=2&nombre=Jam%F3n",
        "label": "malicious",
    }
    return disc_reqs, acc_reqs, seed_req


@pytest.mark.parametrize("mode", [
    RefinementMode.E1_BASELINE_FEEDBACK,
    RefinementMode.E2_ATTACK_COUNTEREXAMPLES,
    RefinementMode.E3_BENIGN_COUNTEREXAMPLES,
    RefinementMode.E4_DUAL_SIDED_COUNTEREXAMPLES,
    RefinementMode.E5_DUAL_SIDED_REGRESSION_SAFE,
])
def test_zero_tp_v1_does_not_terminate_refinement_modes(tmp_path, monkeypatch, sample_ground_truth, mode):
    """
    Test requirement: Zero-TP v1 does NOT terminate E1-E5.
    Candidate v1 has TP=0, then Candidate v2 achieves TP=5 and becomes incumbent.
    """
    disc_reqs, acc_reqs, seed_req = sample_ground_truth
    rules = [
        'alert http 127.0.0.1 any -> 127.0.0.1 8080 (msg:"v1 zero tp"; http.method; content:"POST"; http.uri; content:"/anadir.jsp"; sid:9900001; rev:1;)',
        'alert http 127.0.0.1 any -> 127.0.0.1 8080 (msg:"v2 good tp"; http.uri; content:"/anadir.jsp"; sid:9900001; rev:2;)',
    ]
    # Map rule substring to detection behavior: v1 has 0 TP, v2 has 5 TP
    mock_eval = mock_evaluator_factory({"v1": {"tp": 0, "fp": 0}, "v2": {"tp": 5, "fp": 0}})
    monkeypatch.setattr("src.ids_agent.refinement.engine.evaluate_rule", mock_eval)

    llm = SequenceMockLLM(rules)
    tracker = CandidateHistoryTracker(root_dir=str(tmp_path / "refinement"))
    policy = AcceptancePolicy(max_fpr=0.05, max_regression_rate=0.05, require_suricata_validation=False, min_true_positives=1)

    engine = RefinementEngine(
        llm=llm,
        rag=None,
        acceptance_policy=policy,
        history_tracker=tracker,
    )

    res = engine.run_refinement(
        seed_request=seed_req,
        discovery_requests=disc_reqs,
        discovery_pcap="mock_disc.pcap",
        acceptance_requests=acc_reqs,
        acceptance_pcap="mock_acc.pcap",
        mode=mode,
        max_iterations=1,
    )

    assert res["status"] == "completed"
    assert res["accepted_rule"] is not None
    assert "v2 good tp" in res["accepted_rule"]["rule_text"]
    assert res["accepted_rule"]["metrics"]["tp"] == 5
    # Verify candidate history records v1 as unaccepted bootstrap candidate
    history = res["history"]
    assert len(history) == 2
    assert history[0]["accepted"] is False
    expected_no_parent_reg = {
        "comparison_status": "not_applicable_no_parent",
        "compared_to_candidate_id": None,
        "tp_gained": None,
        "tp_lost": None,
        "fp_gained": None,
        "fp_removed": None,
        "regression_rate": None,
        "budget_satisfied": None,
    }
    assert history[0]["regression_metrics"] == expected_no_parent_reg
    assert history[1]["accepted"] is True


def test_e0_does_not_refine_on_zero_tp(tmp_path, monkeypatch, sample_ground_truth):
    """
    Test requirement: E0 does NOT perform empirical refinement when v1 is rejected.
    """
    disc_reqs, acc_reqs, seed_req = sample_ground_truth
    rules = [
        'alert http 127.0.0.1 any -> 127.0.0.1 8080 (msg:"v1 zero tp"; http.method; content:"POST"; http.uri; content:"/anadir.jsp"; sid:9900001; rev:1;)',
        'alert http 127.0.0.1 any -> 127.0.0.1 8080 (msg:"v2 unused"; http.uri; content:"/anadir.jsp"; sid:9900001; rev:2;)',
    ]
    mock_eval = mock_evaluator_factory({"v1": {"tp": 0, "fp": 0}})
    monkeypatch.setattr("src.ids_agent.refinement.engine.evaluate_rule", mock_eval)

    llm = SequenceMockLLM(rules)
    tracker = CandidateHistoryTracker(root_dir=str(tmp_path / "refinement"))
    policy = AcceptancePolicy(max_fpr=0.05, max_regression_rate=0.05, require_suricata_validation=False, min_true_positives=1)

    engine = RefinementEngine(
        llm=llm,
        rag=None,
        acceptance_policy=policy,
        history_tracker=tracker,
    )

    res = engine.run_refinement(
        seed_request=seed_req,
        discovery_requests=disc_reqs,
        discovery_pcap="mock_disc.pcap",
        acceptance_requests=acc_reqs,
        acceptance_pcap="mock_acc.pcap",
        mode=RefinementMode.E0_ZERO_SHOT,
        max_iterations=5,
    )

    assert res["status"] == "no_valid_incumbent"
    assert res["accepted_rule"] is None
    assert len(res["history"]) == 1
    assert llm.call_count == 1  # No refinement iterations called


def test_budget_exhaustion_produces_no_valid_incumbent(tmp_path, monkeypatch, sample_ground_truth):
    """
    Test requirement: Exhaustion of 5 empirical rounds without valid candidate produces no_valid_incumbent.
    Candidate lineage: v1 -> v2 -> v3 -> v4 -> v5 -> v6.
    """
    disc_reqs, acc_reqs, seed_req = sample_ground_truth
    # 6 rules all with TP=0, but each has a distinct semantic predicate to avoid no-op stalling
    rules = [
        f'alert http 127.0.0.1 any -> 127.0.0.1 8080 (msg:"v{i} zero tp"; http.method; content:"POST"; http.uri; content:"/anadir{i}.jsp"; sid:9900001; rev:{i};)'
        for i in range(1, 10)
    ]
    mock_eval = mock_evaluator_factory({"zero tp": {"tp": 0, "fp": 0}})
    monkeypatch.setattr("src.ids_agent.refinement.engine.evaluate_rule", mock_eval)

    llm = SequenceMockLLM(rules)
    tracker = CandidateHistoryTracker(root_dir=str(tmp_path / "refinement"))
    policy = AcceptancePolicy(max_fpr=0.05, max_regression_rate=0.05, require_suricata_validation=False, min_true_positives=1)

    engine = RefinementEngine(
        llm=llm,
        rag=None,
        acceptance_policy=policy,
        history_tracker=tracker,
    )

    res = engine.run_refinement(
        seed_request=seed_req,
        discovery_requests=disc_reqs,
        discovery_pcap="mock_disc.pcap",
        acceptance_requests=acc_reqs,
        acceptance_pcap="mock_acc.pcap",
        mode=RefinementMode.E5_DUAL_SIDED_REGRESSION_SAFE,
        max_iterations=5,
    )

    assert res["status"] == "no_valid_incumbent"
    assert res["accepted_rule"] is None
    assert res["iterations_completed"] == 5
    # Total candidates in history: 1 (initial v1) + 5 (refinement iterations v2..v6) = 6 candidates
    assert len(res["history"]) == 6
    expected_no_parent_reg = {
        "comparison_status": "not_applicable_no_parent",
        "compared_to_candidate_id": None,
        "tp_gained": None,
        "tp_lost": None,
        "fp_gained": None,
        "fp_removed": None,
        "regression_rate": None,
        "budget_satisfied": None,
    }
    for c in res["history"]:
        assert c["accepted"] is False
        assert c["regression_metrics"] == expected_no_parent_reg


def test_bootstrap_feedback_prompts_contain_empirical_reasons(tmp_path, monkeypatch, sample_ground_truth):
    """
    Test requirement: Feedback generated during bootstrap refinement contains actionable rejection reasons.
    """
    disc_reqs, acc_reqs, seed_req = sample_ground_truth
    rules = [
        'alert http 127.0.0.1 any -> 127.0.0.1 8080 (msg:"v1 zero tp"; http.method; content:"POST"; http.uri; content:"/anadir.jsp"; sid:9900001; rev:1;)',
        'alert http 127.0.0.1 any -> 127.0.0.1 8080 (msg:"v2 good tp"; http.uri; content:"/anadir.jsp"; sid:9900001; rev:2;)',
    ]
    mock_eval = mock_evaluator_factory({"v1": {"tp": 0, "fp": 0}, "v2": {"tp": 5, "fp": 0}})
    monkeypatch.setattr("src.ids_agent.refinement.engine.evaluate_rule", mock_eval)

    llm = SequenceMockLLM(rules)
    tracker = CandidateHistoryTracker(root_dir=str(tmp_path / "refinement"))
    policy = AcceptancePolicy(max_fpr=0.05, max_regression_rate=0.05, require_suricata_validation=False, min_true_positives=1)

    engine = RefinementEngine(
        llm=llm,
        rag=None,
        acceptance_policy=policy,
        history_tracker=tracker,
    )

    res = engine.run_refinement(
        seed_request=seed_req,
        discovery_requests=disc_reqs,
        discovery_pcap="mock_disc.pcap",
        acceptance_requests=acc_reqs,
        acceptance_pcap="mock_acc.pcap",
        mode=RefinementMode.E5_DUAL_SIDED_REGRESSION_SAFE,
        max_iterations=5,
    )

    assert len(llm.prompts_received) >= 2
    ref_prompt = llm.prompts_received[1]
    assert "BOOTSTRAP REFINEMENT (NO INCUMBENT ESTABLISHED)" in ref_prompt
    assert "Previous candidate was rejected" in ref_prompt


def test_two_consecutive_noops_terminate_with_stalled_status(tmp_path, monkeypatch, sample_ground_truth):
    """
    Test Step 6.8: Two consecutive no-ops terminate refinement with status 'refinement_stalled_noop'.
    """
    disc_reqs, acc_reqs, seed_req = sample_ground_truth
    # Candidate v1, v2 (new), v3 (noop of v2), v4 (noop of v3)
    rules = [
        'alert http 127.0.0.1 any -> 127.0.0.1 8080 (msg:"v1"; http.method; content:"POST"; http.uri; content:"/anadir.jsp"; sid:9900001; rev:1;)',
        'alert http 127.0.0.1 any -> 127.0.0.1 8080 (msg:"v2 changed"; http.method; content:"POST"; http.uri; content:"/anadir_new.jsp"; sid:9900001; rev:2;)',
        'alert http 127.0.0.1 any -> 127.0.0.1 8080 (msg:"v3 noop"; http.method; content:"POST"; http.uri; content:"/anadir_new.jsp"; sid:9900001; rev:3;)',
        'alert http 127.0.0.1 any -> 127.0.0.1 8080 (msg:"v4 noop"; http.method; content:"POST"; http.uri; content:"/anadir_new.jsp"; sid:9900001; rev:4;)',
    ]
    mock_eval = mock_evaluator_factory({"anadir": {"tp": 0, "fp": 0}})
    monkeypatch.setattr("src.ids_agent.refinement.engine.evaluate_rule", mock_eval)

    llm = SequenceMockLLM(rules)
    tracker = CandidateHistoryTracker(root_dir=str(tmp_path / "refinement"))
    policy = AcceptancePolicy(max_fpr=0.05, max_regression_rate=0.05, require_suricata_validation=False, min_true_positives=1)

    engine = RefinementEngine(
        llm=llm,
        rag=None,
        acceptance_policy=policy,
        history_tracker=tracker,
    )

    res = engine.run_refinement(
        seed_request=seed_req,
        discovery_requests=disc_reqs,
        discovery_pcap="mock_disc.pcap",
        acceptance_requests=acc_reqs,
        acceptance_pcap="mock_acc.pcap",
        mode=RefinementMode.E5_DUAL_SIDED_REGRESSION_SAFE,
        max_iterations=5,
    )

    assert res["status"] == "refinement_stalled_noop"
    # Should terminate after 2 consecutive noops (at iteration 3, candidate v4)
    assert res["iterations_completed"] == 3


def test_partition_metrics_recording(tmp_path, monkeypatch, sample_ground_truth):
    """
    Test Step 6.7: CandidateRule stores discovery_metrics and acceptance_metrics separately.
    """
    disc_reqs, acc_reqs, seed_req = sample_ground_truth
    # Align seed_req method with rules (GET)
    seed_req = dict(seed_req)
    seed_req["method"] = "GET"
    rules = [
        'alert http 127.0.0.1 any -> 127.0.0.1 8080 (msg:"v1"; http.method; content:"GET"; http.uri; content:"/tienda1/publico/autenticar.jsp"; sid:9900001; rev:1;)',
        'alert http 127.0.0.1 any -> 127.0.0.1 8080 (msg:"v2"; http.method; content:"GET"; http.uri; content:"/tienda1/publico/autenticar.jsp"; http.uri; content:"modo=entrar"; sid:9900001; rev:2;)',
    ]
    # In discovery partition, return 3 TP; in acceptance, return 4 TP
    def mock_eval(rule, pcap, ground_truth, suricata="suricata", target_sid=None, config=None):
        if "discovery" in str(pcap):
            return {"tp": 3, "fp": 0, "tn": 10, "fn": 2, "recall": 0.6, "fpr": 0.0, "f1": 0.75, "decisions": []}
        else:
            return {"tp": 4, "fp": 0, "tn": 10, "fn": 1, "recall": 0.8, "fpr": 0.0, "f1": 0.88, "decisions": [
                {"dataset_id": "r1", "label": "malicious", "alerted": True}
            ]}

    monkeypatch.setattr("src.ids_agent.refinement.engine.evaluate_rule", mock_eval)

    llm = SequenceMockLLM(rules)
    tracker = CandidateHistoryTracker(root_dir=str(tmp_path / "refinement"))
    policy = AcceptancePolicy(max_fpr=0.05, max_regression_rate=0.05, require_suricata_validation=False, min_true_positives=1)

    engine = RefinementEngine(
        llm=llm,
        rag=None,
        acceptance_policy=policy,
        history_tracker=tracker,
    )

    res = engine.run_refinement(
        seed_request=seed_req,
        discovery_requests=disc_reqs,
        discovery_pcap="mock_discovery.pcap",
        acceptance_requests=acc_reqs,
        acceptance_pcap="mock_acceptance.pcap",
        mode=RefinementMode.E1_BASELINE_FEEDBACK,
        max_iterations=1,
    )

    history = res["history"]
    print("History cand count:", len(history))
    for idx, c in enumerate(history):
        print(f"Cand {idx}: {c}")
    assert len(history) >= 2
    v2_cand = history[1].to_dict() if hasattr(history[1], "to_dict") else history[1]
    assert v2_cand["discovery_metrics"] is not None
    assert v2_cand["discovery_metrics"]["tp"] == 3
    assert v2_cand["acceptance_metrics"]["tp"] == 4
    assert v2_cand["feedback_source_partition"] == "discovery"
    assert v2_cand["evaluation_partition"] == "discovery"
    assert v2_cand["candidate_semantic_fingerprint"] != ""


def test_step6_9_candidate_accounting_and_noop_incumbent_retention(tmp_path, sample_ground_truth, monkeypatch):
    """
    Step 6.9 Part A & F Test:
    1. Initial Candidate v1 has regression_metrics with 'not_applicable_no_parent' and null fields.
    2. Candidate v2 is accepted as initial incumbent.
    3. Candidate v3 is a no-op mutation repeating v2's semantics:
       - Must NOT replace v2 as incumbent.
       - new_cand.accepted is False.
       - new_cand.candidate_promoted is False.
       - new_cand.incumbent_retained is True.
       - new_cand.promotion_status is 'no_op_retained_incumbent'.
       - new_cand.incumbent_candidate_id matches v2's candidate_id.
    4. Generalization validation status is correctly distinguished.
    """
    disc_reqs, acc_reqs, seed_req = sample_ground_truth
    seed_req = dict(seed_req)
    seed_req["method"] = "GET"

    # v1: 0 TP (rejected)
    # v2: 3 TP (promoted to incumbent)
    # v3: same semantics as v2 (only metadata changes, e.g., rev/msg) -> no-op mutation
    # v4: 4 TP (promoted new incumbent)
    v1_rule = 'alert http 127.0.0.1 any -> 127.0.0.1 8080 (msg:"v1 initial"; http.method; content:"GET"; http.uri; content:"/nonexistent"; sid:9900001; rev:1;)'
    v2_rule = 'alert http 127.0.0.1 any -> 127.0.0.1 8080 (msg:"v2 good"; http.method; content:"GET"; http.uri; content:"/tienda1/publico/autenticar.jsp"; sid:9900001; rev:2;)'
    v3_rule = 'alert http 127.0.0.1 any -> 127.0.0.1 8080 (msg:"v3 noop duplicate"; http.method; content:"GET"; http.uri; content:"/tienda1/publico/autenticar.jsp"; sid:9900001; rev:3;)'
    v4_rule = 'alert http 127.0.0.1 any -> 127.0.0.1 8080 (msg:"v4 improved"; http.method; content:"GET"; http.uri; content:"/tienda1/publico/autenticar.jsp"; http.uri; content:"modo=entrar"; sid:9900001; rev:4;)'

    rules_sequence = [v1_rule, v2_rule, v3_rule, v4_rule]

    rules_spec = {
        "/nonexistent": {"tp": 0, "fp": 0},
        "modo=entrar": {"tp": 4, "fp": 0},
        "/tienda1/publico/autenticar.jsp": {"tp": 3, "fp": 0},
    }

    mock_eval = mock_evaluator_factory(rules_spec)
    monkeypatch.setattr("src.ids_agent.refinement.engine.evaluate_rule", mock_eval)

    llm = SequenceMockLLM(rules_sequence)
    tracker = CandidateHistoryTracker(root_dir=str(tmp_path / "refinement_step6_9"))
    policy = AcceptancePolicy(max_fpr=0.05, max_regression_rate=0.05, require_suricata_validation=False, min_true_positives=1)

    engine = RefinementEngine(
        llm=llm,
        rag=None,
        acceptance_policy=policy,
        history_tracker=tracker,
    )

    res = engine.run_refinement(
        seed_request=seed_req,
        discovery_requests=disc_reqs,
        discovery_pcap="mock_discovery.pcap",
        acceptance_requests=acc_reqs,
        acceptance_pcap="mock_acceptance.pcap",
        mode=RefinementMode.E2_ATTACK_COUNTEREXAMPLES,
        max_iterations=3,
    )

    history = res["history"]
    assert len(history) == 4

    # 1. Candidate v1 check
    c1 = history[0]
    assert c1["iteration"] == 0
    assert c1["parent_candidate_id"] is None
    assert c1["accepted"] is False
    assert c1["candidate_promoted"] is False
    assert c1["promotion_status"] == "rejected_on_discovery"
    reg1 = c1["regression_metrics"]
    assert reg1["comparison_status"] == "not_applicable_no_parent"
    assert reg1["compared_to_candidate_id"] is None
    assert reg1["tp_gained"] is None
    assert reg1["regression_rate"] is None

    # 2. Candidate v2 check (promoted bootstrap incumbent)
    c2 = history[1]
    print("C2 details:", c2.get("rejection_reason"), c2.get("accepted"), c2.get("evaluation_status"), c2.get("syntax_valid"))
    assert c2["iteration"] == 1
    assert c2["accepted"] is True
    assert c2["candidate_promoted"] is True
    assert c2["promotion_status"] == "promoted_bootstrap_incumbent"
    assert c2["incumbent_candidate_id"] == c2["candidate_id"]
    assert c2["incumbent_retained"] is False

    # 3. Candidate v3 check (No-op mutation repeating v2 semantics)
    c3 = history[2]
    assert c3["iteration"] == 2
    assert c3["is_no_op_mutation"] is True
    assert c3["accepted"] is False
    assert c3["candidate_promoted"] is False
    assert c3["incumbent_retained"] is True
    assert c3["promotion_status"] == "no_op_retained_incumbent"
    assert c3["incumbent_candidate_id"] == c2["candidate_id"]

    # 4. Candidate v4 check (promoted new incumbent)
    c4 = history[3]
    assert c4["iteration"] == 3
    assert c4["accepted"] is True
    assert c4["candidate_promoted"] is True
    assert c4["promotion_status"] == "promoted_new_incumbent"
    assert c4["incumbent_candidate_id"] == c4["candidate_id"]
    assert c4["incumbent_retained"] is False
    assert c4["regression_metrics"]["comparison_status"] == "paired_comparison_with_parent"
    assert c4["regression_metrics"]["compared_to_candidate_id"] == c2["candidate_id"]

    # 5. Accepted final rule check
    accepted = res["accepted_rule"]
    assert accepted is not None
    assert accepted["candidate_id"] == c4["candidate_id"]
    assert accepted["generalization_validation_status"] == "generalization_validation_of_accepted_incumbent"

