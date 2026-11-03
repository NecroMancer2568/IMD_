"""
Integration tests for the closed-loop refinement engine (Section 16.5).
"""

import json
from pathlib import Path
from src.ids_agent.acceptance import AcceptancePolicy
from src.ids_agent.refinement import CandidateHistoryTracker, RefinementEngine, RefinementMode


class MockDeterministicLLM:
    def __init__(self):
        self.call_count = 0

    def chat(self, system, prompt):
        self.call_count += 1
        import re
        m = re.search(r"sid:(\d+);", prompt)
        sid = m.group(1) if m else "9900001"
        if self.call_count == 1:
            # Initial rule: overly narrow path match
            return f'alert http 127.0.0.1 any -> 127.0.0.1 8080 (msg:"Initial Rule"; http.uri; content:"/login"; sid:{sid}; rev:1;)'
        else:
            # Refined rule: broader attack match with nocase
            return f'alert http 127.0.0.1 any -> 127.0.0.1 8080 (msg:"Refined Rule"; http.uri; content:"admin"; nocase; sid:{sid}; rev:2;)'

    def extract_rule(self, text):
        return text.strip()


def test_refinement_engine_end_to_end_cycle(tmp_path, monkeypatch):
    """
    Test complete refinement loop with deterministic mock components.
    """
    # Create fake discovery and acceptance traffic requests
    disc_reqs = [
        {"dataset_id": "disc_att_1", "label": "malicious", "method": "GET", "path": "/admin/panel", "uri": "/admin/panel", "research_partition": "attack_feedback_discovery", "semantic_validation_status": "verified_equivalent"},
        {"dataset_id": "disc_ben_1", "label": "benign", "method": "GET", "path": "/home", "uri": "/home", "research_partition": "benign_dev_discovery", "semantic_validation_status": "verified_equivalent"},
    ]
    acc_reqs = [
        {"dataset_id": "acc_att_1", "label": "malicious", "method": "GET", "path": "/admin/config", "uri": "/admin/config", "research_partition": "attack_feedback_acceptance", "semantic_validation_status": "verified_equivalent"},
        {"dataset_id": "acc_ben_1", "label": "benign", "method": "GET", "path": "/about", "uri": "/about", "research_partition": "benign_dev_acceptance", "semantic_validation_status": "verified_equivalent"},
    ]

    # Mock evaluate_rule in engine.py to return deterministic metrics based on rule content
    def mock_evaluate_rule(rule, pcap, ground_truth, suricata="suricata", target_sid=None, config=None):
        decisions = []
        tp = fp = tn = fn = 0
        for r in ground_truth:
            req_id = r.get("dataset_id") or r.get("request_id")
            label = r.get("label")
            path = r.get("path", "")
            # If rule has "admin" and path has "admin", alert!
            alerted = False
            if "content:\"admin\"" in rule and "admin" in path.lower():
                alerted = True
            elif "content:\"/login\"" in rule and "/login" in path:
                alerted = True

            if label == "malicious":
                if alerted:
                    tp += 1
                    dec = "TP"
                else:
                    fn += 1
                    dec = "FN"
            else:
                if alerted:
                    fp += 1
                    dec = "FP"
                else:
                    tn += 1
                    dec = "TN"

            decisions.append({
                "request_id": req_id,
                "label": label,
                "alerted": alerted,
                "decision": dec,
                "sids": [target_sid] if alerted and target_sid else [],
            })

        tot = tp + fp + tn + fn
        return {
            "tp": tp, "fp": fp, "tn": tn, "fn": fn, "total": tot,
            "accuracy": (tp + tn) / tot if tot else 0.0,
            "precision": tp / (tp + fp) if (tp + fp) else 0.0,
            "recall": tp / (tp + fn) if (tp + fn) else 0.0,
            "tpr": tp / (tp + fn) if (tp + fn) else 0.0,
            "fpr": fp / (fp + tn) if (fp + tn) else 0.0,
            "f1": (2 * tp) / (2 * tp + fp + fn) if (2 * tp + fp + fn) else 0.0,
            "decisions": decisions,
            "target_sid": target_sid,
        }

    monkeypatch.setattr("src.ids_agent.refinement.engine.evaluate_rule", mock_evaluate_rule)

    llm = MockDeterministicLLM()
    tracker = CandidateHistoryTracker(root_dir=str(tmp_path / "refinement"))
    policy = AcceptancePolicy(max_fpr=0.05, max_regression_rate=0.05, require_suricata_validation=False, min_true_positives=0)

    engine = RefinementEngine(
        llm=llm,
        rag=None,
        acceptance_policy=policy,
        history_tracker=tracker,
    )

    seed_req = {
        "dataset_id": "seed_01",
        "method": "GET",
        "path": "/admin/dashboard",
        "query": "",
        "body": "",
        "raw": "GET /admin/dashboard HTTP/1.1\r\n\r\n",
        "label": "malicious",
    }

    res = engine.run_refinement(
        seed_request=seed_req,
        discovery_requests=disc_reqs,
        discovery_pcap="mock_disc.pcap",
        acceptance_requests=acc_reqs,
        acceptance_pcap="mock_acc.pcap",
        mode=RefinementMode.E5_DUAL_SIDED_REGRESSION_SAFE,
        max_iterations=2,
    )

    assert res["status"] == "completed"
    assert res["accepted_rule"] is not None
    assert len(res["history"]) >= 2
    # The refined rule (v2) should have detected /admin/config on acceptance partition
    final_rule = res["accepted_rule"]
    assert "admin" in final_rule["rule_text"]
    assert final_rule["metrics"]["recall"] == 1.0
