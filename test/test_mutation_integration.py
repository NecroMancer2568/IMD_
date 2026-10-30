"""
End-to-end integration test for the mutation engine with PCAP replay and Suricata evaluation.
"""

import shutil
import tempfile
from pathlib import Path
import pytest

from src.ids_agent.mutation import MutationEngine, OperatorSplit
from src.ids_agent.replay import replay
from src.ids_agent.evaluator import evaluate_rule


def test_mutation_engine_end_to_end_pipeline():
    attack_parents = [
        {
            "dataset_id": "seed_001",
            "original_dataset_id": 1,
            "method": "GET",
            "path": "/tienda1/publico/anadir.jsp",
            "query": "id=2%2F&nombre=union%20select",
            "body": "",
            "headers": {"Host": "localhost:8080", "User-Agent": "Mozilla/5.0"},
            "raw": "GET /tienda1/publico/anadir.jsp?id=2%2F&nombre=union%20select HTTP/1.1\r\nHost: localhost:8080\r\nUser-Agent: Mozilla/5.0\r\n\r\n",
            "label": "malicious",
            "inferred_family": "sql_injection",
            "group_id": "grp_sqli_1",
        }
    ]

    benign_parents = [
        {
            "dataset_id": "benign_001",
            "original_dataset_id": 2,
            "method": "GET",
            "path": "/tienda1/publico/buscar.jsp",
            "query": "q=books",
            "body": "",
            "headers": {"Host": "localhost:8080"},
            "raw": "GET /tienda1/publico/buscar.jsp?q=books HTTP/1.1\r\nHost: localhost:8080\r\n\r\n",
            "label": "benign",
            "inferred_family": "benign",
            "group_id": "grp_benign_1",
        }
    ]

    engine = MutationEngine(random_seed=42)
    candidate_rule = 'alert http any any -> any any (msg:"Detect SQLi in URI"; http.uri; content:"anadir.jsp"; sid:9900001; rev:1;)'

    # 1. Generate rule-conditioned attack mutations
    muts, summary = engine.generate_attack_mutations(
        attack_parents,
        max_mutations_per_parent=3,
        operator_split=OperatorSplit.DEVELOPMENT,
        candidate_rule=candidate_rule,
        max_composition_depth=2,
    )
    assert len(muts) > 0
    assert summary["rule_conditioned"] is True
    assert summary["candidate_rule_sid"] == 9900001

    # 2. Generate benign near-misses
    nearmisses, nm_summary = engine.generate_benign_nearmisses(
        benign_parents,
        max_nearmisses_per_parent=2,
        candidate_rule=candidate_rule,
    )
    assert len(nearmisses) > 0

    # 3. Verify provenance and schema
    for m in muts:
        assert m.parent_id == "seed_001"
        assert m.candidate_rule_sid == 9900001
        assert m.expected_label == "malicious"
        assert m.original_value_hash != ""
        assert m.mutated_value_hash != ""
        assert m.semantic_validation_status in ["verified_equivalent", "conditionally_verified"]

    for nm in nearmisses:
        assert nm.parent_id == "benign_001"
        assert nm.expected_label == "benign"
        assert nm.semantic_validation_status == "verified_equivalent"

    # 4. Export to PCAP and evaluate with Suricata if binary is available
    if shutil.which("suricata"):
        all_samples = [m.to_dict() for m in muts] + [nm.to_dict() for nm in nearmisses]
        with tempfile.TemporaryDirectory() as td:
            pcap_path = Path(td) / "test_mut.pcap"
            gt_path = Path(td) / "test_gt.json"

            gt = replay(all_samples, pcap_path, gt_path)
            assert len(gt) == len(all_samples)

            # Evaluate candidate rule: checks for anadir.jsp in URI
            res = evaluate_rule(candidate_rule, str(pcap_path), str(gt_path))
            assert res["total"] == len(all_samples)
            # Attack mutations target anadir.jsp, so they should be detected as TP
            assert res["tp"] == len(muts)
            # Benign near-misses target buscar.jsp, so they should be TN
            assert res["tn"] == len(nearmisses)
            assert res["fp"] == 0
            assert res["fn"] == 0
            assert res["precision"] == 1.0
            assert res["recall"] == 1.0
            assert res["f1"] == 1.0
