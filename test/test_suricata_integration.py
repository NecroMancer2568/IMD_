import shutil
import tempfile
import pytest
from pathlib import Path

from src.ids_agent.evaluator import evaluate_rule, parse_eve_alerts, metrics
from src.ids_agent.replay import replay
from src.ids_agent.validator import validate_rule


@pytest.mark.skipif(shutil.which("suricata") is None, reason="Suricata binary not available")
def test_suricata_validation_and_evaluation_integration():
    """
    End-to-end integration test with live Suricata:
    1. Validates rule syntax
    2. Synthesizes 4-request controlled PCAP (2 malicious, 2 benign)
    3. Evaluates Rule 1 (targets malicious request 1) -> TP=1, FN=1, FP=0, TN=2
    4. Evaluates Rule 2 (targets benign request 3) -> TP=0, FN=2, FP=1, TN=1
    5. Verifies exact mathematical confusion matrix sums
    """
    rule1 = 'alert http any any -> any any (msg:"Malicious SQL Injection"; http.uri; content:"/login_sqli"; sid:9900101; rev:1;)'
    rule2 = 'alert http any any -> any any (msg:"False positive on benign"; http.uri; content:"/common_page"; sid:9900102; rev:1;)'

    # 1. Validation test
    val1 = validate_rule(rule1)
    val2 = validate_rule(rule2)
    assert val1["valid"] is True
    assert val2["valid"] is True

    # 2. Synthetic PCAP with known ground truth
    rows = [
        {
            "dataset_id": 1,
            "raw": "GET /login_sqli?id=1 HTTP/1.1\r\nHost: localhost:8080\r\n\r\n",
            "label": "malicious",
            "split": "test",
            "method": "GET",
            "path": "/login_sqli",
        },
        {
            "dataset_id": 2,
            "raw": "GET /xss_attack?q=alert HTTP/1.1\r\nHost: localhost:8080\r\n\r\n",
            "label": "malicious",
            "split": "test",
            "method": "GET",
            "path": "/xss_attack",
        },
        {
            "dataset_id": 3,
            "raw": "GET /common_page HTTP/1.1\r\nHost: localhost:8080\r\n\r\n",
            "label": "benign",
            "split": "test",
            "method": "GET",
            "path": "/common_page",
        },
        {
            "dataset_id": 4,
            "raw": "GET /static/style.css HTTP/1.1\r\nHost: localhost:8080\r\n\r\n",
            "label": "benign",
            "split": "test",
            "method": "GET",
            "path": "/static/style.css",
        },
    ]

    with tempfile.TemporaryDirectory() as td:
        pcap_path = Path(td) / "integration.pcap"
        gt_path = Path(td) / "integration_gt.json"

        gt = replay(rows, pcap_path, gt_path)
        assert len(gt) == 4

        # 3. Evaluate Rule 1: matches request 1 only
        res1 = evaluate_rule(rule1, str(pcap_path), str(gt_path))
        assert res1["tp"] == 1
        assert res1["fn"] == 1
        assert res1["fp"] == 0
        assert res1["tn"] == 2
        assert res1["total"] == 4
        assert res1["precision"] == 1.0
        assert res1["recall"] == 0.5
        assert res1["f1"] == pytest.approx(2 / 3, 0.01)
        assert res1["alerts"] == 1

        # 4. Evaluate Rule 2: matches request 3 (benign) only
        res2 = evaluate_rule(rule2, str(pcap_path), str(gt_path))
        assert res2["tp"] == 0
        assert res2["fn"] == 2
        assert res2["fp"] == 1
        assert res2["tn"] == 1
        assert res2["total"] == 4
        assert res2["precision"] == 0.0
        assert res2["recall"] == 0.0
        assert res2["f1"] == 0.0
        assert res2["alerts"] == 1
