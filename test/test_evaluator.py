import json
import tempfile
import pytest
from pathlib import Path

from src.ids_agent.evaluator import (
    _flow_key,
    extract_sid_from_rule,
    load_ground_truth,
    parse_eve_alerts,
    metrics,
    evaluate_rule,
)


def test_flow_key_canonicalization():
    k1 = _flow_key("127.0.0.1", "10001", "127.0.0.1", "8080", "TCP")
    k2 = _flow_key("127.0.0.1", 10001, "127.0.0.1", 8080, "tcp")
    assert k1 == k2
    assert k1 == ("127.0.0.1", 10001, "127.0.0.1", 8080, "tcp")


def test_extract_sid():
    assert extract_sid_from_rule('alert http any any -> any any (msg:"test"; sid:9900012; rev:1;)') == 9900012
    assert extract_sid_from_rule('alert http any any -> any any (msg:"test"; sid: 12345 ;)') == 12345
    assert extract_sid_from_rule('alert http any any -> any any (msg:"no sid";)') is None
    assert extract_sid_from_rule("") is None


def test_load_ground_truth_formats():
    # 1. Dict fixture format
    gt_dict = {"req1": "malicious", "req2": "benign"}
    loaded = load_ground_truth(gt_dict)
    assert len(loaded) == 2
    assert loaded[0]["request_id"] == "req1"
    assert loaded[0]["label"] == "malicious"
    assert loaded[1]["request_id"] == "req2"
    assert loaded[1]["label"] == "benign"

    # 2. Structured JSON format
    structured = {
        "version": 3,
        "requests": [
            {
                "request_id": 101,
                "source_ip": "127.0.0.1",
                "source_port": 20001,
                "destination_ip": "127.0.0.1",
                "destination_port": 8080,
                "protocol": "tcp",
                "label": "malicious",
            },
            {
                "request_id": 102,
                "source_ip": "127.0.0.1",
                "source_port": 20002,
                "destination_ip": "127.0.0.1",
                "destination_port": 8080,
                "protocol": "tcp",
                "label": "benign",
            },
        ],
    }
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
        f.write(json.dumps(structured))
        f_path = f.name

    try:
        loaded_json = load_ground_truth(f_path)
        assert len(loaded_json) == 2
        assert loaded_json[0]["flow_key"] == ("127.0.0.1", 20001, "127.0.0.1", 8080, "tcp")
    finally:
        Path(f_path).unlink(missing_ok=True)


def test_load_ground_truth_rejects_duplicate_tuples():
    dup = [
        {
            "request_id": 1,
            "source_ip": "127.0.0.1",
            "source_port": 20001,
            "destination_ip": "127.0.0.1",
            "destination_port": 8080,
            "label": "malicious",
        },
        {
            "request_id": 2,
            "source_ip": "127.0.0.1",
            "source_port": 20001,
            "destination_ip": "127.0.0.1",
            "destination_port": 8080,
            "label": "benign",
        },
    ]
    with pytest.raises(ValueError, match="Duplicate network-flow tuple"):
        load_ground_truth(dup)


def test_metrics_controlled_fixture():
    """
    Independent test fixture:
    - 2 malicious requests (1 detected, 1 missed)
    - 2 benign requests (1 false positive, 1 true negative)
    Expected: TP=1, FN=1, FP=1, TN=1, Accuracy=0.5, Precision=0.5, Recall=0.5, F1=0.5
    """
    gt = [
        {"request_id": 1, "label": "malicious", "source_ip": "127.0.0.1", "source_port": 10001, "destination_ip": "127.0.0.1", "destination_port": 8080},
        {"request_id": 2, "label": "malicious", "source_ip": "127.0.0.1", "source_port": 10002, "destination_ip": "127.0.0.1", "destination_port": 8080},
        {"request_id": 3, "label": "benign", "source_ip": "127.0.0.1", "source_port": 10003, "destination_ip": "127.0.0.1", "destination_port": 8080},
        {"request_id": 4, "label": "benign", "source_ip": "127.0.0.1", "source_port": 10004, "destination_ip": "127.0.0.1", "destination_port": 8080},
    ]

    # Flow 1 (malicious) and Flow 3 (benign) triggered alerts for SID 9001
    k1 = ("127.0.0.1", 10001, "127.0.0.1", 8080, "tcp")
    k3 = ("127.0.0.1", 10003, "127.0.0.1", 8080, "tcp")

    alerts = {
        k1: [{"sid": 9001, "msg": "Test Alert"}],
        k3: [{"sid": 9001, "msg": "Test Alert"}],
    }

    res = metrics(gt, alerts, target_sid=9001)

    assert res["tp"] == 1
    assert res["fn"] == 1
    assert res["fp"] == 1
    assert res["tn"] == 1
    assert res["total"] == 4
    assert res["tp"] + res["fp"] + res["tn"] + res["fn"] == 4
    assert res["accuracy"] == 0.5
    assert res["precision"] == 0.5
    assert res["recall"] == 0.5
    assert res["fpr"] == 0.5
    assert res["f1"] == 0.5


def test_per_sid_attribution():
    """
    Verify that an alert for SID A is NOT credited to SID B.
    """
    gt = [
        {"request_id": 1, "label": "malicious", "source_ip": "127.0.0.1", "source_port": 10001, "destination_ip": "127.0.0.1", "destination_port": 8080},
        {"request_id": 2, "label": "benign", "source_ip": "127.0.0.1", "source_port": 10002, "destination_ip": "127.0.0.1", "destination_port": 8080},
    ]

    k1 = ("127.0.0.1", 10001, "127.0.0.1", 8080, "tcp")

    # Flow 1 alerted with SID 1111 (Rule A), but we are evaluating Rule B (SID 2222)
    alerts = {
        k1: [{"sid": 1111, "msg": "Rule A"}],
    }

    # Evaluating Rule B (SID 2222): should NOT detect Flow 1!
    res_b = metrics(gt, alerts, target_sid=2222)
    assert res_b["tp"] == 0
    assert res_b["fn"] == 1
    assert res_b["fp"] == 0
    assert res_b["tn"] == 1

    # Evaluating Rule A (SID 1111): should detect Flow 1!
    res_a = metrics(gt, alerts, target_sid=1111)
    assert res_a["tp"] == 1
    assert res_a["fn"] == 0
    assert res_a["fp"] == 0
    assert res_a["tn"] == 1


def test_alert_deduplication():
    """
    Verify that multiple alerts for the same request count as exactly 1 detection.
    """
    gt = [
        {"request_id": 1, "label": "malicious", "source_ip": "127.0.0.1", "source_port": 10001, "destination_ip": "127.0.0.1", "destination_port": 8080},
    ]
    k1 = ("127.0.0.1", 10001, "127.0.0.1", 8080, "tcp")

    # 5 duplicate alerts for SID 9001 on the same flow
    alerts = {
        k1: [{"sid": 9001, "msg": "Alert"} for _ in range(5)],
    }

    res = metrics(gt, alerts, target_sid=9001)
    assert res["tp"] == 1
    assert res["fn"] == 0
    assert res["total"] == 1


def test_zero_alerts_handling():
    gt = [
        {"request_id": 1, "label": "malicious", "source_ip": "127.0.0.1", "source_port": 10001, "destination_ip": "127.0.0.1", "destination_port": 8080},
        {"request_id": 2, "label": "benign", "source_ip": "127.0.0.1", "source_port": 10002, "destination_ip": "127.0.0.1", "destination_port": 8080},
    ]
    alerts = {}

    res = metrics(gt, alerts, target_sid=9001)
    assert res["tp"] == 0
    assert res["fn"] == 1
    assert res["fp"] == 0
    assert res["tn"] == 1
    assert res["precision"] == 0.0
    assert res["recall"] == 0.0
    assert res["f1"] == 0.0
    assert res["total"] == 2


def test_parse_eve_alerts_file():
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
        # Valid alert
        f.write(json.dumps({
            "event_type": "alert",
            "src_ip": "127.0.0.1",
            "src_port": 10001,
            "dest_ip": "127.0.0.1",
            "dest_port": 8080,
            "proto": "TCP",
            "alert": {"signature_id": 9001, "signature": "Test Alert"},
            "flow_id": 123456,
        }) + "\n")
        # Non-alert event (http)
        f.write(json.dumps({
            "event_type": "http",
            "src_ip": "127.0.0.1",
            "src_port": 10001,
            "dest_ip": "127.0.0.1",
            "dest_port": 8080,
        }) + "\n")
        # Malformed JSON line
        f.write("CORRUPT_JSON_LINE\n")
        f_path = f.name

    try:
        alerts, total_alerts, malformed = parse_eve_alerts(f_path)
        assert total_alerts == 1
        assert malformed == 1
        k = ("127.0.0.1", 10001, "127.0.0.1", 8080, "tcp")
        assert k in alerts
        assert alerts[k][0]["sid"] == 9001
        assert alerts[k][0]["flow_id"] == 123456
    finally:
        Path(f_path).unlink(missing_ok=True)


def test_different_sids_on_same_flow():
    gt = [
        {"request_id": 1, "label": "malicious", "source_ip": "127.0.0.1", "source_port": 10001, "destination_ip": "127.0.0.1", "destination_port": 8080},
    ]
    k1 = ("127.0.0.1", 10001, "127.0.0.1", 8080, "tcp")
    # Same flow has alerts for both SID 1001 and SID 1002
    alerts = {
        k1: [
            {"sid": 1001, "msg": "Rule 1001"},
            {"sid": 1002, "msg": "Rule 1002"},
        ]
    }
    # Evaluator for SID 1001
    res1 = metrics(gt, alerts, target_sid=1001)
    assert res1["tp"] == 1
    assert res1["fn"] == 0

    # Evaluator for SID 1002
    res2 = metrics(gt, alerts, target_sid=1002)
    assert res2["tp"] == 1
    assert res2["fn"] == 0

    # Evaluator for SID 1003 (not present on this flow)
    res3 = metrics(gt, alerts, target_sid=1003)
    assert res3["tp"] == 0
    assert res3["fn"] == 1


def test_missing_eve_file():
    alerts, total, malformed = parse_eve_alerts("nonexistent/eve.json")
    assert len(alerts) == 0
    assert total == 0
    assert malformed == 0


def test_unmatched_alert_does_not_affect_ground_truth_counts():
    gt = [
        {"request_id": 1, "label": "malicious", "source_ip": "127.0.0.1", "source_port": 10001, "destination_ip": "127.0.0.1", "destination_port": 8080},
    ]
    k_unmatched = ("127.0.0.1", 99999, "127.0.0.1", 8080, "tcp")
    alerts = {
        k_unmatched: [{"sid": 1001, "msg": "Phantom alert"}],
    }
    res = metrics(gt, alerts, target_sid=1001)
    assert res["tp"] == 0
    assert res["fn"] == 1
    assert res["fp"] == 0
    assert res["tn"] == 0
    assert res["total"] == 1

