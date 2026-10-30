import tempfile
import json
from pathlib import Path
import pytest

from src.ids_agent.agent import IDSRuleAgent


class MockLLM:
    def __init__(self, responses):
        self.responses = list(responses)
        self.call_count = 0

    def chat(self, system, user):
        resp = self.responses[min(self.call_count, len(self.responses) - 1)]
        self.call_count += 1
        return resp

    @staticmethod
    def extract_rule(text):
        for line in text.splitlines():
            line = line.strip()
            if line.startswith("alert http") and "(" in line and ")" in line:
                return line
        return None


class MockRAG:
    def retrieve(self, query, k=5):
        return [
            {
                "rule": {
                    "raw": 'alert http any any -> any any (msg:"Mock RAG rule"; http.uri; content:"/admin"; sid:10001; rev:1;)'
                }
            }
        ]


def test_agent_corrected_mode_with_mock():
    # Setup test requests & ground truth
    req_mal = {
        "dataset_id": 1,
        "method": "GET",
        "path": "/attack",
        "query": "cmd=drop",
        "body": "",
        "raw": "GET /attack?cmd=drop HTTP/1.1\r\nHost: localhost:8080\r\n\r\n",
        "label": "malicious",
        "split": "test",
    }
    req_ben = {
        "dataset_id": 2,
        "method": "GET",
        "path": "/normal",
        "query": "",
        "body": "",
        "raw": "GET /normal HTTP/1.1\r\nHost: localhost:8080\r\n\r\n",
        "label": "benign",
        "split": "test",
    }
    requests = [req_mal, req_ben]

    with tempfile.TemporaryDirectory() as td:
        from src.ids_agent.replay import replay
        pcap_path = Path(td) / "test.pcap"
        gt_path = Path(td) / "gt.json"
        replay(requests, pcap_path, gt_path)

        # Mock LLM provides:
        # Iteration 1: Rule that matches attack path
        mock_rule = 'alert http any any -> any any (msg:"Detect drop"; http.uri; content:"cmd=drop"; sid:9900001; rev:1;)'
        mock_llm = MockLLM([mock_rule, mock_rule])
        mock_rag = MockRAG()

        agent = IDSRuleAgent(rag=mock_rag, llm=mock_llm, sid_start=9900000)

        # Run in corrected mode
        out_dir = Path(td) / "results_corrected"
        summary = agent.run_corrected(
            requests=[req_mal],
            pcap=str(pcap_path),
            ground_truth=str(gt_path),
            iterations=2,
            output_dir=str(out_dir),
        )

        assert summary["mode"] == "corrected"
        assert summary["seed_count"] == 1
        res = summary["results"][0]
        assert "final_rule" in res
        assert "history" in res
        assert len(res["history"]) >= 1

        first_eval = res["history"][0]["evaluation"]
        assert first_eval["tp"] == 1
        assert first_eval["fp"] == 0
        assert first_eval["tn"] == 1
        assert first_eval["fn"] == 0
        assert first_eval["f1"] == 1.0


def test_agent_baseline_mode_preservation():
    req_mal = {
        "dataset_id": 1,
        "method": "GET",
        "path": "/attack",
        "raw": "GET /attack HTTP/1.1\r\nHost: localhost:8080\r\n\r\n",
        "label": "malicious",
        "split": "test",
    }
    with tempfile.TemporaryDirectory() as td:
        from src.ids_agent.replay import replay
        pcap_path = Path(td) / "test.pcap"
        gt_path = Path(td) / "gt.json"
        replay([req_mal], pcap_path, gt_path)

        mock_rule = 'alert http any any -> any any (msg:"Match attack"; http.uri; content:"/attack"; sid:9900001; rev:1;)'
        mock_llm = MockLLM([mock_rule])
        mock_rag = MockRAG()

        agent = IDSRuleAgent(rag=mock_rag, llm=mock_llm, sid_start=9900000)

        out_dir = Path(td) / "results_baseline"
        summary = agent.run(
            requests=[req_mal],
            pcap=str(pcap_path),
            ground_truth=str(gt_path),
            iterations=2,
            output_dir=str(out_dir),
            mode="baseline",
        )

        assert summary["mode"] == "baseline"
        assert len(summary["results"]) == 1
        assert summary["results"][0]["history"][0]["status"] == "alerts_detected"
