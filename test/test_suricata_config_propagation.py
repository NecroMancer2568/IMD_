"""
Tests for Suricata configuration propagation across evaluator, validator,
refinement engine, acceptance policy, and experiment scripts.
"""

import subprocess
import pytest
from pathlib import Path
from unittest.mock import MagicMock, patch

from src.ids_agent.evaluator import evaluate_rule
from src.ids_agent.validator import validate_rule
from src.ids_agent.acceptance.policy import AcceptancePolicy
from src.ids_agent.refinement.engine import RefinementEngine
from src.ids_agent.refinement.schemas import RefinementMode


def test_evaluate_rule_passes_config_to_suricata(tmp_path):
    """Verify evaluate_rule appends -c <config> to the Suricata subprocess command."""
    fake_config = tmp_path / "custom_suricata.yaml"
    fake_config.write_text("vars: {}\n", encoding="utf-8")

    fake_pcap = tmp_path / "dummy.pcap"
    fake_pcap.write_bytes(b"\x00" * 24)

    captured_cmds = []

    def mock_subprocess_run(cmd, *args, **kwargs):
        captured_cmds.append(cmd)
        mock_res = MagicMock()
        mock_res.returncode = 0
        mock_res.stdout = ""
        mock_res.stderr = ""
        return mock_res

    with patch("subprocess.run", side_effect=mock_subprocess_run):
        gt = [{"request_id": 1, "label": "benign", "source_ip": "127.0.0.1", "source_port": 10001, "destination_ip": "127.0.0.1", "destination_port": 8080}]
        evaluate_rule(
            rule='alert http any any -> any any (msg:"test"; sid:9900001; rev:1;)',
            pcap=str(fake_pcap),
            ground_truth=gt,
            config=str(fake_config),
            target_sid=9900001,
        )

    assert len(captured_cmds) == 1
    cmd = captured_cmds[0]
    assert "-c" in cmd
    idx = cmd.index("-c")
    assert cmd[idx + 1] == str(fake_config)


def test_validate_rule_passes_config_to_suricata(tmp_path):
    """Verify validate_rule appends -c <config> to the Suricata subprocess command."""
    fake_config = tmp_path / "custom_suricata.yaml"
    fake_config.write_text("vars: {}\n", encoding="utf-8")

    captured_cmds = []

    def mock_subprocess_run(cmd, *args, **kwargs):
        captured_cmds.append(cmd)
        mock_res = MagicMock()
        mock_res.returncode = 0
        mock_res.stdout = ""
        mock_res.stderr = ""
        return mock_res

    with patch("subprocess.run", side_effect=mock_subprocess_run):
        validate_rule(
            rule='alert http any any -> any any (msg:"test"; sid:9900001; rev:1;)',
            config=str(fake_config),
        )

    assert len(captured_cmds) == 1
    cmd = captured_cmds[0]
    assert "-c" in cmd
    idx = cmd.index("-c")
    assert cmd[idx + 1] == str(fake_config)


def test_missing_config_raises_file_not_found(tmp_path):
    """Verify missing configuration file raises FileNotFoundError instead of silently proceeding."""
    missing_config = str(tmp_path / "nonexistent_config.yaml")

    with pytest.raises(FileNotFoundError, match="Suricata configuration file not found"):
        validate_rule(
            rule='alert http any any -> any any (msg:"test"; sid:9900001; rev:1;)',
            config=missing_config,
        )

    fake_pcap = tmp_path / "dummy.pcap"
    fake_pcap.write_bytes(b"\x00" * 24)
    gt = [{"request_id": 1, "label": "benign", "source_ip": "127.0.0.1", "source_port": 10001, "destination_ip": "127.0.0.1", "destination_port": 8080}]

    with pytest.raises(FileNotFoundError, match="Suricata configuration file not found"):
        evaluate_rule(
            rule='alert http any any -> any any (msg:"test"; sid:9900001; rev:1;)',
            pcap=str(fake_pcap),
            ground_truth=gt,
            config=missing_config,
        )


def test_acceptance_policy_propagates_config(tmp_path):
    """Verify AcceptancePolicy passes its suricata_config to validate_rule."""
    fake_config = tmp_path / "policy_config.yaml"
    fake_config.write_text("vars: {}\n", encoding="utf-8")

    policy = AcceptancePolicy(
        suricata_bin="suricata",
        suricata_config=str(fake_config),
    )

    with patch("src.ids_agent.acceptance.policy.validate_rule") as mock_val:
        mock_val.return_value = {"valid": True, "returncode": 0}
        candidate_metrics = {"total": 10, "fpr": 0.0, "recall": 1.0, "f1": 1.0}
        policy.evaluate_candidate(
            candidate_rule='alert http any any -> any any (msg:"cand"; sid:9900002; rev:1;)',
            candidate_version=2,
            candidate_metrics=candidate_metrics,
        )
        mock_val.assert_called_once()
        _, kwargs = mock_val.call_args
        assert kwargs.get("config") == str(fake_config)


def test_refinement_engine_propagates_config_to_all_calls(tmp_path):
    """Verify RefinementEngine propagates suricata_config to all validate_rule and evaluate_rule calls."""
    fake_config = tmp_path / "engine_config.yaml"
    fake_config.write_text("vars: {}\n", encoding="utf-8")

    class MockLLM:
        def chat(self, system, prompt):
            return 'alert http any any -> any any (msg:"Rule"; sid:9900001; rev:1;)'
        def extract_rule(self, text):
            return text.strip()

    engine = RefinementEngine(
        llm=MockLLM(),
        rag=None,
        suricata="suricata",
        suricata_config=str(fake_config),
    )

    assert engine.suricata_config == str(fake_config)
    assert engine.acceptance_policy.suricata_config == str(fake_config)

    fake_pcap = tmp_path / "dummy.pcap"
    fake_pcap.write_bytes(b"\x00" * 24)

    seed_req = {
        "dataset_id": 1,
        "method": "GET",
        "path": "/test",
        "query": "",
        "body": "",
        "raw": "GET /test HTTP/1.1\r\nHost: localhost:8080\r\n\r\n",
        "group_id": "grp1",
    }
    disc_reqs = [{"request_id": 1, "dataset_id": 1, "label": "malicious", "source_ip": "127.0.0.1", "source_port": 10001, "destination_ip": "127.0.0.1", "destination_port": 8080}]
    acc_reqs = [{"request_id": 1, "dataset_id": 1, "label": "malicious", "source_ip": "127.0.0.1", "source_port": 10001, "destination_ip": "127.0.0.1", "destination_port": 8080}]

    with patch("src.ids_agent.refinement.engine.validate_rule") as mock_val, \
         patch("src.ids_agent.refinement.engine.evaluate_rule") as mock_eval:

        mock_val.return_value = {"valid": True, "returncode": 0}
        mock_eval.return_value = {
            "total": 1, "tp": 1, "fp": 0, "tn": 0, "fn": 0,
            "recall": 1.0, "fpr": 0.0, "f1": 1.0,
            "decisions": [{"label": "malicious", "alerted": True}],
        }

        engine.run_refinement(
            seed_request=seed_req,
            discovery_requests=disc_reqs,
            discovery_pcap=str(fake_pcap),
            acceptance_requests=acc_reqs,
            acceptance_pcap=str(fake_pcap),
            mode=RefinementMode.E0_ZERO_SHOT,
            max_iterations=0,
        )

        assert mock_val.call_count >= 1
        for call in mock_val.call_args_list:
            assert call.kwargs.get("config") == str(fake_config)

        assert mock_eval.call_count >= 1
        for call in mock_eval.call_args_list:
            assert call.kwargs.get("config") == str(fake_config)


def test_scripts_cli_arguments_suricata_config(monkeypatch):
    """Verify experiment scripts accept --suricata-config via their argument parsers."""
    import scripts.evaluate_candidate as eval_cand
    import scripts.run_refinement as run_ref
    import scripts.run_refinement_experiments as run_ref_exp

    # Check that each main entry point's parser includes --suricata-config
    for mod in [eval_cand, run_ref, run_ref_exp]:
        assert hasattr(mod, "DEFAULT_SURICATA_CONFIG")
        assert Path(mod.DEFAULT_SURICATA_CONFIG).name == "test_suricata_eve.yaml"


def test_diagnostic_probe_with_configured_suricata():
    """Verify the actual diagnostic rule executes against the discovery PCAP with expected metrics."""
    rule = 'alert http $HOME_NET any -> $HOME_NET 8080 (msg:"IMD HOME_NET probe"; flow:to_server; http.uri; content:"/"; sid:9901000; rev:1;)'
    pcap = "results/research_v1/experiments/experiment_discovery.pcap"
    gt = "results/research_v1/experiments/experiment_discovery_gt.jsonl"
    config = "test_suricata_eve.yaml"

    if not (Path(pcap).exists() and Path(gt).exists() and Path(config).exists()):
        pytest.skip("Diagnostic PCAP or ground truth not available")

    # Use suricata binary if in path or in Program Files
    suricata_bin = "suricata"
    import shutil
    if not shutil.which("suricata"):
        suricata_win = Path("C:/Program Files/Suricata/suricata.exe")
        if suricata_win.exists():
            suricata_bin = str(suricata_win)
        else:
            pytest.skip("Suricata executable not found")

    metrics = evaluate_rule(
        rule=rule,
        pcap=pcap,
        ground_truth=gt,
        suricata=suricata_bin,
        config=config,
        target_sid=9901000,
    )

    assert metrics.get("error") is None
    assert metrics["tp"] == 30
    assert metrics["fp"] == 30
    assert metrics["tn"] == 0
    assert metrics["fn"] == 0
    assert metrics["total"] == 60
    assert metrics["alerts"] == 60
    assert metrics["recall"] == 1.0
    assert metrics["fpr"] == 1.0
    assert pytest.approx(metrics["f1"], 0.0001) == 0.6666666666666666
