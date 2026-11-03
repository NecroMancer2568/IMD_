# Step 2B: HOME_NET Configuration Verification Report

## 1. Executive Summary

This diagnostic investigation evaluates whether explicitly passing the Suricata configuration file (`test_suricata_eve.yaml`) containing `HOME_NET: "[127.0.0.1]"` resolves the false-negative failure observed in Probe B, where rules utilizing `$HOME_NET` failed to trigger on synthetic traffic replayed on `127.0.0.1:8080`.

The diagnostic test confirmed that when `test_suricata_eve.yaml` is explicitly supplied via the `config` parameter to `ids_agent.evaluator.evaluate_rule()`, Suricata correctly parses and applies the `$HOME_NET` address group (`[127.0.0.1]`). As a result, the probe rule fired on all 60 replayed HTTP requests with 100% SID attribution, matching the detection performance of Probe A (the `any -> any` baseline).

The full empirical metrics have been recorded in the relative diagnostic artifact:
[home_net_explicit_config_probe.json](home_net_explicit_config_probe.json)

---

## 2. Configuration File Inspected & Used

- **Configuration File Path:** `test_suricata_eve.yaml`
- **Address Group Definition:**
  ```yaml
  vars:
    address-groups:
      HOME_NET: "[127.0.0.1]"
      EXTERNAL_NET: "any"
      HTTP_SERVERS: "$HOME_NET"
      SQL_SERVERS: "$HOME_NET"

    port-groups:
      HTTP_PORTS: "80,8080"
      SHELLCODE_PORTS: "!80"

  outputs:
    - eve-log:
        enabled: yes
        filetype: regular
        filename: eve.json
        types:
          - alert
          - http
          - flow
          - stats
  ```
- **Replayed Network Traffic:** Source IP `127.0.0.1`, Destination IP `127.0.0.1`, Destination Port `8080`.

---

## 3. Exact Rule Evaluated

```text
alert http $HOME_NET any -> $HOME_NET 8080 (msg:"IMD HOME_NET probe"; flow:to_server; http.uri; content:"/"; sid:9901000; rev:1;)
```

- **Target SID:** `9901000`
- **Protocol:** `http`
- **Direction:** `$HOME_NET any -> $HOME_NET 8080`
- **Modifiers:** `flow:to_server; http.uri; content:"/";`

---

## 4. Diagnostic Invocation

The evaluation was executed via the project's native evaluation API (`src/ids_agent/evaluator.py`) using the existing discovery experiment PCAP and ground truth records:

```python
from ids_agent.evaluator import evaluate_rule

metrics = evaluate_rule(
    rule='alert http $HOME_NET any -> $HOME_NET 8080 (msg:"IMD HOME_NET probe"; flow:to_server; http.uri; content:"/"; sid:9901000; rev:1;)',
    pcap="results/research_v1/experiments/experiment_discovery.pcap",
    ground_truth="results/research_v1/experiments/experiment_discovery_gt.jsonl",
    suricata="C:/Program Files/Suricata/suricata.exe",
    config="test_suricata_eve.yaml",
    target_sid=9901000,
)
```

Suricata command generated under the hood:
```bash
suricata -r results/research_v1/experiments/experiment_discovery.pcap -l <temp_dir>/eve -S <temp_dir>/rules.rules -k none -c test_suricata_eve.yaml
```

---

## 5. Empirical Results & Confusion Matrix

From the executed probe recorded in [home_net_explicit_config_probe.json](home_net_explicit_config_probe.json):

| Metric | Value |
|---|---|
| **True Positives (TP)** | 30 |
| **False Positives (FP)** | 30 |
| **True Negatives (TN)** | 0 |
| **False Negatives (FN)** | 0 |
| **Total Requests Evaluated** | 60 (30 malicious, 30 benign) |
| **Recall / True Positive Rate (TPR)** | 1.0000 (100.0%) |
| **False Positive Rate (FPR)** | 1.0000 (100.0%) |
| **Precision** | 0.5000 (50.0%) |
| **F1-Score** | 0.6667 |
| **Total Raw EVE Alerts** | 60 |
| **Alerts Attributed to SID 9901000** | 60 |
| **Malformed EVE Lines** | 0 |
| **Suricata Execution Error** | None (Exit code 0) |

*(Note: TP=30 and FP=30 with 100% recall and 100% FPR is the expected baseline behavior for this broad probe rule matching `content:"/"` on all HTTP traffic).*

---

## 6. Comparative Analysis: Probe A vs. Probe B vs. Explicit Configuration

| Dimension | Probe A (ANY Address) | Probe B (HOME_NET Default) | Explicit Configuration Probe (Step 2B) |
|---|---|---|---|
| **Rule Header** | `alert http any any -> any 8080` | `alert http $HOME_NET any -> $HOME_NET 8080` | `alert http $HOME_NET any -> $HOME_NET 8080` |
| **Config Parameter** | Default (`config=None`) | Default (`config=None`) | Explicit (`config="test_suricata_eve.yaml"`) |
| **Target SID** | `9900999` | `9901000` | `9901000` |
| **Suricata `-c` flag** | Omitted | Omitted | `-c test_suricata_eve.yaml` |
| **Effective `$HOME_NET`** | N/A (`any`) | System default (e.g., `192.168.0.0/16`) | `[127.0.0.1]` |
| **True Positives (TP)** | **30** | **0** | **30** |
| **False Positives (FP)** | **30** | **0** | **30** |
| **True Negatives (TN)** | **0** | **30** | **0** |
| **False Negatives (FN)** | **0** | **30** | **0** |
| **Total Alerts** | **60** | **0** | **60** |
| **Attributed Alerts** | 60 (SID 9900999) | 0 | 60 (SID 9901000) |
| **Alert Attributed Ratio** | 100% | 0% | 100% |

### Analysis of Diagnostic Findings
1. In **Probe B**, Suricata was executed without an explicit `-c` argument (`config=None`). In this mode, Suricata loaded its built-in or installation-wide default configuration, where `$HOME_NET` defaults to RFC 1918 subnets (`192.168.0.0/16`, `10.0.0.0/8`, `172.16.0.0/12`) or excludes loopback addresses (`127.0.0.1`). Because the synthetic traffic flows between `127.0.0.1` and `127.0.0.1`, Suricata filtered out the traffic at the IP address matching layer, resulting in 0 alerts (TP=0, FN=30).
2. In the **Explicit Configuration Probe**, passing `config="test_suricata_eve.yaml"` instructed Suricata to explicitly define `HOME_NET: "[127.0.0.1]"`. Suricata successfully matched all 60 flows against `$HOME_NET`, producing 60 alerts and completely eliminating the false negatives caused by configuration omission.

---

## 7. Recommended Implementation Changes

1. **Expose `--config` in `scripts/evaluate_candidate.py`**:
   Add a `--config` CLI option (defaulting to `test_suricata_eve.yaml`) so standalone candidate evaluations consistently pass the required address-group definitions to Suricata.
2. **Propagate Config in `ids_agent.evaluator.evaluate_rule`**:
   Update `evaluate_rule(..., config=None)` to automatically default to `test_suricata_eve.yaml` if `config is None` and the file exists in the working directory or repository root.
3. **Ensure Refinement and Acceptance Engines Pass Config**:
   Verify that `RefinementEngine` and `AcceptancePolicy` consistently read `eval_cfg.get("suricata_config", "test_suricata_eve.yaml")` and forward it into all calls to `evaluate_rule()`.

---

## 8. Conclusion

Explicitly passing `test_suricata_eve.yaml` via the `config` argument to `evaluate_rule()` completely resolves the `$HOME_NET` diagnostic failure and restores full traffic visibility to Suricata without missing alerts.

`HOMENET_CONFIG_FIX_VERIFIED`

