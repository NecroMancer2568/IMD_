# IMDAI — Step 6.5 Controlled Pilot Report
## Matched E0–E5 Controlled Pilot with Aligned Reporting, Non-Vacuous Acceptance, and Regression Accounting

## 1. Executive Summary

This report documents the execution of the **Step 6.5 Controlled Pilot Rerun** across experimental conditions E0–E5 under the MG-SARR research framework.

Following the Step 6.5 enhancements:
1. **Semantic Rule Linter:** Added `HTTP_EVIDENCE_BUFFER_MISMATCH` to forbid placing body evidence inside `http.uri` (and vice-versa).
2. **Acceptance Policy Hardening:** Eliminated vacuous acceptance of zero-detection candidates (`min_true_positives = 1`).
3. **Regression Metrics Overhaul:** Implemented paired transition accounting across all candidates (`regression_metrics` is never null).
4. **Candidate Accounting Integrity:** Explicitly tracked generated, evaluated, lint-rejected, syntax-rejected, and accepted candidates.

Execution Directory:
`results/research_v1/experiments/pilot_step6_5/`

Machine-Readable Artifact:
`results/research_v1/experiments/pilot_step6_5/pilot_comparison_report.json`

---

## 2. Experimental Setup and Environment

| Parameter | Configuration / Version |
|---|---|
| **Pipeline Stage** | Step 6.5 Comparative Pilot Rerun |
| **Branch** | `phase4-5-counterexample-refinement` |
| **Python Environment** | Python 3.14.6 (`.venv`) |
| **Suricata Engine** | Suricata 8.0.7 RELEASE (Windows x64) |
| **Suricata Configuration** | `test_suricata_eve.yaml` (`HOME_NET: "[127.0.0.1]"`) |
| **LLM Provider / Model** | Ollama / `qwen2.5:3b` (`http://localhost:11434/v1`) |
| **Temperature / Completion Budget** | `0.1` / `512` |
| **Seed ID Tested** | `attack_seed_72001` (Template Group `8191ba2c96e919d4`) |
| **Min True Positives Required** | 1 (`min_true_positives = 1`) |
| **Max FPR Budget** | 0.05 (`max_fpr = 0.05`) |
| **Max Regression Rate** | 0.05 (`max_regression_rate = 0.05`) |

---

## 3. Comparative Results Across Experimental Conditions E0–E5

| Mode | Seeds | Generated | Evaluated | Lint Rejected | Syntax Rejected | Accepted | Incumbent Recall | Incumbent FPR | Incumbent F1 | Status |
|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| **E0** | 1 | 1 | 1 | 0 | 0 | **0** | 0.0000 | 0.0333 | 0.0000 | `no_valid_incumbent` |
| **E1** | 1 | 1 | 1 | 0 | 0 | **0** | 0.0000 | 0.0333 | 0.0000 | `no_valid_incumbent` |
| **E2** | 1 | 1 | 1 | 0 | 0 | **0** | 0.0000 | 0.0333 | 0.0000 | `no_valid_incumbent` |
| **E3** | 1 | 1 | 1 | 0 | 0 | **0** | 0.0000 | 0.0333 | 0.0000 | `no_valid_incumbent` |
| **E4** | 1 | 1 | 1 | 0 | 0 | **0** | 0.0000 | 0.0333 | 0.0000 | `no_valid_incumbent` |
| **E5** | 1 | 1 | 1 | 0 | 0 | **0** | 0.0000 | 0.0333 | 0.0000 | `no_valid_incumbent` |

---

## 4. Lifecycle Analysis and Gate Operations

### 4.1 Gate 0 & Gate 1 (Semantic Linting and Suricata Syntax Validation)
- In all 6 conditions, the initial generated candidate rule was:
  ```suricata
  alert http $HOME_NET any -> $HOME_NET 8080 ( msg:"Malicious POST request to /anadir.jsp"; http.method; content:"POST"; http.uri; content:"/tienda1/publico/anadir.jsp"; sid:9900001; rev:1; )
  ```
- **Gate 0:** Passed with 0 errors and 0 warnings.
- **Gate 1:** Passed Suricata 8.0.7 engine syntax validation (`suricata -T -c test_suricata_eve.yaml`).

### 4.2 Gate 2 & Gate 3 (Evaluation and Acceptance Policy)
- Candidate v1 was evaluated against the acceptance PCAP (60 requests: 30 malicious `GET`, 30 benign `GET`/`POST`).
- Candidate v1 detected `benign_dev_18002` (a benign POST request to `/anadir.jsp`), resulting in `FP = 1`.
- Candidate v1 detected 0 malicious requests because all 30 malicious requests in the acceptance partition were HTTP `GET`, resulting in `TP = 0, FN = 30`.
- Under the hardened Gate 3 policy (`min_true_positives = 1`):
  - **Decision:** `REJECTED`
  - **Reason:** `Candidate achieves 0 true positives (alerts=1), failing minimum detection threshold (1).`
  - **Outcome:** Pipeline set `status = "no_valid_incumbent"`, prevented zero-detection rules from becoming accepted incumbents, and terminated cleanly.

### 4.3 Gate 4 & Regression Accounting
- `regression_metrics` was fully populated for each candidate:
  - `tp_gained = 0`, `tp_lost = 0`
  - `fp_gained = 1`, `fp_removed = 0`
  - `recall_delta = 0.0`, `fpr_delta = 0.0333`
  - `budget_satisfied = true`

---

## 5. Holdout Partition Integrity

1. **Locked Holdouts:** Neither `attack_holdout.jsonl` nor `benign_holdout.jsonl` was accessed or evaluated.
2. **Historical Preservations:** All artifacts in `pilot_step6/`, `pilot_step6_2/`, and `pilot_step6_4/` remain completely untouched.
3. **No Metric Fabrication:** All metrics originate from Suricata EVE logs generated during live pcap playback against `test_suricata_eve.yaml`.

---

## 6. Final Status Classification

```text
STEP6_5_PILOT_SUCCESSFUL
```

