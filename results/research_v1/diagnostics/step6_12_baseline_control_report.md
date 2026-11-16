# STEP 6.12 — Baseline and Control Evaluation Report

## 1. Executive Summary

This report formalizes Phase 2 of Step 6.12.
Before executing LLM refinement, the evaluation pipeline, Suricata configuration propagation, and metric calculations were validated across negative, broad, buffer-specific, and positive controls against the 60-request discovery traffic.

The machine-readable results are saved to [`results/research_v1/diagnostics/step6_12_baseline_controls.json`](file:///d:/IMDAI/results/research_v1/diagnostics/step6_12_baseline_controls.json).

---

## 2. Quantitative Baseline Control Results

| Control Rule | Gated Buffer | Target SQLi TP | Target SQLi Recall | Benign FP | Benign FPR | Non-Target Malicious Alerts | Ambiguous Alerts | Primary SQLi Precision | Evaluator Distinguishes Detection? |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **No-Alert Control** | Payload `NONEXISTENT` | 0 | 0.0% | 0 | 0.0% | 0 | 0 | **None (null)** | **YES** (Zero-division handling verified) |
| **Broad Malicious Control** | Path `/tienda1/publico/` | 9 | 100.0% | 17 | 56.7% | 9 (5 SSI, 3 XSS, 1 Other) | 12 | **25.7%** (Fails Gate 3 & 3b) | **YES** (Rejected for excessive benign & non-target alerts) |
| **URI Buffer Control** | `http.uri; content:"DROP+TABLE"` | 0 | 0.0% | 0 | 0.0% | 0 | 0 | **None (null)** | **YES** (Confirms URI buffer fails to match POST body attacks) |
| **Body Buffer Control** | `http.request_body; content:"DROP+TABLE"` | **1** (`72168`) | 11.1% (1/9) | 0 | 0.0% | 0 | 0 | **100.0%** (1/1) | **YES** (Confirms body buffer matches POST stacked SQLi) |
| **Raw Content Control** | `content:"DROP"` | **1** (`72168`) | 11.1% (1/9) | 0 | 0.0% | 0 | 0 | **100.0%** (1/1) | **YES** (Matches payload directly) |

---

## 3. Key Findings & Pipeline Integrity

1. **Evaluator Discriminative Competence:**
   - The broad control achieves 100% SQLi recall (9/9), but triggers 17 benign false alarms ($\text{FPR} = 56.7\%$) and alerts on all 9 non-target attacks plus 12 ambiguous requests. Its primary target precision is correctly penalized down to $25.7\%$, causing it to fail Gate 3 and Gate 3b.
   - The URI buffer control confirms hypothesis H1: rules matching strictly in `http.uri` fail on POST discovery traffic ($TP=0$).
   - The body buffer control successfully detects the transferred stacked SQLi payload `attack_feedback_72168` with 0 benign false alarms ($\text{FPR}=0.0\%$) and 0 non-target alerts ($\text{Precision}=100\%$).
2. **Readiness Verification:**
   The evaluation harness and metric calculation are confirmed to operate in accordance with the Step 6.11.1 contract.
   **Phase 2 is complete. Repository is ready for Phase 3.**

