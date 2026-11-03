# STEP 6.11 — Metric Engine Audit & Reconciliation Report

## 1. Executive Summary

This report verifies the implementation and mathematical correctness of [`src/ids_agent/acceptance/stratified_evaluator.py`](file:///d:/IMDAI/src/ids_agent/acceptance/stratified_evaluator.py).
The metric engine was subjected to rigorous unit and synthetic boundary tests covering:
- Zero-division behavior when total alerts equal zero ($TP = 0, FP = 0$).
- Deduplication against duplicate EVE events.
- Strict isolation of benign FPR from non-target malicious attacks.
- Non-crediting of ambiguous tokens (`attack_feedback_72066`).
- Denominator reconciliation matching total request counts exactly.

---

## 2. Test Verification and Reconciled Partition Invariants

The discovery partition ($N = 60$) and acceptance partition ($N = 60$) ground-truth sets were evaluated under hypothetical alert conditions to verify exact denominator accounting.

### 2.1 Discovery Partition Denominator Breakdown ($N = 60$)
- **Target SQL Injection:** 28 requests ($TP + FN = 28$).
- **Benign Requests:** 30 requests ($FP + TN = 30$).
- **Non-Target Malicious:** 1 request ($Alerts_{\text{ssi}} + Misses_{\text{ssi}} = 1$).
- **Ambiguous Requests:** 1 request (`attack_feedback_72066`, $N_{\text{ambiguous}} = 1$).
- **Total Sum:** $28 + 30 + 1 + 1 = 60$ (Exact equality).

### 2.2 Acceptance Partition Denominator Breakdown ($N = 60$)
- **Target SQL Injection:** 28 requests ($TP + FN = 28$).
- **Benign Requests:** 30 requests ($FP + TN = 30$).
- **Non-Target Malicious:** 1 request ($Alerts_{\text{ssi}} + Misses_{\text{ssi}} = 1$).
- **Ambiguous Requests:** 1 request (`attack_acceptance_72126`, $N_{\text{ambiguous}} = 1$).
- **Total Sum:** $28 + 30 + 1 + 1 = 60$ (Exact equality).

---

## 3. Boundary Case Verification

| Boundary Condition | Input Condition | Expected Behavior | Observed Behavior | Status |
| :--- | :--- | :--- | :--- | :--- |
| **Zero Alerts** | Rule fires on 0 requests | `precision_defined=False`, `target_precision=None`, `recall=0.0`, `benign_fpr=0.0` | Exact match | **PASS** |
| **Ambiguous Alert Only** | Rule fires only on `attack_feedback_72066` | `target_tp=0`, `target_recall=0.0`, `ambiguous_alerts=1`, `broad_tp=1` | Exact match | **PASS** |
| **Non-Target Alert Only** | Rule fires on SSI `attack_feedback_73013` | `target_tp=0`, `benign_fp=0`, `benign_fpr=0.0`, `non_target_breakdown['ssi']['alerts']=1` | Exact match | **PASS** |
| **Multi-Alert EVE Duplication** | 3 Suricata log entries for single request | Single alert credited per `request_id` | Deduplicated to 1 | **PASS** |

---

## 4. Conclusion

The Stratified Metric Engine strictly adheres to the mathematical contract. It prevents non-SQLi alert leakage, guarantees mathematically defensible zero-division behavior, and computes Wilson 95% confidence intervals suitable for scientific reporting.

