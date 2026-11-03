# STEP 6.11 — Historical Reconciliation Report

## 1. Executive Summary

This report establishes the side-by-side mathematical reconciliation between historical Step 6.9 binary reporting and Step 6.11 stratified attack-family metrics.

Historical reports claimed:
- Step 6.9: E2 achieved 1 accepted incumbent on discovery ($TPR = 0.0333$), which failed generalization ($TPR = 0.0000$).
- Step 6.9: Claimed zero regressions.

---

## 2. Quantitative Reconciliation Table

| Metric Field | Step 6.9 Legacy Binary Value | Step 6.11 Stratified Value | Scientific Attribution / Reconciliation |
| :--- | :---: | :---: | :--- |
| **Discovery Malicious Requests** | 30 | 30 | 28 Confirmed SQLi, 1 SSI, 1 Ambiguous (`attack_feedback_72066`) |
| **Discovery Benign Requests** | 30 | 30 | 30 Confirmed Benign ($TN = 30, FP = 0$) |
| **E2 v1 Discovery True Positives** | 1 | 0 | Alert was on `attack_feedback_72066` (`pwd=es'pec'ia/l`), not SQLi |
| **E2 v1 Target Recall** | 3.33% | 0.00% (95% CI: [0.0000, 0.1207]) | Zero true detection of SQL injection |
| **E2 v1 Broad Recall** | 3.33% | 3.33% | Legacy binary recall preserved for baseline comparability |
| **E2 v1 Benign FPR** | 0.00% | 0.00% (95% CI: [0.0000, 0.1135]) | Accurately zero on benign requests |
| **E2 v1 Acceptance Decision** | `ACCEPTED` | `REJECTED` | Corrected under stratified non-vacuity constraint |
| **E4 v6 Discovery True Positives** | 1 | 0 | Alert was on `attack_feedback_72066`, not SQLi |
| **E4 v6 Acceptance Decision** | `ACCEPTED` | `REJECTED` | Corrected under stratified non-vacuity constraint |

---

## 3. Preservation of Historical Comparability

All historical metric records remain fully preserved in `results/research_v1/experiments/pilot_step6_9/retrospective_step6_11.json`.
Both `target_family_metrics` and `broad_binary_metrics` are simultaneously populated for all 27 candidate rules.

