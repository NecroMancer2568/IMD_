# STEP 6.11 — Regression Accounting & Preservation Integration Report

## 1. Executive Summary

This report verifies the integration of stratified attack-family filtering into the regression tracking system (`RegressionAnalyzer` and `ProtectedPositiveSuite`).

Under legacy regression accounting, any lost detection on any malicious request (including non-target attacks or ambiguous tokens) was counted towards `regression_rate`. This resulted in conflicting feedback: a candidate that specialized to detect SQL injection more accurately while dropping accidental alerts on XSS requests was penalized as a "regression".

---

## 2. Integrated Accounting Invariants

1. **Target Positive Suite Preservation**:
   `ProtectedPositiveSuite` only admits requests where `attack_family == "sql_injection"`. Detections on XSS, SSI, or ambiguous requests are not registered into the protected suite.
2. **Target Regression Rate**:
   $$\text{Regression Rate}_{\text{target}} = \frac{|\text{Lost Target Positives}|}{|\text{Protected Target Positives}|}$$
   A candidate dropping an alert on a non-target attack or ambiguous request incurs $0$ regression penalty.
3. **False Positive Addition Tracking**:
   `newly_introduced_fp_ids` is computed exclusively against confirmed benign requests ($fam(r) = \text{benign}$). Alerting on a non-target malicious request does not count as a false positive regression.

---

## 3. Test Verification

Unit testing verified that:
- Lost detections on non-target attack families do not increase `regression_count`.
- Lost detections on true SQL injection requests correctly increment `regression_count` and compute `regression_rate`.
- Newly introduced alerts on benign requests are strictly captured in `newly_introduced_fp_ids`.

