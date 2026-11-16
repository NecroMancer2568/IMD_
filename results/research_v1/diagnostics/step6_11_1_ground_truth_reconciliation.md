# STEP 6.11.1 — Canonical Ground-Truth Denominator Reconciliation Report

## 1. Executive Summary

During Step 6.11, an inconsistency was identified between the ground-truth annotation reports and certain metric-engine diagnostic reports:
- The taxonomy and annotation reports ([`step6_11_taxonomy_audit.md`](file:///d:/IMDAI/results/research_v1/diagnostics/step6_11_taxonomy_audit.md) and [`step6_11_ground_truth_integrity_report.md`](file:///d:/IMDAI/results/research_v1/diagnostics/step6_11_ground_truth_integrity_report.md)) correctly documented:
  - **Discovery ($N=60$):** 9 SQLi, 12 Ambiguous, 5 SSI, 3 XSS, 1 Other Malicious, 30 Benign.
  - **Validation/Acceptance ($N=60$):** 16 SQLi, 3 Ambiguous, 5 SSI, 5 XSS, 1 Other Malicious, 30 Benign.
- In contrast, [`step6_11_metric_engine_report.md`](file:///d:/IMDAI/results/research_v1/diagnostics/step6_11_metric_engine_report.md) and [`step6_11_historical_reconciliation.md`](file:///d:/IMDAI/results/research_v1/diagnostics/step6_11_historical_reconciliation.md) claimed:
  - "Target SQL Injection: 28 requests ($TP + FN = 28$)" for both partitions.

This audit definitively identifies the root cause of this discrepancy, reconciles the denominators across all files, and establishes automated validation.

---

## 2. Forensic Investigation & Root Cause

1. **Origin of the "28 SQLi" Figure:**
   - In Step 6.10, preliminary exploration of whole template groups before full manual and contextual comment stripping identified 28 candidate SQL injection tokens.
   - When generating summary documentation for the metric engine in Step 6.11, a preliminary draft table template with "28 SQLi, 1 SSI, 1 Ambiguous, 30 Benign" was inadvertently carried over into `step6_11_metric_engine_report.md` instead of querying the dynamically computed JSON output.
2. **Canonical Ground Truth Inspection:**
   - Both `discovery_family_gt.json` and `discovery_family_gt.jsonl` are 100% byte-consistent.
   - Both `acceptance_family_gt.json` and `acceptance_family_gt.jsonl` are 100% byte-consistent.
   - All 60 request IDs per partition are unique ($N=60$ each, total $120$ unique requests).
   - Binary labels remain intact: exactly 30 malicious and 30 benign requests in each partition.
3. **Confirmed Canonical Breakdown:**
   - **Discovery ($N=60$):**
     - Confirmed SQL Injection: **9**
     - Ambiguous or Unclassified: **12**
     - Server-Side Include (SSI): **5**
     - Cross-Site Scripting (XSS): **3**
     - Other Malicious: **1**
     - Benign: **30**
     - **Sum:** $9 + 12 + 5 + 3 + 1 + 30 = 60$.
   - **Acceptance/Validation ($N=60$):**
     - Confirmed SQL Injection: **16**
     - Cross-Site Scripting (XSS): **5**
     - Server-Side Include (SSI): **5**
     - Ambiguous or Unclassified: **3**
     - Other Malicious: **1**
     - Benign: **30**
     - **Sum:** $16 + 5 + 5 + 3 + 1 + 30 = 60$.

---

## 3. Automated Denominator Reconciliation Matrix

The audit results are machine-persisted in [`results/research_v1/diagnostics/step6_11_1_denominator_audit.json`](file:///d:/IMDAI/results/research_v1/diagnostics/step6_11_1_denominator_audit.json).

| Partition | Total Requests | Unique IDs | Binary Malicious | Binary Benign | Confirmed SQLi | Ambiguous | SSI | XSS | Other Mal |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Discovery** | 60 | 60 | 30 | 30 | **9** | 12 | 5 | 3 | 1 |
| **Acceptance** | 60 | 60 | 30 | 30 | **16** | 3 | 5 | 5 | 1 |

All counts reconcile with zero unallocated requests.

