# STEP 6.11.1 — Acceptance Policy Audit & Target Precision Safeguards

## 1. Executive Summary

This report documents the revalidation of the candidate acceptance gating architecture in [`src/ids_agent/acceptance/policy.py`](file:///d:/IMDAI/src/ids_agent/acceptance/policy.py).

Under the Step 6.11 implementation:
- Acceptance enforced a minimum detection constraint: `target_tp >= min_true_positives` (where `min_true_positives = 1` by default).
- However, as identified in the review, an acceptance policy that relies solely on `target_tp >= 1` and `benign_fpr <= 0.05` acts merely as a **smoke test**. A rule that matches 1 target SQLi but also alerts on 10 XSS or SSI attacks would pass acceptance if non-target alerts are not bounded.

---

## 2. Hardened Multi-Stage Gating Architecture

In Step 6.11.1, the acceptance policy has been augmented with an explicit target precision gate (`Gate 3b`):

```
Candidate Rule
      │
      ▼
Gate 0: Semantic Rule Linting (suricata 8.0.7 keyword & buffer semantic checks)
      │
      ▼
Gate 1: Suricata Syntax Validation (`suricata -T -c suricata.yaml`)
      │
      ▼
Gate 2: Complete Evaluation Verification (all traffic records evaluated)
      │
      ▼
Gate 3: Stratified Target-Family Detection Smoke Test
      ├─ Non-vacuity: Target TP >= min_true_positives (Must detect confirmed SQLi)
      └─ Benign FPR Constraint: Benign FPR <= max_fpr (Must not alert on benign traffic)
      │
      ▼
Gate 3b: Target Precision / Non-Target False-Alert Constraint
      └─ If `min_target_precision` configured: Target Precision >= min_target_precision
         (Guarantees candidate does not excessively alert on non-target attacks like XSS or SSI)
      │
      ▼
Gate 4: Protected Target Regression Check (Lost detections on SQLi <= max_regression_rate)
      │
      ▼
Gate 5: Generalization Improvement Check (Pareto / delta improvement over parent incumbent)
      │
      ▼
Gate 6: Promotion to Incumbent
```

---

## 3. Re-affirmation of the Smoke-Test Nature of `min_true_positives = 1`

- A single true positive ($TP=1$) is a **necessary non-vacuity condition**, not sufficient proof of generalized IDS competence.
- It guarantees that a rule does not become an accepted incumbent without detecting even a single instance of its target attack class.
- Statistical significance requires multi-sample generalization testing across unexposed test partitions, as formalized in Phase 5.

