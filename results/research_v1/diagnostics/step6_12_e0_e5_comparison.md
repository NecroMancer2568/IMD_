# STEP 6.12 — E0–E5 Experimental Condition Comparative Report

## 1. Executive Summary

This report provides the comparative analysis across all six experimental conditions (E0–E5) evaluated in Step 6.12.

---

## 2. Experimental Condition Breakdown

| Metric Dimension | E0 (Zero-Shot) | E1 (Scalar Feedback) | E2 (Attack CEs) | E3 (Benign CEs) | E4 (Dual CEs) | E5 (Reg-Safe Dual) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Total Candidates Evaluated** | 2 | 5 | 5 | 5 | 5 | 5 |
| **Semantic Lint Failures** | 1 | 1 | 4 | 1 | 4 | 4 |
| **Syntax Validation Failures** | 0 | 0 | 0 | 0 | 0 | 0 |
| **Policy Rejections (Zero TP)** | 1 | 4 | 1 | 4 | 1 | 1 |
| **No-Op Mutations Detected** | 0 | 2 | 0 | 2 | 0 | 0 |
| **Accepted Incumbents** | **0** | **0** | **0** | **0** | **0** | **0** |
| **Termination Reason** | `no_valid_incumbent` | `refinement_stalled_noop` | `no_valid_incumbent` | `refinement_stalled_noop` | `no_valid_incumbent` | `no_valid_incumbent` |
| **Terminal Discovery SQLi Recall** | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% |
| **Terminal Discovery Benign FPR** | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% |
| **Blind Cross-Endpoint Recall** | 0.0% | 0.0% | N/A | 0.0% | N/A | N/A |

---

## 3. Qualitative Refinement Trajectories

1. **E0 (Zero-Shot):** Candidate v1 attempted to place query string payload into `http.uri.raw` with method POST, failing semantic lint. Recovery generated clean GET rule matching `/autenticar.jsp`, terminating with 0 TP.
2. **E1 (Scalar Feedback):** After v1 lint failure, LLM recovered to a GET rule and decomposed the payload into two concatenated tokens. However, without discrete payload counterexamples showing body-level feedback, it remained trapped in GET URI mutations, triggering no-op stagnation.
3. **E2 & E4 (Attack / Dual Counterexamples):** Counterexamples showing missed POST body traffic prompted the LLM to attempt cross-method matching. In doing so, the model repeatedly hallucinated `content:"POST|GET"`, which semantic linting intercepted.
4. **E3 (Benign Feedback):** Benign feedback steered the model to decompose the payload into individual keywords (`DROP`, `TABLE`, `usuarios`, `SELECT`) to avoid false alarms, but preserved the GET verb filter.
5. **E5 (Regression-Safe):** Maintained strict candidate accounting and rollback, avoiding regression on protected baselines.

