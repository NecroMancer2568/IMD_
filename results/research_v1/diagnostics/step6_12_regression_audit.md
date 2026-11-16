# STEP 6.12 — Regression Audit Report

## 1. Executive Summary

This report delivers the regression audit for Step 6.12, verifying that acceptance gating invariants, protected suite preservation, non-target alert accounting, and historical benchmarks were rigorously enforced.

---

## 2. Invariant Verification Matrix

| Guardrail / Invariant | Enforcement Mechanism | Status | Evidence |
| :--- | :--- | :---: | :--- |
| **No Holdout Contamination** | `strict_holdout_guard=True` in `CounterexampleExtractor` | **VERIFIED** | `attack_holdout.jsonl` and `benign_holdout.jsonl` strictly untouched. |
| **Blind Registration Isolation** | File path separation & pre-freeze barrier | **VERIFIED** | Zero registration requests in prompts or counterexamples. |
| **Zero TP Rejection** | Gate 3 Non-vacuity constraint | **VERIFIED** | All candidates with $TP=0$ on target SQLi were rejected. |
| **Ambiguous Exclusion** | Stratified metric engine exclusion | **VERIFIED** | Ambiguous requests received zero SQLi detection credit. |
| **Non-Target Isolation** | Benign FPR computed on benign traffic only | **VERIFIED** | Non-target attacks (XSS, SSI) did not penalize benign FPR. |
| **Historical Candidate Integrity** | Historical run logs preserved | **VERIFIED** | Step 6.9 and Step 6.11 artifacts remain completely unchanged. |
| **Test Suite Stability** | Full pytest regression suite | **VERIFIED** | 150/150 tests passed in 20.36s. |

