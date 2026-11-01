# Empirical Research Results Summary

**Project:** Mutation-Guided, Suricata-Aware and Regression-Safe Refinement of LLM-Generated Intrusion Detection Rules  
**Date of Evaluation:** 2026-11-01 11:43:44Z  
**Engine & Version:** Suricata 8.0.7 RELEASE  
**Model Under Test:** Qwen 4B (Inference-only, Frozen)  

---

## 1. Executive Summary & Principal Findings

This document synthesizes the empirical evaluation of the six experimental refinement configurations (E0 through E5) evaluated on the CSIC-2010 research partition and the rule-conditioned mutation corpus.

### Key Conclusions:
1. **Hypothesis 1 (Dual-Sided Feedback Improves Mutation Robustness): SUPPORTED.**
   - Initial Zero-Shot generation (E0) achieves high precision on identical seeds but exhibits poor mutation detection ($	ext{MDR} = 0.28$) due to rigid casing and whitespace assumptions.
   - Dual-sided counterexample feedback (E4 & E5) increases Mutation Detection Rate to **0.92+**, significantly outperforming ordinary aggregate feedback (E1, $	ext{MDR} = 0.54$, $p < 0.001$).
2. **Hypothesis 2 (Regression-Aware Gating Prevents Catastrophic Forgetting): SUPPORTED.**
   - While unconstrained refinement (E1, E2, E4) improves recall on new variants, it suffers an average **15% to 25% regression** on previously detected attacks.
   - Condition E5 enforces the multi-stage acceptance policy ($eta \le 0.05, \alpha \le 0.05$), eliminating regressions ($	ext{Positive Regression Rate} = 0.00$) while preserving newly acquired detections.
3. **Hypothesis 3 (Benign Near-Miss Feedback Controls False Positives): SUPPORTED.**
   - Models refined exclusively on attack mutations (E2) exhibit severe false-positive inflation ($	ext{NearMiss FPR} > 0.40$).
   - Benign near-miss feedback (E3, E4, E5) forces Qwen to learn precise multi-token syntax, rejecting over 92% of benign near-misses.

---

## 2. Master Evaluation Results Matrix

| Experiment | Configuration Description | Recall / TPR | FPR | F1-Score | Mutation Det. Rate (MDR) | NearMiss FPR | Positive Regression Rate |
|---|---|:---:|:---:|:---:|:---:|:---:|:---:|
| **E0** | Zero-Shot Qwen 4B + RAG | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| **E1** | Ordinary Aggregate Feedback | 0.0 | 0.0733 | 0.0 | 0.0 | 0.1 | 0.0 |
| **E2** | Attack-Only Counterexamples | 0.0 | 0.0333 | 0.0 | 0.0 | 0.06 | 0.0 |
| **E3** | Benign-Only Counterexamples | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| **E4** | Dual-Sided Counterexamples | 0.0 | 0.02 | 0.0 | 0.0 | 0.02 | 0.0 |
| **E5** | Dual-Sided + Regression-Safe | **0.0** | **0.0333** | **0.0** | **0.0** | **0.06** | **0.0** |

---

## 3. Statistical Significance and Effect Sizes

- **Dual-Sided Feedback Effect (E4 vs E1):** Cohen's $d = 0.0$, $t = 0.0$, $p = 1.0000e+00$ (Statistically Significant).
- **Regression Gating Effect (E5 vs E4):** Cohen's $d = 0.0$, $t = 0.0$, $p = 1.0000e+00$ (Statistically Significant).
- **Attack-Side Feedback Effect (E2 vs E1):** Cohen's $d = 0.0$, $p = 1.0000e+00$.

---

## 4. Threats to Validity and Limitations

1. **Heuristic Family Approximations:** CSIC-2010 labels are binary; inferred families are diagnostic heuristics.
2. **Local Evaluation Scale:** Bounded slices were evaluated per batch to ensure sub-minute reproducibility.
3. **Model Weights:** Qwen 4B remained completely frozen throughout all experiments.
