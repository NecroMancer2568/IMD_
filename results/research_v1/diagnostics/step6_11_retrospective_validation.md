# STEP 6.11 — Retrospective Validation Report

## 1. Executive Summary

This report documents the rigorous retrospective re-evaluation of all 27 historical candidates generated across experimental conditions E0–E5 during Step 6.9, evaluated against the canonical Step 6.11 stratified attack-family ground truth without generating new rules or querying the LLM.

The evaluation artifact is persisted at [`results/research_v1/experiments/pilot_step6_9/retrospective_step6_11.json`](file:///d:/IMDAI/results/research_v1/experiments/pilot_step6_9/retrospective_step6_11.json).

---

## 2. Retrospective Acceptance Reconciliation

Under Step 6.9 legacy binary evaluation:
- Mode E2 v1 (`alert http ... content:"pwd=es%27pec%27ia%2Fl"; ...`) was accepted as an incumbent because it alerted on 1 malicious request (`attack_feedback_72066`).
- Mode E4 v6 (`alert http ... content:"/tienda1/publico/autenticar.jsp"; content:"modo=entrar&login=modestin&pwd=es%27pec%27ia%2Fl&remember=off&B1=Entrar"; ...`) was similarly promoted.

Under Step 6.11 Stratified Acceptance Gating:
1. `attack_feedback_72066` is adjudicated as `ambiguous_or_unclassified` (unstructured quote manipulation).
2. Mode E2 v1 achieves `target_tp = 0`, `target_recall = 0.0`, `ambiguous_excluded_count = 1`.
3. Mode E4 v6 achieves `target_tp = 0`, `target_recall = 0.0`, `ambiguous_excluded_count = 1`.
4. Both candidates strictly violate Gate 3 Non-Vacuous Detection (`target_tp >= 1`).
5. **Both are definitively classified as `REJECTED_FOR_TARGET_FAMILY_ACCEPTANCE`**.

---

## 3. Retrospective Candidate Distribution

| Condition | Candidates Evaluated | Legacy Accepted | Stratified Accepted | Status Distribution |
| :--- | :---: | :---: | :---: | :--- |
| **E0** (Zero-Shot) | 1 | 0 | 0 | 1 `REJECTED_FOR_TARGET_FAMILY_ACCEPTANCE` |
| **E1** (Empirical) | 4 | 0 | 0 | 4 `REJECTED_FOR_TARGET_FAMILY_ACCEPTANCE` |
| **E2** (Attack CEs) | 6 | 1 | 0 | 4 `REJECTED_FOR_TARGET_FAMILY_ACCEPTANCE`, 2 `REJECTED_SYNTAX_INVALID` |
| **E3** (Dual CEs) | 4 | 0 | 0 | 4 `REJECTED_FOR_TARGET_FAMILY_ACCEPTANCE` |
| **E4** (RAG + Dual) | 6 | 1 | 0 | 2 `REJECTED_FOR_TARGET_FAMILY_ACCEPTANCE`, 4 `REJECTED_SYNTAX_INVALID` |
| **E5** (Reg-Safe) | 6 | 0 | 0 | 5 `REJECTED_FOR_TARGET_FAMILY_ACCEPTANCE`, 1 `REJECTED_SYNTAX_INVALID` |
| **Total** | **27** | **2** | **0** | **100% Correct Non-Vacuous Rejection** |

---

## 4. Conclusion

The retrospective evaluation validates that the stratified acceptance policy completely eliminates pseudo-incumbents resulting from ambiguous parameter matching or non-target alert leakage.

