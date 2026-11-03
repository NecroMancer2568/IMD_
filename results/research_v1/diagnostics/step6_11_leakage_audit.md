# Step 6.11 Audit: Payload-Template Leakage and Holdout Isolation Report

## 1. Executive Summary

This report provides the formal leakage audit across the development partitions, exposed validation groups, and the locked evaluation holdouts.

- **Holdout Isolation Certification:** The locked evaluation holdouts (`attack_holdout.jsonl` and `benign_holdout.jsonl`) remain completely unopened, unindexed, and unread.
- **Validation Group Exposure Finding:** Group `f7a5a6e57b15fd31` (GET `/tienda1/publico/anadir.jsp`) was exposed during Steps 6.8, 6.9, and 6.10 as the post-refinement validation set. While its requests never leaked into refinement prompts, its performance metrics are already known. It is formally classified as an **Exposed Retrospective Partition**.
- **Unseen Generalization Partition:** Groups `6fb42be11213009c` and `ef3f1a3d00f5816b` (`/tienda1/publico/registro.jsp`) are certified as **Unexposed Development Partitions** eligible for future true generalization testing.

---

## 2. Leakage and Exposure Matrix

| Partition / Group | Total Records | Role in Steps 6.8–6.10 | Leakage into Prompts? | Exposure Status | Eligible Role in Future Experiments |
| :--- | :---: | :--- | :---: | :--- | :--- |
| **`8645e83b81dd3304`** | 323 | Target seed source (`attack_seed_72065`) | Seed only | Seed Partition | Refinement Seed source |
| **`f9ca5b682a2fe9a3`** | 323 | Discovery feedback partition | Yes (Iterative feedback) | Exposed Development | Discovery / Refinement Loop |
| **`f7a5a6e57b15fd31`** | 268 | Generalization-validation set | No | **Exposed Validation** | Retrospective Re-evaluation only |
| **`8191ba2c96e919d4`** | 268 | POST `/anadir.jsp` | No | Unexposed Counterpart | Method Transfer Testing |
| **`6fb42be11213009c`** | 282 | GET `/registro.jsp` | No | **Unexposed Clean** | Unseen Generalization Validation |
| **`ef3f1a3d00f5816b`** | 282 | POST `/registro.jsp` | No | **Unexposed Clean** | Unseen Generalization Validation |
| **`attack_holdout.jsonl`** | 4,204 | Locked final attack benchmark | No | **LOCKED / UNTOUCHED** | Strictly Reserved for Final Evaluation |
| **`benign_holdout.jsonl`** | 36,000 | Locked final benign benchmark | No | **LOCKED / UNTOUCHED** | Strictly Reserved for Final Evaluation |

---

## 3. Phase 2 Gate Decision

**Phase 2 Gate: PASSED.**
Payload fingerprinting, partition topology, and leakage audit are complete.
Step 6.11 execution proceeds to Phase 3 (Stratified Metric Engine Implementation).

