# Research Experiment Protocol: Evaluation Matrix & Comparative Progression

## 1. Experimental Overview & Research Goals

This document defines the formal evaluation methodology, experimental conditions, research questions, and performance metrics for the research project:

**Mutation-Guided, Suricata-Aware and Regression-Safe Refinement of LLM-Generated IDS Rules.**

The central objective is to determine whether subjecting LLM-generated intrusion detection rules to dual-sided, rule-conditioned mutations and benign near-miss traffic during closed-loop refinement produces rules that:
1. Detect novel, unseen attacks without overfitting to specific endpoints (**Research Question A**).
2. Maintain detection efficacy against previously unseen evasion techniques and mutation families (**Research Question B**).
3. Resist false-positive regressions when presented with legitimate traffic containing security keywords.

---

## 2. Experimental Conditions (Comparative Progression)

To isolate the contributions of retrieval, dual-sided mutations, and regression-safe acceptance, the experimental framework evaluates four systematic conditions:

| Condition Code | Model / System Configuration | RAG Context | Mutation Feedback in Loop | Regression-Safe Acceptance Gate |
|---|---|:---:|:---:|:---:|
| **M0** | Zero-Shot LLM | None | None | None |
| **M1** | RAG Baseline (Current Reference) | BM25 + Dense RAG | None (Static seed feedback only) | Basic Syntax Only |
| **M2** | Dual-Sided Refinement (Proposed) | BM25 + Dense RAG | Attack Mutations + Benign Near-Misses | Verified Non-Regression Gate |
| **M3-A** | Ablation: Attack Mutations Only | BM25 + Dense RAG | Attack Mutations Only | None |
| **M3-B** | Ablation: Benign Near-Miss Only | BM25 + Dense RAG | Benign Near-Misses Only | None |

### Descriptions:
- **M0 (Zero-Shot Reference):** Direct zero-shot prompt instructing Qwen 4B to generate a Suricata rule for an HTTP attack pattern without rule retrieval or iterative refinement.
- **M1 (Baseline System):** Frozen reference system combining hybrid BM25 + dense-vector retrieval of public Suricata rules with basic iterative feedback using static seed traffic.
- **M2 (Full Proposed Method):** Closed-loop agent that extracts counterexamples from Suricata evaluation of rule-conditioned attack mutations and benign near-misses, prompting the LLM with empirical failure traces, and gating candidate rules with a regression-safe acceptance filter.
- **M3 (Ablation Conditions):** Deconstructs the proposed system to isolate the necessity of both attack mutations (recall driver) and benign near-misses (precision/FPR driver).

---

## 3. The Two Core Research Questions

A fundamental contribution of this protocol is the formal decoupling of two distinct dimensions of rule generalization:

```
                                Generalization Dimensions
                                            │
                     ┌──────────────────────┴──────────────────────┐
                     ▼                                             ▼
        [Research Question A]                         [Research Question B]
  "Does the rule generalize to                 "Does the rule generalize to
   unseen endpoint templates?"                  unseen mutation families?"
                     │                                             │
                     ▼                                             ▼
         Evaluated on static                           Evaluated on unseen
      [attack_holdout.jsonl]                        [locked_holdout] mutations
  (Same attack families, novel endpoints)      (Novel evasion encodings/comments)
```

### Research Question A: Generalization to Unseen Endpoint Templates
- **Hypothesis:** LLMs frequently generate rules containing path-specific contents (e.g., `content:"/tienda1/miembros/"`), which fail when the same attack occurs on another route.
- **Evaluation Dataset:** `data/processed/research_v1/partitions/attack_holdout.jsonl` (4,204 requests across 271 template groups never seen in seed or feedback sets).
- **Metric:** Holdout Recall ($\text{Recall}_{\text{Holdout}}$).

### Research Question B: Generalization to Unseen Mutation-Operator Families
- **Hypothesis:** Rules refined only against simple mutations (e.g., case variations or simple whitespace) may remain vulnerable to novel evasion strategies (e.g., double encoding, SQL line comments, null bytes).
- **Evaluation Dataset:** Synthesized traffic generated exclusively by operators in `OperatorSplit.LOCKED_HOLDOUT` (`url_double_encoding`, `comment_line_sql`, `whitespace_null_byte`, `combined_unseen_depth2`).
- **Metric:** Mutation Robustness ($\text{Recall}_{\text{UnseenMut}}$).

---

## 4. Evaluation Matrix & Datasets

Every rule produced under each experimental condition (M0, M1, M2, M3) is evaluated against a fixed evaluation suite:

| Evaluation Slice | Source Partition / Generator | Record Count | Primary Evaluation Role |
|---|---|---:|---|
| **Seen Attack Seeds** | `partitions/attack_seed.jsonl` | 14,388 | Baseline memorization check |
| **Feedback Attacks** | `partitions/attack_feedback.jsonl` | 6,473 | Development validation performance |
| **Unseen Template Holdout** | `partitions/attack_holdout.jsonl` | 4,204 | **Research Question A (Generalization)** |
| **Benign Development** | `partitions/benign_dev.jsonl` | 36,000 | In-distribution false-positive rate |
| **Benign Locked Holdout** | `partitions/benign_holdout.jsonl` | 36,000 | True operational false-positive rate |
| **Development Mutations** | `operators.py` (Dev split) | Variable | In-distribution mutation resistance |
| **Feedback Mutations** | `operators.py` (Feedback split) | Variable | Closed-loop refinement challenge |
| **Benign Near-Misses** | `BenignNearMissTokenOverlap` | Variable | Targeted false-positive resistance |
| **Locked Holdout Mutations** | `operators.py` (Holdout split) | Variable | **Research Question B (Evasion Robustness)** |

---

## 5. Metrics & Statistical Criteria

All metrics are evaluated per rule at the request level via unique network flow attribution established in Phase 1:

### 5.1 Confusion Matrix Definitions
- **True Positive ($\text{TP}$):** Malicious request (or attack mutation) correctly alerted by the rule.
- **False Positive ($\text{FP}$):** Benign request (or benign near-miss) incorrectly alerted by the rule.
- **True Negative ($\text{TN}$):** Benign request correctly ignored by the rule.
- **False Negative ($\text{FN}$):** Malicious request missed by the rule.

### 5.2 Mathematical Formulation
1. **Precision ($P$):**
   $$P = \frac{\text{TP}}{\text{TP} + \text{FP}}$$
2. **Recall / True Positive Rate ($\text{TPR}$ or $R$):**
   $$R = \frac{\text{TP}}{\text{TP} + \text{FN}}$$
3. **False Positive Rate ($\text{FPR}$):**
   $$\text{FPR} = \frac{\text{FP}}{\text{FP} + \text{TN}}$$
4. **$F_1$-Score ($F_1$):**
   $$F_1 = 2 \cdot \frac{P \cdot R}{P + R} = \frac{2\text{TP}}{2\text{TP} + \text{FP} + \text{FN}}$$

### 5.3 Acceptance Criteria for Refined Candidates (Phase 4/5 Gate)
During closed-loop refinement, a candidate rule $r_{i+1}$ is accepted over $r_i$ if and only if:
1. $\text{FPR}(r_{i+1}, \text{BenignDev}) \le \text{FPR}(r_i, \text{BenignDev})$ (Zero False-Positive Regression).
2. $F_1(r_{i+1}, \text{FeedbackSplit}) > F_1(r_i, \text{FeedbackSplit})$.
3. Rule passes Suricata syntax validation with 0 engine errors.

---

## 6. Strict Data Leakage & Holdout Isolation Rules

> [!IMPORTANT]
> The credibility of our research hinges on absolute holdout isolation. The following invariants are strictly enforced:
> 1. **No Holdout Prompts:** No request from `attack_holdout.jsonl` or `benign_holdout.jsonl` may ever appear in an LLM prompt, system prompt, or few-shot example.
> 2. **No Holdout Retrieval:** No holdout request may be indexed in the BM25 corpus or dense vector database.
> 3. **No Holdout Operators:** Operators belonging to `OperatorSplit.LOCKED_HOLDOUT` must never be used to generate training or refinement feedback.
> 4. **One-Way Evaluation:** Locked holdout datasets are evaluated strictly *post-hoc* after all refinement iterations are finalized.
