# Phase 5 — Regression-Aware Candidate Acceptance Methodology

## 1. Executive Summary & Problem Formulation

In iterative IDS rule refinement, an LLM-generated rule might appear to improve performance if aggregate detection metrics increase. However, naive acceptance criteria (such as accepting any rule with higher recall or F1) suffer from two fatal failure modes:
1. **False-Positive Explosions:** An LLM frequently achieves higher recall by deleting specific constraints, transforming a narrow rule into an overly broad rule that alerts on common web patterns.
2. **Catastrophic Regressions on Known Attacks:** An LLM might alter detection keywords to catch a new variant but simultaneously drop conditions that detected previously successful attack samples.

**Phase 5 establishes a formal, regression-aware acceptance mechanism:**
- Every newly generated candidate rule $R_{i+1}$ is compared in a **paired evaluation** against its parent incumbent $R_i$ on the **identical development acceptance suite**.
- A **Protected Positive Suite** preserves previously detected malicious requests to prevent regression.
- A **multi-stage gating policy** evaluates structural validity, evaluation integrity, false-positive budgets, regression allowances, and Pareto dominance before accepting any rule.
- If a candidate violates any gate, it is **rejected**, and the system automatically rolls back to the incumbent rule.

---

## 2. Multi-Stage Acceptance Gates

```text
                       Newly Generated Candidate Rule
                                     │
                                     ▼
                [Gate 1: Structural Validity]
                - Suricata syntax check (-T)
                - Valid SID & rev
                - Supported buffer selectors
                                     │ Pass
                                     ▼
                [Gate 2: Evaluation Validity]
                - Replay execution succeeded
                - Total evaluated == Expected count
                - EVE output valid
                                     │ Pass
                                     ▼
                [Gate 3: False-Positive Constraint]
                - FPR(R) <= alpha (default 0.05)
                - No runaway newly introduced FPs
                                     │ Pass
                                     ▼
                [Gate 4: Positive Preservation (Regression Check)]
                - Regression rate <= beta (default 0.05)
                - Lost protected detections <= budget
                                     │ Pass
                                     ▼
                [Gate 5: Generalization Improvement]
                - Delta TPR >= min_improvement OR Delta F1 > 0
                - Candidate Pareto-dominates or breaks ties
                                     │ Pass
                                     ▼
                         [Gate 6: ACCEPT Candidate]
                - Incumbent updated: R_parent <- R_candidate
                - Protected Positive Suite updated with new TPs
```

---

## 3. Mathematical Optimization Formulation

The candidate acceptance decision solves the constrained optimization problem:

$$\max_{R} \quad \text{TPR}(R, \mathcal{D}_{\text{acceptance}})$$

Subject to:
1. $\text{ValidSyntax}(R) = \text{True}$
2. $\text{FPR}(R, \mathcal{D}_{\text{acceptance}}) \le \alpha$
3. $\text{RegressionRate}(R, R_{\text{parent}}, \mathcal{P}) \le \beta$
4. $\Delta \text{TPR}(R, R_{\text{parent}}) \ge 0 \quad \text{or} \quad \Delta F_1(R, R_{\text{parent}}) > 0$

Where:
- $R$: Candidate rule.
- $R_{\text{parent}}$: Current accepted incumbent rule.
- $\mathcal{D}_{\text{acceptance}}$: Development acceptance evaluation dataset (strictly disjoint from discovery traffic).
- $\mathcal{P}$: Protected Positive Suite.
- $\alpha$: Configured false-positive rate budget (default $\alpha = 0.05$).
- $\beta$: Configured regression rate allowance (default $\beta = 0.05$).

---

## 4. Protected Positive Regression Suite

The `ProtectedPositiveSuite` maintains the collection of verified malicious requests successfully detected by previously accepted rules:

### 4.1 Accumulation Protocol
When a candidate $R_k$ is accepted:
1. All requests in $\mathcal{D}_{\text{acceptance}}$ where `label == "malicious"` and $R_k$ produced an attributable alert are extracted.
2. Newly alerted requests are added to $\mathcal{P}$ alongside their metadata (`request_id`, `parent_id`, `mutation_operator`, `rule_version`).
3. Detections in $\mathcal{P}$ are immutable; once protected, subsequent candidates must maintain coverage.

### 4.2 Regression Metric Calculations
When evaluating candidate $R_{k+1}$:
- **Lost Detections ($\mathcal{L}$):**
  $$\mathcal{L} = \{ x \in \mathcal{P} \mid R_{k+1}(x) = 0 \}$$
- **Regression Count:**
  $$\text{RegressionCount} = |\mathcal{L}|$$
- **Regression Rate:**
  $$\text{RegressionRate} = \frac{|\mathcal{L}|}{\max(1, |\mathcal{P}|)}$$
- **Gained Detections ($\mathcal{G}$):** Malicious requests missed by $R_k$ but detected by $R_{k+1}$.
- **Net Positive Gain:**
  $$\text{NetGain} = |\mathcal{G}| - |\mathcal{L}|$$

---

## 5. Candidate Comparison & Pareto Dominance

The `CandidateComparator` computes paired deltas between candidate and incumbent metrics on identical acceptance traffic:
- $\Delta \text{TP} = \text{TP}_{\text{cand}} - \text{TP}_{\text{parent}}$
- $\Delta \text{FP} = \text{FP}_{\text{cand}} - \text{FP}_{\text{parent}}$
- $\Delta \text{TPR} = \text{TPR}_{\text{cand}} - \text{TPR}_{\text{parent}}$
- $\Delta \text{FPR} = \text{FPR}_{\text{cand}} - \text{FPR}_{\text{parent}}$
- $\Delta F_1 = F_{1,\text{cand}} - F_{1,\text{parent}}$

### 5.1 Pareto Dominance Definition
A candidate rule $R$ **strictly Pareto-dominates** parent $R_{\text{parent}}$ if and only if:
$$\text{TPR}(R) \ge \text{TPR}(R_{\text{parent}}) \quad \land \quad \text{FPR}(R) \le \text{FPR}(R_{\text{parent}})$$
With at least one strict inequality.

### 5.2 Deterministic Tie-Breaking Ordering
When candidate and parent metrics are comparable or tied:
1. **Lower Regression Count:** Rule with fewer lost protected detections is preferred.
2. **Lower False-Positive Rate:** Rule with lower FPR is preferred.
3. **Higher Attack Detection (TPR):** Rule with higher recall is preferred.
4. **Incumbent Preservation:** If metrics are identical, the incumbent parent is retained to avoid unnecessary churn.

---

## 6. Immutable Candidate History & Rollback

The `CandidateHistoryTracker` records every generated candidate into an append-only JSONL log (`results/research_v1/refinement/candidate_history.jsonl`):
- **Candidate Metadata:** `candidate_id`, `parent_candidate_id`, `version`, `sid`, `rule_text`.
- **Evaluation Status:** `syntax_valid`, `evaluation_status`, `accepted`.
- **Decision Records:** `rejection_reason`, gate pass/fail summary.
- **Metric Snapshots:** Complete request-level confusion matrix.
- **Rollback Invariant:** If a candidate is rejected at any iteration, the active rule remains the last accepted incumbent version. Historical versions are never overwritten.
