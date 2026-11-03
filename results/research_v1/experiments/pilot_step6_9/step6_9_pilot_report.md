# Step 6.9 Pilot Report: Generalization Attribution, Incumbent Integrity and Experimental Result Reconciliation

## 1. Executive Summary and Final Classification

The Step 6.9 controlled pilot experiment has completed across all six conditions (E0–E5) using the aligned SQL injection seed `attack_seed_72065` (template group `8645e83b81dd3304`), Suricata 8.0.7, canonical configuration `test_suricata_eve.yaml`, and the local `qwen2.5:3b` model.

**Overall Step 6.9 Classification: `STEP6_9_PARTIALLY_SUCCESSFUL`**

### Summary of Successes:
1. **Candidate & Incumbent Integrity Fully Restored:**
   - Regression metrics for unparented candidates (Candidate v1 and unparented bootstrap candidates) now strictly report `comparison_status: "not_applicable_no_parent"` with null paired comparison fields.
   - Incumbent retention semantics are strictly preserved: no-op duplicates cannot replace active incumbents (`candidate_promoted: false`, `incumbent_retained: true`, `promotion_status: "no_op_retained_incumbent"`).
   - Post-refinement generalization validation explicitly tags whether evaluation was conducted on an accepted incumbent (`generalization_validation_of_accepted_incumbent`) or a terminal diagnostic candidate (`diagnostic_validation_of_terminal_candidate`).
2. **Empirical Refinement Lifecycle Functional Across E0–E5:**
   - E0 (Zero-Shot) evaluated Candidate v1 and correctly terminated without refinement.
   - E1 through E5 completed empirical feedback rounds on the group-disjoint discovery partition (`f9ca5b682a2fe9a3`).
   - Two conditions produced non-vacuous accepted incumbents on discovery data:
     - **E2:** Candidate v1 accepted (TP=1, FP=0, F1=0.0645).
     - **E4:** Candidate v6 accepted at iteration 5 via bootstrap refinement (TP=1, FP=0, F1=0.0645).
3. **Purity and Feedback Isolation:**
   - Zero leakage from generalization-validation (`f7a5a6e57b15fd31`) or locked holdout partitions into discovery refinement.

### Remaining Scientific Challenge:
- Both accepted incumbents (E2 and E4) overfitted to the authentication endpoint literals (`pwd=es%27pec%27ia%2Fl` and full body query strings).
- Consequently, upon one-time generalization-validation against the shopping cart endpoint `/anadir.jsp`, both incumbents achieved **0 True Positives (Recall=0.00, F1=0.00)**.
- The `qwen2.5:3b` model struggled to synthesize pure abstract SQL injection syntax (e.g., matching SQL operators without endpoint/parameter names) despite explicit decoupling prompts.

---

## 2. Experimental Setup and Seed Alignment

- **Project:** IMDAI (MG-SARR)
- **Branch:** `phase4-5-counterexample-refinement`
- **Suricata Engine:** 8.0.7 with canonical configuration `test_suricata_eve.yaml`
- **Model / Provider:** `qwen2.5:3b` via Ollama (`http://localhost:11434/v1`), temperature 0.1
- **Target Seed:** `attack_seed_72065` (SQL injection, GET `/tienda1/publico/autenticar.jsp`, Group `8645e83b81dd3304`)
- **Discovery Partition:** Group `f9ca5b682a2fe9a3` (POST `/tienda1/publico/autenticar.jsp`, 30 Malicious, 30 Benign)
- **Generalization-Validation Partition:** Group `f7a5a6e57b15fd31` (GET `/tienda1/publico/anadir.jsp`, 30 Malicious, 30 Benign)
- **Refinement Budget:** Up to 5 empirical iterations per condition
- **Acceptance Policy Thresholds:** `min_true_positives = 1`, `max_fpr = 0.05`, `max_regression_rate = 0.05`

---

## 3. Comparative Summary Across Conditions E0–E5

| Mode | Candidates Generated | Evaluated on Discovery | Accepted Incumbents | Discovery Mean Recall | Discovery Mean FPR | Discovery Mean F1 | Incumbent ID | Generalization Validation Recall | Generalization Validation F1 | Status |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| **E0** | 1 | 1 | 0 | 0.0000 | 0.0333 | 0.0000 | None | N/A | N/A | `budget_exhausted: null` |
| **E1** | 4 | 4 | 0 | 0.0000 | 0.0083 | 0.0000 | None | N/A | N/A | `no_valid_incumbent` |
| **E2** | 6 | 4 | 1 | 0.0167 | 0.0000 | 0.0323 | `cand_v1_9900001` | 0.0000 | 0.0000 | `completed` |
| **E3** | 4 | 4 | 0 | 0.0000 | 0.0083 | 0.0000 | None | N/A | N/A | `no_valid_incumbent` |
| **E4** | 6 | 3 | 1 | 0.0111 | 0.0111 | 0.0215 | `cand_v6_9900001` | 0.0000 | 0.0000 | `completed` |
| **E5** | 6 | 5 | 0 | 0.0000 | 0.0000 | 0.0000 | None | N/A | N/A | `no_valid_incumbent` |

---

## 4. Condition-by-Condition Analysis

### Condition E0: Zero-Shot Generation
- **Candidate v1:**
  ```suricata
  alert http $HOME_NET any -> $HOME_NET 8080 ( msg:"Malicious login attempt"; http.method; content:"GET"; http.uri; content:"/tienda1/publico/autenticar.jsp"; sid:9900001; rev:1; )
  ```
- **Discovery Evaluation:** Matched 0 malicious requests (all malicious requests in discovery group `f9ca5b682a2fe9a3` use method POST). Matched 1 benign request (GET).
- **Decision:** Rejected (`TP=0 < 1`). In accordance with E0 zero-shot definition, no empirical refinement rounds were initiated.

### Condition E1: Baseline Empirical Feedback
- **Candidate Lineage:** v1 $\rightarrow$ v2 $\rightarrow$ v3 $\rightarrow$ v4.
- **Behavior:**
  - Candidate v1 was rejected (`http.method; content:"GET"`).
  - Candidates v2, v3, and v4 attempted to match the full concatenated form body:
    `content:"modo=entrar&login=modestin&pwd=es%27pec%27ia%2Fl&remember=off&B1=Entrar"`.
  - However, the model scoped this content match under `http.uri;` rather than `http.request_body;`, failing to trigger on POST traffic.
  - Stalled on consecutive no-op mutations at Iteration 3. No incumbent accepted.

### Condition E2: Attack Counterexamples
- **Candidate v1 (Initial Incumbent):**
  ```suricata
  alert http $HOME_NET any -> $HOME_NET 8080 ( msg:"Malicious login attempt"; content:"pwd=es%27pec%27ia%2Fl"; sid:9900001; rev:1; )
  ```
  - Directly inspected TCP payload for `pwd=es%27pec%27ia%2Fl`.
  - Matched 1 malicious request in discovery (`TP=1, FP=0`), meeting Gate 3 and becoming the accepted incumbent.
- **Refinement Iterations v2–v6:**
  - The model attempted to mutate the rule: v2 added method POST and URI restrictions, v3 repeated v1 (no-op duplicate retained v1), v4 attempted regex hex syntax `pwd=|';|DROP|` (syntax failed), v5 and v6 attempted unanchored wildcards `pwd=.*` (matched 0 due to literal byte semantics in Suricata).
  - In each case, incumbent v1 was strictly preserved (`incumbent_retained: true`, `incumbent_candidate_id: cand_v1_9900001`).
- **Generalization Validation:**
  - Evaluated on `/anadir.jsp` (Group `f7a5a6e57b15fd31`).
  - Achieved **0 True Positives**, because `/anadir.jsp` does not contain the parameter `pwd=` or the string `pwd=es%27pec%27ia%2Fl`.

### Condition E3: Benign Counterexamples
- **Candidate Lineage:** v1 $\rightarrow$ v2 $\rightarrow$ v3 $\rightarrow$ v4.
- **Behavior:**
  - Refinement prompts focused on eliminating benign false alarms.
  - Model over-specialized on the authentication path and concatenated parameters (`modo=entrar...`).
  - Stalled on consecutive identical semantic fingerprints at Iteration 3. No incumbent accepted.

### Condition E4: Dual-Sided Counterexamples
- **Candidate Lineage:** v1 $\rightarrow$ v2 $\rightarrow$ v3 $\rightarrow$ v4 $\rightarrow$ v5 $\rightarrow$ v6.
- **Behavior:**
  - Candidate v1 rejected (`TP=0`).
  - Iteration 1 (v2) attempted invalid alternation `content:"GET|POST"` (Suricata syntax failed).
  - Iteration 2 (v3) specified POST with path `/tienda1/publico/autenticar.jsp`, matching 0 TP.
  - Iterations 3 and 4 attempted variations with combined body literals.
  - **Iteration 5 (Candidate v6):**
    ```suricata
    alert http $HOME_NET any -> $HOME_NET 8080 ( msg:"Malicious login attempt"; content:"/tienda1/publico/autenticar.jsp"; content:"modo=entrar&login=modestin&pwd=es%27pec%27ia%2Fl&remember=off&B1=Entrar"; sid:9900001; rev:5; )
    ```
    - Matched request `attack_feedback_72066` on the raw stream, achieving `TP=1, FP=0`.
    - Promoted to accepted incumbent via bootstrap refinement (`promotion_status: "promoted_bootstrap_incumbent"`).
- **Generalization Validation:**
  - Achieved **0 True Positives** on `/anadir.jsp` due to exact string binding to `/autenticar.jsp` and parameter literals.

### Condition E5: Dual-Sided Regression-Safe Refinement
- **Candidate Lineage:** v1 $\rightarrow$ v2 $\rightarrow$ v3 $\rightarrow$ v4 $\rightarrow$ v5 $\rightarrow$ v6.
- **Behavior:**
  - Candidate v1 generated `content:"pwd=es%27pec%27ia%2FL"` (capital L at end), matching 0 TP.
  - Iterations 1..4 attempted `pwd=.*` or `pwd=.*'` which failed Suricata matching or produced 0 TP.
  - Iteration 5 correctly placed `http.request_body; content:"pwd=.*'";`, but was blocked by semantic linting due to regex wildcard `.*` in literal content.
  - Terminated after 5 iterations without an accepted incumbent.

---

## 5. Audit Deliverables and Implementation Verification

All audit deliverables and artifacts specified in Step 6.9 have been completed:
1. `results/research_v1/diagnostics/step6_9_generalization_attribution.md`: Detailed attribution of the 7 candidate predicate categories and deep-dive of E2 incumbent failure.
2. `results/research_v1/diagnostics/step6_9_generalization_test_design.md`: Formal evaluation of orthogonal generalization test feasibility (`ORTHOGONAL_GENERALIZATION_DESIGN_PARTIAL`).
3. `results/research_v1/diagnostics/step6_9_candidate_promotion_audit.md`: Complete audit of Candidate Promotion and Regression Accounting semantics.
4. `results/research_v1/experiments/pilot_step6_9/pilot_comparison_report.json`: Machine-readable results with strict null accounting for unparented regression and clear generalization evaluation labeling.
5. `test/test_bootstrap_refinement.py`: Unit and integration test suite passing 100% (135/135 tests passing project-wide).

