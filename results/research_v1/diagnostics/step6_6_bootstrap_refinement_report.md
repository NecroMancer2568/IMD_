# IMDAI — Step 6.6 Experiment Report
## Bootstrap Refinement After Initial Candidate Rejection Across E0–E5

## 1. Executive Summary

This report documents the architectural implementation, regression testing, and empirical evaluation of **Step 6.6: Bootstrap Refinement After Initial Candidate Rejection** in the IMDAI MG-SARR research pipeline.

In previous iterations (Step 6.5), when an initial Candidate v1 failed the non-vacuous true-positive threshold (`min_true_positives = 1`), the `RefinementEngine` aborted immediately with `status = "no_valid_incumbent"`. This prevented empirical refinement conditions (E1–E5) from ever receiving diagnostic feedback or generating subsequent candidate mutations (v2..v6).

Step 6.6 decouples candidate rejection from refinement termination by introducing **Bootstrap Refinement**:
- When Candidate v1 fails acceptance, E0 terminates cleanly with `status = "no_valid_incumbent"`.
- E1–E5 do not terminate; they enter the bootstrap refinement state, extract discovery-side empirical counterexamples and confusion diagnostics, pass them to the LLM according to condition-specific prompt strategies, and iteratively generate Candidate v2 through v6 (up to `max_refinement_iterations = 5`).
- Never is a zero-TP candidate installed as an incumbent rule.
- Candidates evaluated prior to establishing an incumbent explicitly record `regression_metrics = {"status": "not_applicable_no_accepted_incumbent"}` without fabricating regression statistics.

```text
BOOTSTRAP_REFINEMENT_OPERATIONAL
```

---

## 2. Experimental Setup and Environment

| Parameter | Configuration / Version |
|---|---|
| **Pipeline Stage** | Step 6.6 Comparative Pilot Rerun |
| **Branch** | `phase4-5-counterexample-refinement` |
| **Python Environment** | Python 3.14.6 (`.venv`) |
| **Suricata Engine** | Suricata 8.0.7 RELEASE (Windows x64) |
| **Suricata Configuration** | `test_suricata_eve.yaml` (`HOME_NET: "[127.0.0.1]"`) |
| **LLM Provider / Model** | Ollama / `qwen2.5:3b` (`http://localhost:11434/v1`) |
| **Temperature / Completion Budget** | `0.1` / `512` |
| **Max Refinement Iterations** | 5 (`max_refinement_iterations = 5`) |
| **Seed ID Tested** | `attack_seed_72001` (Template Group `8191ba2c96e919d4`) |
| **Candidate Lineage Enforced** | `v1 -> v2 -> v3 -> v4 -> v5 -> v6` (6 candidates maximum) |
| **Holdout Partitions** | Completely locked (unaccessed) |

---

## 3. Comparative Summary Across Experimental Conditions E0–E5

The comparative pilot was executed into `results/research_v1/experiments/pilot_step6_6/` with machine-readable bookkeeping in `results/research_v1/experiments/pilot_step6_6/pilot_comparison_report.json`.

| Mode | Seeds | Total Generated | Init Gen | Bootstrap Attempts | Normal Attempts | Evaluated | Lint Rejected | Syntax Rejected | Policy Rejected | Rules Accepted | Incumbent Established | Budget Exhausted | Final Status |
|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| **E0** | 1 | 1 | 1 | 0 | 0 | 1 | 0 | 0 | 1 | **0** | No | Yes | `no_valid_incumbent` |
| **E1** | 1 | 6 | 1 | 5 | 0 | 1 | 5 | 0 | 1 | **0** | No | Yes | `no_valid_incumbent` |
| **E2** | 1 | 6 | 1 | 5 | 0 | 2 | 0 | 4 | 2 | **0** | No | Yes | `no_valid_incumbent` |
| **E3** | 1 | 6 | 1 | 5 | 0 | 1 | 5 | 0 | 1 | **0** | No | Yes | `no_valid_incumbent` |
| **E4** | 1 | 6 | 1 | 5 | 0 | 3 | 2 | 1 | 3 | **0** | No | Yes | `no_valid_incumbent` |
| **E5** | 1 | 6 | 1 | 5 | 0 | 6 | 0 | 0 | 6 | **0** | No | Yes | `no_valid_incumbent` |

---

## 4. Condition-Specific Behavioral and Lineage Analysis

### 4.1 Condition E0 (Zero-Shot Baseline)
- Generated Candidate v1 (`alert http ... msg:"Malicious POST request to /anadir.jsp"; http.method; content:"POST"; http.uri; content:"/tienda1/publico/anadir.jsp"; sid:9900001; rev:1;`).
- Passed Gate 0 (Linter) and Gate 1 (Suricata 8.0.7 Syntax Validation).
- Evaluated on acceptance traffic: `TP = 0, FP = 1, FN = 30`.
- Rejected at Gate 3 (`min_true_positives = 1`).
- Because E0 does not engage in empirical refinement, it terminated immediately without invoking the LLM for feedback.
- Final Status: `no_valid_incumbent`, exactly 1 candidate generated.

### 4.2 Condition E1 (Baseline Aggregate Empirical Feedback)
- Generated Candidate v1 (TP=0, rejected).
- Entered bootstrap refinement and ran all 5 configured empirical iterations (`v2` through `v6`).
- Refinement prompt supplied aggregate confusion matrix metrics (`TP=0, FP=1, FN=30, Recall=0.00, FPR=0.03, F1=0.00`) and the rejection reason.
- LLM attempted to append the request body parameters into `http.uri`, triggering Gate 0 `HTTP_EVIDENCE_BUFFER_MISMATCH` rejection across iterations `v2` through `v6`.
- Exactly 6 candidates generated in unbroken lineage (`v1 -> v2 -> v3 -> v4 -> v5 -> v6`).

### 4.3 Condition E2 (Attack-Side Counterexamples)
- Generated Candidate v1 (TP=0, rejected).
- Entered bootstrap refinement and executed 5 iterations.
- Received missed attack counterexamples extracted from discovery traffic (`/autenticar.jsp`).
- Prompted LLM to generalize detection: LLM adapted rule to target `/autenticar.jsp` (`Candidate v2` evaluated: `TP=0, FP=0, FN=30`), then attempted syntax alternation tokens (`content:"POST|GET"` and multiple raw contents without sticky buffer context), which were correctly flagged as invalid syntax by Suricata 8.0.7 (`v3` through `v6`).
- Lineage preserved cleanly across all 6 candidate versions.

### 4.4 Condition E3 (Benign-Side Counterexamples)
- Generated Candidate v1 (TP=0, FP=1 on `benign_dev_18002`, rejected).
- Prompted with benign false-positive counterexample details.
- Attempted to constrain rule using body parameters inside `http.uri`, correctly intercepted by Gate 0 semantic linter.
- All 5 bootstrap rounds executed; exhausted budget with `no_valid_incumbent`.

### 4.5 Condition E4 (Dual-Sided Counterexamples)
- Prompted with dual-sided counterexamples (missed attacks + false alarms).
- Evaluated 3 candidates (`v1`, `v2`, `v3`) against acceptance PCAP. Candidate v2 and v3 achieved `TP=0, FP=1`, failing Gate 3. Candidates `v4` failed Suricata syntax; `v5` and `v6` failed semantic buffer linting.
- Completed full 5-round bootstrap lineage.

### 4.6 Condition E5 (Dual-Sided Regression-Aware Refinement)
- Prompted with full dual-sided counterexamples plus non-regression anchors.
- All 6 generated candidates (`v1` through `v6`) were structurally valid and syntactically validated by Suricata 8.0.7.
- 100% of candidates (6/6) were evaluated against live acceptance loopback traffic.
- Each candidate evaluated to `TP=0, FP=1`, each was rejected at Gate 3 for failing the minimum true positive threshold, and each correctly recorded `regression_metrics = {"status": "not_applicable_no_accepted_incumbent"}`.
- Zero-TP candidates were strictly prevented from becoming accepted incumbents.
- The 5-iteration budget was exhausted cleanly with `status = "no_valid_incumbent"`.

---

## 5. Verification of Critical Architectural Requirements

1. **Bootstrap Refinement Activation:** Zero-TP v1 no longer aborts E1–E5. All 5 refinement modes actively ran up to the configured limit.
2. **Empirical Refinement Budget:** Exactly 5 empirical rounds were enforced across all conditions, producing the exact `v1 -> v2 -> v3 -> v4 -> v5 -> v6` candidate lineage.
3. **No Vacuous Incumbent:** Zero rejected candidates became accepted incumbents (`rules_accepted = 0`).
4. **Regression Metric Authenticity:** Candidates evaluated before an incumbent was established recorded `not_applicable_no_accepted_incumbent`, eliminating fabricated regression rates.
5. **Discovery Feedback vs. Acceptance Evaluation:** Feedback counterexamples were extracted exclusively from discovery requests (`experiment_discovery_gt.jsonl`), preserving acceptance traffic for independent gating.
6. **Condition Distinctness:** The 5 refinement conditions preserved their unique feedback prompts and diagnostic strategies.
7. **Test Suite Verification:** All 132 tests in the project test suite pass with 100% compliance (`pytest test/`).

---

## 6. Final Status Classification

```text
STEP6_6_BOOTSTRAP_REFINEMENT_SUCCESSFUL
```

