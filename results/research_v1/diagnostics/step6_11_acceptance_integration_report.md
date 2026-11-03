# STEP 6.11 — Acceptance Policy Integration Report

## 1. Executive Summary

This report documents the architectural hardening and integration of stratified target-family awareness into the MG-SARR acceptance gating pipeline (`AcceptancePolicy`, `RefinementEngine`, `RegressionAnalyzer`, `CounterexampleExtractor`).

Under legacy acceptance gating, candidates were evaluated on binary labels (`malicious` vs `benign`). This permitted non-target attacks (such as cross-site scripting or server-side includes) or ambiguous parameter manipulations (such as `attack_feedback_72066` matching `pwd=es'pec'ia/l`) to trigger alerts that satisfied the non-vacuous detection gate (`min_true_positives = 1`) for SQL injection detectors.

---

## 2. Integrated Gating Changes

### 2.1 AcceptancePolicy (`src/ids_agent/acceptance/policy.py`)
- **Configurable `target_family`**: Acceptance policy instances now support an explicit target family filter (`target_family="sql_injection"`).
- **Stratified Gate 3**:
  - Non-vacuous detection requires `target_tp >= min_true_positives`. If a candidate detects only non-target attacks or ambiguous tokens, `target_tp = 0` and the candidate is strictly rejected.
  - False positive budget is constrained by `benign_fpr <= max_fpr`, guaranteeing that non-target attacks do not falsely inflate the false alarm rate.
- **Protected Positive Suite Invariant**:
  - Only confirmed target-family detections are admitted into the `ProtectedPositiveSuite`. Non-target attack detections are not protected across iterations.

### 2.2 CounterexampleExtractor (`src/ids_agent/counterexamples/extraction.py`)
- **Target-Family Filtered Extraction**: `extract(..., target_family="sql_injection")` ensures that missed attacks passed to the diagnoser and LLM prompt are strictly true SQL injection attacks. Non-target attacks (e.g. XSS, SSI) are discarded from target false-negative sets, preventing the LLM from attempting to generalize a SQLi rule to match HTML tags or SSI commands.

### 2.3 RefinementEngine (`src/ids_agent/refinement/engine.py`)
- Integrated `target_family` throughout candidate lifecycle gating, counterexample extraction, and diagnostic validation.

---

## 3. Rejection Proof of Ambiguous Detection (`attack_feedback_72066`)

To formally prove that candidates matching ambiguous patterns cannot be promoted to incumbents:
1. Candidate evaluated on discovery traffic triggers alert on `attack_feedback_72066` (`pwd=es'pec'ia/l`).
2. Stratified evaluation classifies `attack_feedback_72066` as `ambiguous_or_unclassified`.
3. Metric calculation records `target_tp = 0`, `ambiguous_excluded_count = 1`.
4. AcceptancePolicy evaluates `Gate 3: Non-Vacuous Detection`.
5. Since `target_tp (0) < min_true_positives (1)`, Gate 3 evaluates to `False`.
6. **Result**: Candidate is immediately `REJECTED`, incumbent is retained, and promotion status is recorded as `rejected_on_discovery`.

