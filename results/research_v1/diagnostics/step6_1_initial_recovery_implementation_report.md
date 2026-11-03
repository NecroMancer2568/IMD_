# IMDAI — Step 6.1 Implementation Report: Initial Candidate Recovery and Pilot Integrity Fix

**Project**: IMDAI (Mutation-Guided, Suricata-Aware and Regression-Safe Refinement of LLM-Generated IDS Rules — MG-SARR)  
**Branch**: `phase4-5-counterexample-refinement`  
**Execution Date**: 2026-11-02  
**Canonical Suricata Configuration**: `test_suricata_eve.yaml`  

---

## 1. Executive Summary

In Step 6, the controlled pilot across E0–E5 accurately blocked all 6 initial candidate rules at Gate 0 due to persistent invalid modifier usage from the base LLM (`qwen2.5:3b`)—primarily `METHOD_FULL_TOKEN_OFFSET` (`offset:1` on `http.method; content:"POST";`) and `CORRUPTED_HEX_ENCODING` (`%n` in payload). However, because `RefinementEngine` aborted immediately when Iteration 0 failed, the LLM was never provided a feedback prompt to self-correct. Furthermore, the reporting layer recorded unevaluated candidate metrics as `0.0` rather than `null/N/A` and mislabeled lint rejections as syntax failures.

In Step 6.1, we have:
1. Implemented a bounded, configurable initial candidate recovery mechanism (`max_initial_lint_retries = 2`, spanning versions v1, v2, v3) providing structured lint feedback to the LLM.
2. Extended the semantic rule linter with evidence-aware offset (`CONTENT_OFFSET_EXCLUDES_EVIDENCE`) and depth window (`CONTENT_DEPTH_TOO_SHALLOW`) contradiction detection.
3. Overhauled lifecycle state and experiment report bookkeeping to strictly distinguish between `not_run_lint_blocked`, `syntax_failed`, `unevaluable`, and `completed`, recording unevaluated detection metrics as `null/N/A`.
4. Maintained strict fairness across E0–E5: all conditions share identical initial recovery; E0 continues to receive zero counterexample refinement, while E1–E5 retain their distinct refinement mechanisms.
5. Added 6 comprehensive unit/regression tests (bringing `test_rule_linter.py` to 27 tests and the full repository test suite to 98 passing tests, 0 failures).

---

## 2. Root Cause of the Missing Initial Retry Path

In Step 6, `RefinementEngine.run_refinement()` processed candidates as follows:
- **Iteration 0**: Called `generation_prompt()`. If `init_cand_accepted == False` (due to Gate 0 semantic lint failure or Gate 1 syntax failure), it recorded Candidate v1 and immediately executed:
  ```python
  return {
      "accepted_rule": None,
      "history": self.history_tracker.get_history(),
      "status": "initial_syntax_failed",
      "iterations_completed": 0,
  }
  ```
- **Iterations 1..N**: Closed-loop counterexample refinement required an already accepted rule (`active_rule_text = current_accepted_rule.rule_text`) to evaluate against the discovery partition and extract counterexamples.
- **Consequence**: The feedback mechanism was entirely inaccessible when the initial candidate failed Gate 0. The model never received actionable lint feedback for its initial attempt.

---

## 3. Initial Candidate Recovery Architecture

### Execution Flow

```mermaid
flowchart TD
    Start["Original Malicious Seed"] --> PromptGen["generation_prompt(request, retrieved, sid)"]
    PromptGen --> GenChat["LLM Inference (v1)"]
    GenChat --> Extr["extract_rule() & normalize_sid()"]
    
    subgraph Bounded_Recovery_Loop ["Bounded Initial Recovery Loop (Retry 0..max_initial_lint_retries)"]
        Extr --> Gate0["Gate 0: Semantic Rule Linter (lint_rule)"]
        Gate0 -- "Errors & Retries Remain" --> CorrectPrompt["initial_lint_correction_prompt()"]
        CorrectPrompt --> NextGen["LLM Inference (v_next)"]
        NextGen --> Extr
        
        Gate0 -- "Errors & Retries Exhausted" --> AbortSemantic["Reject & Terminate: status='initial_semantic_failed'"]
        Gate0 -- "Passed" --> Gate1["Gate 1: Suricata Syntax Validation (validate_rule)"]
    end
    
    Gate1 -- "Failed" --> AbortSyntax["Reject & Terminate: status='initial_syntax_failed'"]
    Gate1 -- "Passed" --> InitAcc["Evaluate on Acceptance Split & Register Protected Anchors"]
    InitAcc --> NextStage["Proceed to Mode Strategy (E0 Terminates; E1-E5 Refine)"]
```

### Prompt Construction: `initial_lint_correction_prompt`
Implemented in `src/ids_agent/prompts.py`:
- Injects full request evidence (method, path, query, body, raw bytes).
- Injects rejected candidate rule.
- Injects structured lint diagnostics, including all hard `[ERROR]` items, explanatory context, and recommended fixes.
- Enforces strict constraints:
  - Remove impossible `offset:` and `depth:` options.
  - Preserve exact percent-encodings (`%F3`, `%E9`).
  - Match smallest distinctive attack pattern rather than full form bodies.
  - Do not reproduce identical invalid rules.

---

## 4. E0–E5 Experimental Fairness

1. **Shared Feasibility Mechanism**: Initial candidate recovery is an initialization feasibility mechanism applied uniformly to all six experimental conditions (E0–E5). Every condition receives the exact same `max_initial_lint_retries = 2` setting and correction prompt template.
2. **Preservation of E0 Baseline Definition**: E0 remains zero-shot with respect to empirical traffic feedback and counterexamples. Once an initial rule is semantically and syntactically valid (or after retries are exhausted), E0 terminates immediately with zero discovery traffic replay or counterexample refinement.
3. **Preservation of E1–E5 Refinement Strategies**: E1–E5 proceed to their respective closed-loop discovery evaluations (E1: aggregate metrics, E2: missed attacks, E3: false positives, E4: dual-sided, E5: dual-sided + regression gate).

---

## 5. Offset and Depth Linter Improvements

We analyzed the Step 6 candidates and extended `src/ids_agent/rule_linter.py` with two new evidence-aware diagnostic checks:

### 1. `CONTENT_OFFSET_EXCLUDES_EVIDENCE` (Severity: ERROR)
- **Problem**: Step 6 candidates frequently included `http.uri; content:"/tienda1/publico/anadir.jsp"; offset:1;` or `http.request_body; content:"id=2..."; offset:1;`. When the pattern begins at byte index 0 of the URI or body in source evidence, an offset of 1 skips the initial character (`'/'` or `'i'`), guaranteeing a runtime match failure.
- **Implementation**: Inspects the pattern start index in the normalized source URI and body. If the pattern occurs at byte index `idx < offset_val`, the linter emits `CONTENT_OFFSET_EXCLUDES_EVIDENCE`.

### 2. `CONTENT_DEPTH_TOO_SHALLOW` (Severity: ERROR)
- **Problem**: Step 6 E2 candidate generated `http.method; content:"POST"; offset:0; depth:1;`. In Suricata, `depth` defines the maximum bytes from the start of inspection to search. A depth of 1 byte cannot possibly match the 4-byte token `"POST"`.
- **Implementation**: Inspects `depth_val`. If `depth_val < len(content_pattern)`, the pattern cannot fit inside the search window; the linter emits `CONTENT_DEPTH_TOO_SHALLOW`.

---

## 6. Corrected Experiment Status and Metrics Bookkeeping

### Candidate State Disambiguation
In `src/ids_agent/refinement/schemas.py`, `CandidateRule` now clearly separates syntax execution from semantic lint blocking:
- `syntax_valid`: `None` when lint blocked before syntax execution; `True` or `False` only when `suricata -T` actually ran.
- `syntax_validation_status`: `"not_run"` when lint blocked; `"completed"` or `"failed"` when executed.
- `evaluation_status`: `"not_run_lint_blocked"`, `"syntax_failed"`, `"unevaluable"`, or `"completed"`.
- `metrics`: `None` when candidate was never evaluated on PCAP traffic.

### Aggregate Reporting Disambiguation
In `scripts/run_refinement_experiments.py`:
- `candidates_evaluated`, `candidates_lint_rejected`, and `candidates_syntax_rejected` are tracked separately.
- When `candidates_evaluated == 0`, `mean_recall`, `mean_fpr`, and `mean_f1` are recorded as `None` (`null` in JSON, `"N/A"` in CLI summary).
- Genuine evaluations with 0 alerts correctly report `0.0000`, while missing observations are never disguised as zero scores.

---

## 7. Regression and Test Suite Results

### New Tests Added to `test/test_rule_linter.py`
1. `test_linter_content_offset_excludes_evidence_uri`: Verifies `CONTENT_OFFSET_EXCLUDES_EVIDENCE` triggers on URI offset contradictions.
2. `test_linter_content_offset_excludes_evidence_body`: Verifies `CONTENT_OFFSET_EXCLUDES_EVIDENCE` triggers on body offset contradictions.
3. `test_linter_content_depth_too_shallow`: Verifies `CONTENT_DEPTH_TOO_SHALLOW` triggers when depth is smaller than content pattern length.
4. `test_linter_valid_nonzero_offset_allowed_when_supported`: Confirms valid nonzero offsets are permitted when supported by evidence.
5. `test_initial_bounded_lint_recovery_succeeds`: Verifies Candidate v1 failure triggers a lint-guided retry, produces Candidate v2, and succeeds.
6. `test_initial_lint_recovery_exceeds_max_retries`: Confirms that exceeding `max_initial_lint_retries` preserves all attempts and cleanly terminates with `status="initial_semantic_failed"`.

### Repository Test Suite Execution

```powershell
.\.venv\Scripts\python.exe -m pytest
```

Output:
```text
============================= 98 passed in 15.05s =============================
```
- `test/test_rule_linter.py`: **27/27 passed** (12 from Step 5 + 9 from Step 5.1 + 6 from Step 6.1).
- `test/test_candidate_acceptance.py`: **6/6 passed**.
- `test/test_suricata_config_propagation.py`: **7/7 passed**.
- `test/test_refinement_integration.py`: **1/1 passed**.
- `test/test_evaluator.py`: **12/12 passed**.
- All other test suites: **45/45 passed**.
- **Total: 98/98 passed (100% pass rate, 0 failures)**.

---

## 8. Prompt and Protocol Audit

Inspection of Step 6 generation logs revealed why `qwen2.5:3b` generated `offset:1`:
- **Training Bias**: Compact models frequently associate HTTP options with Snort-style rules or example snippets containing `offset:1` without understanding token boundaries.
- **Actionability of Correction Prompt**: Zero-shot prompts lack context on *why* `offset:1` is wrong for that specific rule. `initial_lint_correction_prompt` explicitly provides the model with its own previous rule and the diagnostic:
  `Impossible match: Exact HTTP method 'POST' cannot match with offset:1 because Suricata starts searching at index 1 of the method token.`
- This gives the LLM explicit instructions on which option to remove.

---

## 9. Scope & Restrictions Compliance

- **No full E0–E5 five-seed experiment was run**.
- **The Step 6 pilot was NOT rerun** (preserved intact under `results/research_v1/experiments/pilot_step6/`).
- **`generate_all_research_metrics.py` was NOT run**.
- **Locked holdout data (`attack_holdout.jsonl`, `benign_holdout.jsonl`) was NOT accessed**.
- **No PCAPs or ground truth records were regenerated or modified**.
- **No LLM rules were manually repaired or artificially accepted**.

---

## 10. Conclusion

`INITIAL_RECOVERY_IMPLEMENTED`

