# IMDAI — Step 5.1 Pre-Pilot Correctness Audit Report

**Project**: IMDAI (Mutation-Guided, Suricata-Aware and Regression-Safe Refinement of LLM-Generated IDS Rules — MG-SARR)  
**Branch**: `phase4-5-counterexample-refinement`  
**Execution Date**: 2026-11-02  
**Canonical Suricata Configuration**: `test_suricata_eve.yaml`  

---

## 1. Executive Summary

Prior to initiating controlled regeneration experiments (E0–E5), a comprehensive pre-pilot audit of Step 5 was performed focusing on two potential issues:
1. **Issue A (Candidate Processing Order)**: Ensuring a consistent pipeline execution order where Semantic Linting (Gate 0) deterministically executes *before* Suricata syntax validation (Gate 1) and traffic evaluation, and harmonizing all code paths and documentation.
2. **Issue B (GET Request Body Assumptions)**: Verifying that the semantic linter does *not* make unsubstantiated assumptions about HTTP request bodies solely from the HTTP method, but instead differentiates between verified empty bodies, verified nonempty bodies, and unavailable evidence.

Both issues have been verified, aligned in code, thoroughly tested with 8 new regression tests (increasing the full suite to 91 passing tests), and documented.

---

## 2. Issue A: Candidate Processing Order

### Original Discrepancy
In `results/research_v1/diagnostics/step5_rule_generation_linter_report.md`, the Mermaid architecture diagram placed Semantic Linting before Suricata syntax validation, while the written prose in Section 5 listed Suricata syntax checking before semantic linting. Furthermore, in `src/ids_agent/acceptance/policy.py`, `Gate 1` (Suricata syntax) was initially written above `Gate 0` (Semantic linting), whereas `RefinementEngine` properly ran semantic linting first.

### Audit of Pipeline Execution Paths
Every candidate generation, refinement, validation, and acceptance path was traced:
1. **Initial Generation (Iteration 0) in `RefinementEngine`**:
   - `generation_prompt` $\to$ `llm.chat` $\to$ `extract_rule` $\to$ `normalize_sid`.
   - `lint_rule(initial_rule, evidence=seed_request)` executes first. If invalid, rule is recorded as rejected with explicit lint error reasons, bypassing Suricata.
   - If linting passes, `validate_rule(initial_rule, ...)` executes next.
   - If syntax passes, candidate proceeds to acceptance traffic evaluation.
2. **Refinement Iterations (Iterations 1..N) in `RefinementEngine`**:
   - `FeedbackFormatter.format_prompt` (including prior lint diagnostics) $\to$ `llm.chat` $\to$ `extract_rule` $\to$ `normalize_sid`.
   - `lint_rule(new_rule, evidence=seed_request)` executes first. If invalid, recorded as rejected with specific lint diagnostic codes and fed back to next iteration.
   - If lint passes, `validate_rule(new_rule, ...)` executes.
   - If syntax passes, evaluated against acceptance PCAP.
   - Candidate enters `AcceptancePolicy.evaluate_candidate()`.
3. **Acceptance Gate in `AcceptancePolicy.evaluate_candidate()`**:
   - Re-ordered so that **Gate 0: Semantic Rule Linting** executes first. Hard semantic errors return `status="REJECTED"` immediately with `gate0_semantic_lint: False`, preventing `validate_rule` or regression checks from running unnecessarily.
   - If Gate 0 passes, **Gate 1: Structural Validity (`suricata -T`)** executes.
   - If Gate 1 passes, **Gate 2: Evaluation Validity** verifies request count and evaluation execution.
   - Gates 3–5: FPR budget, regression check on protected detections, and F1 improvement checks.

### Standardized Execution Order

```text
LLM Generation
      |
      v
Rule Extraction
      |
      v
SID Normalization
      |
      v
Semantic Linting (Gate 0)
      |
      +---- Hard Errors ---> Reject + Record Diagnostics
      |
      v
Suricata Syntax Validation (Gate 1)
      |
      +---- Syntax Error ---> Reject
      |
      v
Traffic Evaluation (Gate 2)
      |
      v
Acceptance and Regression Gates (Gates 3 - 5)
      |
      v
Accept or Reject
```

### Auditability Guarantees
- Original LLM response is preserved in `CandidateRule.raw_llm_response`.
- Candidate rule text is preserved in `CandidateRule.rule_text`.
- Lint report is preserved in `CandidateRule.lint_report`.
- Syntax errors are isolated from semantic lint errors in `CandidateRule.rejection_reason`.
- No silent rule mutations or transformations occur.

---

## 3. Issue B: GET Request Body Assumptions

### Investigation
Previously, `RuleLinter._check_evidence` emitted `BODY_BUFFER_ON_GET_REQUEST` as an error whenever `obs_method == "GET"` and `http.request_body` was used, without explicitly checking whether body evidence was provided or verified empty.

### Implementation Refinements in `src/ids_agent/rule_linter.py`
The linter was updated to strictly differentiate between HTTP method, request-body presence, and request-body content:

1. **Case 1: GET request with verified empty body**
   - Condition: `obs_method == "GET"` and `obs_body is not None` and `len(obs_body.strip()) == 0`.
   - Behavior: Emits `BODY_BUFFER_ON_GET_REQUEST` (**ERROR**). Explains that the observed request contains no body and that replayed attack traffic contains parameters in the URI query string.
2. **Case 2: GET request with verified nonempty body**
   - Condition: `obs_method == "GET"` and `obs_body is not None` and `len(obs_body.strip()) > 0`.
   - Behavior: **No method/body contradiction error**. Checks whether the content literal occurs in `obs_body`. If not observed, emits `BODY_CONTENT_NOT_IN_EVIDENCE` (**WARNING**).
3. **Case 3: GET request without body information**
   - Condition: `obs_method == "GET"` and `body` key is missing or `None`.
   - Behavior: Emits `BODY_BUFFER_UNCERTAIN_ON_GET` (**WARNING**). Does **not** reject the candidate rule.
4. **Case 4: POST request with verified nonempty body**
   - Condition: Non-GET (e.g. POST) with `obs_body is not None`.
   - Behavior: **No method/body contradiction error**. Checks whether the content literal is supported by body evidence.
5. **Case 5: Method or body evidence unavailable**
   - Condition: `evidence` dictionary is empty `{}` or lacks method/body fields.
   - Behavior: **No fabricated conclusions**. Static rule analysis runs without evidence mismatch errors.

---

## 4. Regression and Integration Test Results

Eight new dedicated unit and regression tests were added to `test/test_rule_linter.py`:
1. `test_linter_executes_before_suricata_syntax_and_blocks`: Verifies hard lint errors reject the rule and prevent Gate 1 (Suricata syntax) from running.
2. `test_valid_rule_reaches_suricata_validation`: Verifies a valid rule passes Gate 0 and reaches Gate 1.
3. `test_get_request_verified_empty_body_produces_error`: Confirms `BODY_BUFFER_ON_GET_REQUEST` (ERROR) when body is verified empty.
4. `test_get_request_verified_nonempty_body_not_rejected`: Confirms a GET request with verified nonempty body is not rejected.
5. `test_get_request_unknown_body_produces_warning_not_error`: Confirms missing body evidence produces `BODY_BUFFER_UNCERTAIN_ON_GET` (WARNING) without rejecting validity.
6. `test_post_request_nonempty_body_correctly_handled`: Confirms POST requests with body payloads pass cleanly.
7. `test_missing_evidence_does_not_fabricate_conclusions`: Confirms empty evidence `{}` produces 0 errors.
8. `test_original_llm_rule_preserved_after_rejection`: Confirms `raw_llm_response`, `prompt_used`, and `rule_text` remain intact on rejection.
9. `test_prompt_construction_request_body_evidence_consistency`: Confirms all generation and refinement prompts (`prompts.py`, `llm.py`, `feedback.py`) enforce evidence-based body selection across all modes.

### Full Test Suite Execution

```powershell
.\.venv\Scripts\python.exe -m pytest
```

Output:
```text
============================= 92 passed in 14.34s =============================
```

- `test/test_rule_linter.py`: **21/21 passed** (12 from Step 5 + 9 from Step 5.1).
- `test/test_candidate_acceptance.py`: **6/6 passed**.
- `test/test_suricata_config_propagation.py`: **7/7 passed**.
- `test/test_refinement_integration.py`: **1/1 passed**.
- `test/test_evaluator.py`: **12/12 passed**.
- All other test suites: **45/45 passed**.
- **Total: 92/92 passed (100% pass rate, 0 failures)**.

---

## 5. Final Step 5 Prompt Consistency Check

All generation and refinement prompt sources were audited to eliminate any categorical restriction of `http.request_body` to POST requests:
- `src/ids_agent/prompts.py`
- `src/ids_agent/refinement/feedback.py`
- `src/ids_agent/llm.py`

### Prompt Updates Applied:
1. Updated rule instructions: *"Select `http.request_body` when the actual request evidence contains the relevant body content, regardless of HTTP method."*
2. Added explicit negative constraint: *"Never infer body presence solely from POST or body absence solely from GET."*
3. Clarified URI selection: *"For attacks where the payload is in the request URL query string (e.g. /path?param=payload), match against `http.uri;` or `http.uri.raw;`, NOT `http.request_body;`."*
4. All other prompt instructions, experimental distinctions (E0–E5), and RAG contexts remain intact.

---

## 6. Scope & Compliance Confirmation

- **No experimental regeneration was run** (E0–E5 experiments were not executed).
- **Holdout datasets remained locked** (`attack_holdout.jsonl` and `benign_holdout.jsonl` were not accessed).
- **No PCAPs or ground truth files were modified or regenerated**.
- **YAML configurations and acceptance thresholds remained unchanged**.
- **Rules are never silently rewritten**.

---

## 7. Conclusion

`PRE_PILOT_AUDIT_PASSED`  
`PROMPT_CONTRACT_UPDATED`

