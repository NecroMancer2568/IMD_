# IMDAI — Step 5 Implementation Report: LLM Rule-Generation Hardening and Semantic Rule Linter

**Project**: IMDAI (Mutation-Guided, Suricata-Aware and Regression-Safe Refinement of LLM-Generated IDS Rules — MG-SARR)  
**Branch**: `phase4-5-counterexample-refinement`  
**Execution Date**: 2026-11-02  
**Canonical Suricata Configuration**: `test_suricata_eve.yaml`  

---

## 1. Initial Prompt and Pipeline Audit

### Rule Generation and Acceptance Pipeline Architecture

```mermaid
flowchart TD
    Seed["Original Malicious Seed / Request Evidence"] --> RAG["Hybrid RAG (Suricata Rules Index)"]
    RAG --> GenPrompt["generation_prompt(request, retrieved, sid)"]
    GenPrompt --> LLM0["LLM Inference (Qwen / Ollama)"]
    LLM0 --> Extr0["LLMClient.extract_rule()"]
    Extr0 --> Norm0["normalize_sid(rule, sid)"]
    
    subgraph Candidate_Gating ["Candidate Decision Gates"]
        Norm0 --> Gate0["Gate 0: Semantic Rule Linter (lint_rule)"]
        Gate0 -- "Errors" --> Reject0["Rejection (Status: syntax_failed)"]
        Gate0 -- "Valid / Warnings" --> Gate1["Gate 1: Suricata Syntax Validation (suricata -T)"]
        Gate1 -- "Invalid" --> Reject1["Rejection (Status: syntax_failed)"]
        Gate1 -- "Valid" --> Gate2["Gate 2: Traffic Evaluation on Acceptance Split (suricata -r)"]
        Gate2 --> Gate3["Gate 3: False-Positive Budget Gate (FPR <= max_fpr)"]
        Gate3 --> Gate4["Gate 4: Positive Preservation / Regression Gate (Protected Suite)"]
        Gate4 --> Gate5["Gate 5: Generalization & Improvement Check (Delta TPR/F1)"]
        Gate5 --> Accept["ACCEPTED (Incumbent Updated)"]
    end

    subgraph Refinement_Loop ["Closed-Loop Iterations (E1 - E5)"]
        Accept --> DiscEval["Evaluate on Discovery Partition"]
        DiscEval --> CE_Extract["Extract Counterexamples (FN & FP)"]
        CE_Extract --> CE_Diag["Diagnose Root Causes"]
        CE_Diag --> CE_Select["Select Bounded Diverse CEs"]
        CE_Select --> LintFeedback["Format Prompt + Lint Diagnostics (FeedbackFormatter)"]
        Reject0 -. "Forward Lint Errors" .-> LintFeedback
        LintFeedback --> LLM_Refine["LLM Refinement (Iteration n)"]
        LLM_Refine --> ExtrN["LLMClient.extract_rule()"]
        ExtrN --> Candidate_Gating
    end
```

### Audit Findings
1. **System Prompt (`src/ids_agent/llm.py`)**: Defined baseline environment and rules, but lacked explicit negative constraints on modifier placement (e.g. `offset` on `http.method`).
2. **User Prompts (`src/ids_agent/prompts.py`)**: Included basic buffer selectors but allowed the model to mistakenly place URI query parameters into `http.request_body` or use `offset:1` on method tokens.
3. **Refinement Prompts (`src/ids_agent/refinement/feedback.py`)**: Handled counterexample metrics and diagnoses across E1–E5, but did not accept or feed back structural lint errors or modifier constraints to the LLM.
4. **Rule Parsing & Normalization**: `LLMClient.extract_rule()` and `normalize_sid()` reliably extracted the candidate rule and normalized SIDs, but did not validate semantic feasibility.
5. **Acceptance Policy (`src/ids_agent/acceptance/policy.py`)**: Only ran Suricata syntax checks (`suricata -T`), which allowed rules with impossible offsets (e.g. `http.method; content:"POST"; offset:1;`) to pass with return code 0 because Suricata treats them as syntactically legal yet impossible matches at runtime.

---

## 2. Files Modified and Created

| File | Status | Description |
|---|---|---|
| `src/ids_agent/rule_linter.py` | **Created** | Deterministic semantic rule linter tracking sticky buffers, impossible offsets, buffer-content mismatches, corrupted percent-encodings, and evidence constraints. |
| `src/ids_agent/prompts.py` | **Modified** | Embedded `SURICATA HTTP SIGNATURE CORRECTNESS CONTRACT` with explicit negative constraints in generation and refinement prompts. |
| `src/ids_agent/refinement/feedback.py` | **Modified** | Added `format_lint_feedback()` and threaded structured lint diagnostics into prompts across all E1–E5 modes. |
| `src/ids_agent/refinement/schemas.py` | **Modified** | Extended `CandidateRule` schema to store `lint_report` for candidate auditability and tracking. |
| `src/ids_agent/acceptance/policy.py` | **Modified** | Integrated Gate 0 (`require_semantic_lint`) so semantic errors deterministically block candidate acceptance. |
| `src/ids_agent/refinement/engine.py` | **Modified** | Integrated semantic linting before Suricata execution in both initial generation (Iteration 0) and refinement cycles (Iterations 1..N), passing diagnostics forward to subsequent refinement prompts. |
| `test/test_rule_linter.py` | **Created** | Comprehensive test suite containing 12 unit, regression, and policy integration tests based on Step 4 actual failures. |

---

## 3. Exact Prompt Changes: Suricata HTTP Correctness Contract

The following contract was added to `src/ids_agent/prompts.py` and `src/ids_agent/refinement/feedback.py`:

```text
SURICATA HTTP SIGNATURE CORRECTNESS CONTRACT:

1. CORRECT HTTP BUFFER SELECTION:
   - Method: Use `http.method;` ONLY for HTTP verbs (e.g. GET, POST, HEAD).
   - Normalized URI: Use `http.uri;` for normalized URI paths and query strings (decoded %20, %2F).
   - Raw URI: Use `http.uri.raw;` for wire-encoded URI bytes with percent-encodings intact.
   - Request Body: Use `http.request_body;` ONLY for POST form data or request payloads.
   - Headers: Use `http.header;` for HTTP request headers.
   - Cookies: Use `http.cookie;` for cookies.
   - User-Agent: Use `http.user_agent;` for User-Agent strings.
   - Host: Use `http.host;` for Host headers.

2. METHOD MATCHING (CRITICAL):
   - Correct: `http.method; content:"POST";` or `http.method; content:"GET";`
   - NEVER add offset or depth to exact full-method matches (e.g. NEVER `http.method; content:"POST"; offset:1;`).
     Starting an offset on a method token like POST makes matching impossible.
   - NEVER put URI, header, or body payload data in the `http.method;` buffer.
   - Treat standard HTTP methods as complete tokens. Use the observed request method.

3. URI AND QUERY-STRING MATCHING:
   - Distinguish URI paths, query parameters, and request bodies.
   - For attacks where the payload is in the request URL query string (e.g. GET /path?param=payload),
     match against `http.uri;`, NOT `http.request_body;`.

4. REQUEST-BODY MATCHING:
   - Use `http.request_body;` ONLY when evidence demonstrates the relevant content occurs in the POST body.
   - Do NOT assume a malicious-looking payload implies a POST request.

5. EXACT EVIDENCE PRESERVATION:
   - Preserve encoded content accurately from evidence (e.g. `%F3` must remain `%F3`, `%E9` must remain `%E9`).
   - Do not corrupt hex escapes into `%n` or `%nr`.

6. GENERALIZATION INSTEAD OF OVERFITTING:
   - Match the smallest distinctive attack-related signature (e.g. SQL injection snippet, XSS payload).
   - Avoid matching entire form bodies, session IDs, dynamic cookies, or unobserved paths.

7. STICKY-BUFFER TRANSITIONS:
   - A sticky buffer selector (e.g. `http.method;`, `http.uri;`, `http.request_body;`) applies to all
     subsequent `content:` and modifier keywords until another buffer is declared.
   - Always declare the sticky buffer immediately before the `content:` pattern it applies to.
```

---

## 4. Semantic Linter Design and Diagnostic Codes

The linter (`src/ids_agent/rule_linter.py`) provides a robust tokenizer (`RuleLinter.parse_options`) that respects quotes and escaped semicolons. It maintains the current active sticky buffer across options and validates modifier compatibility and evidence consistency.

### Implemented Diagnostic Codes

| Diagnostic Code | Severity | Affected Buffer / Option | Explanation | Corrective Recommendation |
|---|---|---|---|---|
| `EMPTY_RULE_TEXT` | **ERROR** | Rule body | Rule string is empty or whitespace. | Provide a complete Suricata rule string. |
| `INVALID_HEADER_ACTION` | **ERROR** | Header action | Rule action is not alert, drop, pass, reject, or log. | Ensure rule starts with `alert http ...`. |
| `UNSUPPORTED_HTTP_KEYWORD` | **ERROR** | Options | Rule contains `http.query` or `http_query`. | Use `http.uri;` for normalized URI or `http.uri.raw;` for raw wire bytes. |
| `INVALID_PORT_OPTION` | **ERROR** | `port:<val>` | Port option specified inside rule body options. | Move port specification into rule header (`-> $HOME_NET 8080`). |
| `METHOD_FULL_TOKEN_OFFSET` | **ERROR** | `http.method` / `offset` | Nonzero offset applied to exact HTTP verb match (e.g. `offset:1` on `POST`). | Remove `offset:` from exact full-method matches. |
| `METHOD_BUFFER_CONTENT_MISMATCH` | **ERROR** | `http.method` | Payload, query string, or body string placed under `http.method`. | Move URI patterns to `http.uri;` and body payloads to `http.request_body;`. |
| `BUFFER_PAYLOAD_MISMATCH` | **ERROR** | `http.header` | Form body or parameter payloads placed under header buffer. | Inspect POST bodies with `http.request_body;` or GET parameters with `http.uri;`. |
| `METHOD_EVIDENCE_MISMATCH` | **ERROR** | `http.method` | Rule expects method different from evidence (e.g. POST when traffic is GET). | Align method with observed traffic or omit method constraint. |
| `BODY_BUFFER_ON_GET_REQUEST` | **ERROR** | `http.request_body` | Rule inspects request body on GET requests with empty bodies. | Match GET query parameters under `http.uri;` or `http.uri.raw;`. |
| `CORRUPTED_HEX_ENCODING` | **ERROR** | Content option | Corrupted percent-encoding found (e.g. `%n` or `%nr` instead of `%F3`, `%E9`). | Preserve exact 2-digit hex percent encodings from evidence. |
| `OVERLY_SPECIFIC_BODY_LITERAL` | **WARNING** | `content` | Extremely long content literal (>100 chars) with multiple form parameters. | Match only the minimal distinctive attack payload token. |

---

## 5. Refinement and Acceptance Integration

### Candidate Processing Order
1. **Extraction and SID Normalization**: Extract rule from LLM output and normalize SID.
2. **Semantic Linter (Gate 0)**: Verify that the rule does not violate sticky-buffer semantics, impossible offsets, or evidence contracts. Hard errors block candidate evaluation and acceptance.
3. **Suricata Syntax Check (Gate 1)**: Verify structural validity using `suricata -T -c test_suricata_eve.yaml`.
4. **Acceptance Partition Traffic Evaluation (Gate 2)**: Replay against acceptance PCAP with canonical config.
5. **Acceptance Policy (Gates 3–5)**:
   - Gate 3: False Positive Rate budget check ($\text{FPR} \le 0.05$).
   - Gate 4: Positive Preservation / Regression Gate on protected anchor detections.
   - Gate 5: Generalization and F1 non-degradation check.
6. **Closed-Loop Feedback**: If a candidate fails linting or evaluation, structured diagnostics are fed into `FeedbackFormatter.format_prompt()`, guiding the LLM in the next iteration.

---

## 6. Before-and-After Step 4 Failure Cases

| Case | Original Step 4 Rule | Step 4 Result | Step 5 Linter Diagnostic & Action |
|---|---|---|---|
| **E0 Seed 2** | `http.method; content:"POST"; offset:1; http.uri; content:"/tienda1/publico/anadir.jsp"; ...` | `Alerts=0` (Passed `suricata -T`) | **BLOCKED** with `METHOD_FULL_TOKEN_OFFSET`. LLM directed to remove `offset:1`. |
| **E4 Seed 4** | `http.method; content:"modo=entrar&login=bob%40..."; offset:1;` | `Alerts=0` (Passed `suricata -T`) | **BLOCKED** with `METHOD_BUFFER_CONTENT_MISMATCH`. LLM directed to move payload to body. |
| **E2 Seed 2** | `http.header; content:"id=2%2F&nombre=Jam%F3n+Ib%E9rico&...";` | `Alerts=0` (Passed `suricata -T`) | **BLOCKED** with `BUFFER_PAYLOAD_MISMATCH`. LLM directed to inspect body or URI. |
| **E5 Seed 0** | `http.request_body; content:"...Jam%n+Ib%nrico...";` (Observed: GET request) | `Alerts=0` (Passed `suricata -T`) | **BLOCKED** with `BODY_BUFFER_ON_GET_REQUEST` and `CORRUPTED_HEX_ENCODING`. |
| **Clean Control** | `http.uri; content:"/tienda1/publico/anadir.jsp?id=2";` | Verified Valid | **PASSED** (`valid: True`, 0 errors). |

---

## 7. Regression and Unit Test Verification

All unit, regression, integration, and linter tests were executed against Python 3.14.6:

```powershell
.\.venv\Scripts\python.exe -m pytest
```

### Test Results Summary:
- **Total Tests Collected**: 83
- **Total Tests Passed**: **83**
- **Total Tests Failed**: **0**
- **Execution Time**: 14.48s

### Breakdown:
- `test/test_rule_linter.py`: **12/12 passed** (New unit and regression tests)
- `test/test_suricata_config_propagation.py`: **7/7 passed** (Suricata configuration propagation)
- `test/test_candidate_acceptance.py`: **6/6 passed** (Acceptance gates 1–6)
- `test/test_evaluator.py`: **12/12 passed** (Evaluator and metrics verification)
- `test/test_refinement_integration.py`: **1/1 passed** (End-to-end closed-loop refinement)
- `test/test_suricata_integration.py`: **1/1 passed** (Live Suricata replay integration)
- `test/test_counterexample_diagnosis.py`: **4/4 passed**
- `test/test_counterexample_extraction.py`: **6/6 passed**
- `test/test_counterexample_selection.py`: **2/2 passed**
- `test/test_dataset.py` & `test_dataset_partition.py`: **8/8 passed**
- `test/test_mutation_operators.py` & `test_mutation_integration.py`: **13/13 passed**
- `test/test_pipeline.py`, `test_replay.py`, `test_rule_conditioning.py`, `test_agent_eval.py`: **11/11 passed**

---

## 8. Remaining Limitations and Scope Guarantees

1. **Static vs. Dynamic Constraints**: The linter deterministically catches impossible Suricata token alignments, buffer misplacements, corrupted encodings, and discrepancies with provided evidence. However, detection efficacy on novel attack variations still relies on empirical replay evaluation.
2. **Holdout Partition Protection**: Locked final holdout partitions (`attack_holdout.jsonl` and `benign_holdout.jsonl`) were **not** accessed or read.
3. **Controlled Execution**: Full E0–E5 experiments and `generate_all_research_metrics.py` were **not** executed.
4. **Rule Integrity**: Candidate rules are never silently rewritten; the original LLM response is retained in `CandidateRule.raw_llm_response`, and all lint results are recorded in `CandidateRule.lint_report`.

---

## 9. Conclusion

`RULE_GENERATION_LINTER_IMPLEMENTED`

