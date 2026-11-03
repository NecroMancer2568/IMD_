# IMDAI — Step 6.3: Implementation Report
## Empty Sticky Buffer Detection and Initial Syntax-Guided Recovery

## 1. Executive Summary

This report documents the implementation and verification of **Step 6.3: Empty Sticky Buffer Detection and Initial Syntax-Guided Recovery**.

In the Step 6.2 pilot rerun, the LLM (`qwen2.5:3b`) eliminated earlier failure modes (`METHOD_FULL_TOKEN_OFFSET` and `CORRUPTED_HEX_ENCODING`). However, all candidates in E0–E5 failed Gate 1 (Suricata syntax validation) because they ended with dangling, uninspected sticky buffer declarations:
```suricata
... offset:0; http.method; http.uri; http.header; http.cookie; http.user_agent; http.host; )
```
Suricata rejected the rules with `Error: detect: previous sticky buffer has no matches`. Because the semantic linter (Gate 0) had lacked an empty sticky buffer detector, the candidates passed Gate 0 and reached Gate 1 without triggering the initialization recovery loop. Furthermore, the recovery loop was previously designed to react only to Gate 0 lint failures, leaving Gate 1 syntax failures unhandled.

In Step 6.3, we completed four architectural improvements:
1. **`EMPTY_STICKY_BUFFER` Diagnostic in `RuleLinter` (Gate 0):** Added deterministic detection for sticky buffer selectors not followed by an applicable payload-matching keyword before another buffer is declared or the rule ends.
2. **`HTTP_CONTENT_BUFFER_UNSCOPED` Diagnostic (Gate 0 Warning):** Added evidence-aware warning for `content` patterns matching observed HTTP-specific evidence when no HTTP sticky buffer is declared.
3. **Prompt Clarification Against Buffer Checklists:** Explicitly framed the HTTP buffer catalog as a reference list rather than a checklist, and added positive and negative signature examples illustrating valid and invalid buffer usage.
4. **Unified Initialization Recovery (Gate 0 + Gate 1):** Extended the bounded recovery loop (`max_initial_lint_retries = 2`, producing candidates v1, v2, v3) so that both Gate 0 semantic lint failures and Gate 1 Suricata engine syntax errors generate structured feedback and trigger LLM self-correction within a shared retry budget.

The full repository test suite increased from 98 tests to **114 tests**, with a **100% pass rate (114 passed, 0 failed in 14.69s)**.

---

## 2. Step 6.2 Failure Analysis and Malformed Candidate Pattern

### 2.1 The Observed Failure
In Step 6.2, candidate v1 for `attack_seed_72001` across all six conditions E0–E5 was:
```suricata
alert http $HOME_NET any -> $HOME_NET 8080 (
    msg:"Malicious POST request to /tienda1/publico/anadir.jsp";
    sid:9900001;
    rev:1;
    content:"id=2&nombre=Jam%F3n+Ib%E9rico&precio=85&cantidad=%27%3B+DROP+TABLE+usuarios%3B+SELECT+*+FROM+datos+WHERE+nombre+LIKE+%27%25&B1=A%F1adir+al+carrito";
    offset:0;
    http.method;
    http.uri;
    http.header;
    http.cookie;
    http.user_agent;
    http.host;
)
```

Suricata 8.0.7 rejected the signature with:
```text
Error: detect: previous sticky buffer has no matches
Error: detect: error parsing signature ... at line 1
Error: suricata: Loading signatures failed.
```

### 2.2 Root Cause
1. **Model Hallucination / Checklist Bias:** The LLM interpreted Section 1 of the prompt contract (listing available sticky buffers) as a checklist of buffers that had to appear in the rule, appending trailing empty selectors (`http.method; http.uri; ...`).
2. **Gate 0 Blind Spot:** The semantic linter only checked for valid buffer names and transitions before content keywords, but did not enforce that a declared buffer must have subsequent matchers.
3. **One-Sided Recovery Loop:** The Step 6.1 initialization recovery loop only triggered when `not lint_valid`. If a candidate passed Gate 0 and failed Gate 1, the pipeline terminated immediately with `status="initial_syntax_failed"` without invoking recovery.

---

## 3. Empty Sticky Buffer Diagnostic Implementation

### 3.1 Supported Payload Inspection Keywords
In `src/ids_agent/rule_linter.py`, we defined `PAYLOAD_MATCHING_KEYWORDS` containing all applicable Suricata 8 payload-inspection keywords that satisfy a sticky buffer:
```python
PAYLOAD_MATCHING_KEYWORDS = {
    "content",
    "pcre",
    "isdataat",
    "byte_test",
    "byte_jump",
    "byte_extract",
    "byte_math",
    "bsize",
    "endswith",
    "startswith",
    "base64_data",
    "base64_decode",
    "ja3_hash",
    "ja3s_hash",
    "ja4_hash",
}
```

Keywords that are mere modifiers or metadata (e.g., `offset`, `depth`, `nocase`, `msg`, `sid`, `rev`, `flow`) are explicitly classified as non-matchers and **do not** satisfy a sticky buffer.

### 3.2 Detection Algorithm
When the parser tokenizes a sticky buffer selector at index `idx` of the rule options:
```python
has_matcher = False
for future_idx in range(idx + 1, len(options)):
    future_key, _ = options[future_idx]
    future_lower = future_key.lower()
    if future_lower in cls.KNOWN_STICKY_BUFFERS:
        break  # Reached another sticky buffer without finding a matcher
    if future_lower in cls.PAYLOAD_MATCHING_KEYWORDS:
        has_matcher = True
        break

if not has_matcher:
    diagnostics.append(LintDiagnostic(
        code="EMPTY_STICKY_BUFFER",
        severity="ERROR",
        buffer=current_buffer,
        option=key,
        explanation=(
            f"Sticky buffer '{key}' is declared but not followed by any applicable "
            "payload-inspection or matching keyword (such as content, pcre, isdataat, byte_test) "
            "before another buffer is selected or the rule ends."
        ),
        recommendation=(
            "Remove unused sticky buffer selectors. Every declared HTTP sticky buffer must be "
            "followed by at least one applicable payload-inspection or matching keyword before "
            "another buffer is selected or the rule ends."
        )
    ))
```

This reliably catches:
- Trailing empty buffers (e.g. `http.uri; content:"/login"; http.cookie; )`).
- Adjacent empty selectors (e.g. `http.method; http.uri; content:"/login";`).
- Clusters of trailing selectors as seen in Step 6.2 (`http.method; http.uri; http.header; ...`).

---

## 4. Unscoped Content Pattern Analysis

In the Step 6.2 candidate, the `content` pattern appeared before any HTTP sticky buffer was declared:
```suricata
content:"id=2&nombre=Jam%F3n+Ib%E9rico..."; offset:0; http.method; ...
```
In Suricata, `content` without a sticky buffer operates on the raw packet/stream payload. While generic stream inspection is valid in network rules, when an agent intends to inspect an HTTP field (like a request body or URI) observed in request evidence, omitting the sticky buffer causes buffer ambiguity.

We implemented `HTTP_CONTENT_BUFFER_UNSCOPED`:
- **Severity:** `WARNING` (does not break valid generic packet rules).
- **Condition:** Triggers when `current_buffer is None` and the content pattern matches observed HTTP body or URI evidence.
- **Diagnostic:** Recommends explicitly selecting `http.request_body;` or `http.uri;` before the pattern.

---

## 5. Prompt Contract Corrections

In `src/ids_agent/prompts.py`, we updated `SURICATA_HTTP_CONTRACT`:

1. **Clarified Reference Nature:**
   ```text
   1. CORRECT HTTP BUFFER SELECTION (REFERENCE LIST, NOT A CHECKLIST):
      - The buffer names below are a reference list of available selectors, NOT a checklist to include in your rule.
      - ONLY declare the specific HTTP buffer(s) required to inspect observed attack evidence.
      - NEVER declare every supported HTTP buffer to show knowledge of it.
      - Prefer the MINIMUM number of HTTP buffers needed for an accurate detection signature.
   ```
2. **Explicit Prohibition on Dangling Buffers:**
   ```text
   2. NO EMPTY OR DANGLING STICKY BUFFERS (CRITICAL):
      - NEVER append an unused sticky buffer at the end of a rule.
      - Every declared sticky buffer MUST be immediately followed by at least one applicable matching keyword.
      - If you have nothing to match in a buffer, DO NOT DECLARE IT.
   ```
3. **Positive and Negative Rule Examples:**
   Included verified examples demonstrating that valid rules declare only the buffers they match, while rules with empty selectors trigger `Error: detect: previous sticky buffer has no matches`.

---

## 6. Syntax-Guided Recovery Implementation

In `src/ids_agent/refinement/engine.py`, we unified the Iteration 0 recovery loop across Gate 0 and Gate 1.

### 6.1 Unified Lifecycle
```text
Initial Generation (v1)
        |
        v
Semantic Lint (Gate 0)
        |
   +----+----+
   |         |
 Failed     Passed
   |         |
   |         v
   |    Suricata Syntax (Gate 1)
   |         |
   |      +--+--+
   |      |     |
   |    Failed Passed
   |      |     |
   +------+     v
      |      Gate 2: Traffic Evaluation
      v
  Retry LLM (v2 / v3)
  [Shared Budget: max 2 retries]
```

### 6.2 Shared Retry Budget
A maximum of 2 additional attempts (`max_initial_lint_retries = 2`, yielding up to 3 total versions: v1, v2, v3) is enforced across both Gate 0 and Gate 1:
- If Gate 0 fails: formats `initial_lint_correction_prompt` with all error codes, explanations, and recommendations.
- If Gate 1 fails: formats `initial_syntax_correction_prompt` with Suricata engine `-T` error output and targeted guidance (e.g., explaining `previous sticky buffer has no matches`).
- Each attempt creates a `CandidateRule` recording its exact `syntax_validation_status` and `evaluation_status`.
- If a candidate passes Gate 0 and Gate 1, it immediately proceeds to baseline traffic evaluation.
- If all 3 attempts fail, execution halts cleanly, setting `status="initial_semantic_failed"` or `status="initial_syntax_failed"` depending on the final attempt's failure type.

---

## 7. Before-and-After Rule Examples

### Negative Example (Step 6.2 Candidate — Rejected at Gate 0)
```suricata
alert http $HOME_NET any -> $HOME_NET 8080 ( msg:"Malicious POST request to /tienda1/publico/anadir.jsp"; sid:9900001; rev:1; content:"id=2&nombre=Jam%F3n+Ib%E9rico&precio=85&cantidad=%27%3B+DROP+TABLE+usuarios%3B+SELECT+*+FROM+datos+WHERE+nombre+LIKE+%27%25&B1=A%F1adir+al+carrito"; offset:0; http.method; http.uri; http.header; http.cookie; http.user_agent; http.host; )
```
- **Step 6.2 Behavior:** Passed Gate 0, rejected at Gate 1 by Suricata, pipeline halted without recovery.
- **Step 6.3 Behavior:** Rejected at Gate 0 with 6 `EMPTY_STICKY_BUFFER` errors and 1 `HTTP_CONTENT_BUFFER_UNSCOPED` warning; immediately triggers initial lint recovery prompt to generate Candidate v2.

### Positive Corrected Example (Passed Gate 0 & Gate 1)
```suricata
alert http $HOME_NET any -> $HOME_NET 8080 ( msg:"Malicious POST request to /tienda1/publico/anadir.jsp"; sid:9900001; rev:1; http.method; content:"POST"; http.uri; content:"/tienda1/publico/anadir.jsp"; http.request_body; content:"DROP+TABLE"; )
```
- **Step 6.3 Behavior:** Gate 0 passes (0 errors, 0 empty buffers). Gate 1 passes (Suricata syntax valid). Proceeds directly to discovery traffic evaluation.

---

## 8. Regression Tests and Verification Results

We added 16 new comprehensive unit and regression tests in `test/test_rule_linter.py`, expanding the test suite:

| Test Name | Description | Result |
|---|---|:---:|
| `test_linter_empty_sticky_buffer_trailing_method` | Trailing empty `http.method` buffer | **PASSED** |
| `test_linter_empty_sticky_buffer_trailing_uri` | Trailing empty `http.uri` buffer | **PASSED** |
| `test_linter_empty_sticky_buffer_trailing_header` | Trailing empty `http.header` buffer | **PASSED** |
| `test_linter_empty_sticky_buffer_multiple_adjacent` | Multiple adjacent empty buffers | **PASSED** |
| `test_linter_empty_buffer_followed_by_valid_buffer` | Empty buffer followed by valid buffer | **PASSED** |
| `test_linter_valid_content_following_every_declared_buffer` | Content following every declared buffer | **PASSED** |
| `test_linter_multiple_content_matches_in_one_buffer` | Multiple content matches in one buffer | **PASSED** |
| `test_linter_valid_pcre_following_sticky_buffer` | PCRE following sticky buffer | **PASSED** |
| `test_linter_valid_other_payload_inspection_keyword` | `isdataat` / `byte_test` following sticky buffer | **PASSED** |
| `test_linter_metadata_not_counting_as_payload_matcher` | Metadata options do not satisfy buffer | **PASSED** |
| `test_linter_content_modifiers_not_counting_as_matcher` | `offset` / `depth` do not satisfy buffer | **PASSED** |
| `test_linter_step6_2_malformed_candidate_rejected_at_gate0` | Step 6.2 actual candidate rejected at Gate 0 | **PASSED** |
| `test_candidate_empty_sticky_buffer_triggers_initial_correction` | Gate 0 empty buffer triggers recovery | **PASSED** |
| `test_candidate_syntax_error_triggers_syntax_guided_recovery` | Gate 1 failure triggers syntax recovery | **PASSED** |
| `test_shared_retry_budget_enforced_across_gate0_and_gate1` | Shared budget (max 2 retries) enforced | **PASSED** |
| `test_unscoped_content_warning_does_not_reject_generic_payload` | Unscoped warning on HTTP evidence | **PASSED** |

### Complete Test Suite Execution
```text
============================ 114 passed in 14.69s =============================
```
- **Total Test Files:** 17
- **Total Tests Run:** 114
- **Passed:** 114 (100%)
- **Failed:** 0

---

## 9. Historical Data and Holdout Integrity Confirmation

1. **Step 6 Historical Outputs:** Preserved intact at `results/research_v1/experiments/pilot_step6/`.
2. **Step 6.2 Historical Outputs:** Preserved intact at `results/research_v1/experiments/pilot_step6_2/`.
3. **Locked Holdouts:** Neither `attack_holdout.jsonl` nor `benign_holdout.jsonl` was accessed, inspected, or modified.
4. **No Premature Pilot Execution:** No pilot rerun or experiment execution was initiated during Step 6.3.

---

## 10. Conclusion and Classification

All required components of Step 6.3 are fully implemented, verified, and backed by passing regression tests.

```text
STICKY_BUFFER_LINTER_AND_RECOVERY_IMPLEMENTED
```

