# IMDAI — Step 6.2: Controlled E0–E5 Pilot Rerun Report

## 1. Executive Summary

This report documents the execution and empirical findings of **Step 6.2: Controlled E0–E5 Pilot Rerun with Initial Lint Recovery**.

In the previous Step 6 pilot, all initial LLM candidates (`qwen2.5:3b`) failed Gate 0 (semantic linting) due to `METHOD_FULL_TOKEN_OFFSET` (`http.method; content:"POST"; offset:1;`) and `CORRUPTED_HEX_ENCODING` (`%n` / `%nr`). Because the pipeline had lacked a bounded initialization feedback loop, execution terminated immediately without allowing the model to correct its candidate rules.

In Step 6.1, we implemented:
1. Bounded initial lint recovery (`max_initial_lint_retries = 2`, producing candidates v1, v2, v3).
2. Diagnostic correction prompts feeding exact lint errors and recommendations back to the LLM.
3. Expanded evidence-aware offset (`CONTENT_OFFSET_EXCLUDES_EVIDENCE`) and depth (`CONTENT_DEPTH_TOO_SHALLOW`) checks.
4. Rigorous state separation: candidates not reaching traffic evaluation have `syntax_validation_status: "not_run"` / `"failed"` and `evaluation_status: "not_run_lint_blocked"` / `"syntax_failed"`, with uncomputed metrics cleanly recorded as `None` (`null` / `"N/A"`).

In Step 6.2, we executed the pilot rerun across all six conditions (**E0, E1, E2, E3, E4, E5**) on the identical matched seed (`attack_seed_72001`, template group `8191ba2c96e919d4`) into a brand new, isolated output directory (`results/research_v1/experiments/pilot_step6_2/`).

### Primary Finding & Status
- **Initial Prompt Compliance Improvement:** In response to the hardened prompt contract introduced in Step 5/5.1 and reinforced in Step 6.1, the LLM **completely eliminated** both `METHOD_FULL_TOKEN_OFFSET` and `CORRUPTED_HEX_ENCODING` across all 6 conditions.
- **Gate 0 Semantic Lint Outcome:** All initial candidates **passed Gate 0 (semantic linting)** with 0 errors (`valid: true`), generating only an `OVERLY_SPECIFIC_BODY_LITERAL` warning.
- **Initial Recovery Loop Trigger:** Because Gate 0 passed with 0 hard lint errors, the initial lint recovery loop was **not triggered** (0 retries needed for Gate 0).
- **Gate 1 Suricata Syntax Outcome:** All 6 candidates proceeded directly to Gate 1 (Suricata syntax validation) and were rejected by Suricata with:
  ```text
  Error: detect: previous sticky buffer has no matches
  Error: detect: error parsing signature ...
  ```
  Suricata rejected the rules because the model emitted naked, dangling sticky buffer selectors at the end of the rule without subsequent matching content:
  `... offset:0; http.method; http.uri; http.header; http.cookie; http.user_agent; http.host; )`
- **Bookkeeping & Integrity:** All candidates accurately recorded `syntax_valid: false`, `syntax_validation_status: "failed"`, `evaluation_status: "syntax_failed"`, and uncomputed metrics as `null` (`N/A`).
- **Classification:** **`PILOT_PARTIALLY_SUCCESSFUL`** (Initial semantic generation succeeded and passed Gate 0 cleanly, successfully resolving the Step 6 blocker; however, downstream traffic evaluation was blocked at Gate 1 by a trailing naked sticky buffer syntax error emitted by the LLM).

---

## 2. Step 6.1 Preflight Verification

Before running Step 6.2, we audited the codebase against all 5 preflight requirements:

1. **A1 (Initial Recovery Mechanism):**
   - Confirmed in `src/ids_agent/refinement/engine.py` that Iteration 0 loops through `max_initial_lint_retries = 2`.
   - If hard lint errors occur, `initial_lint_correction_prompt` is formatted with diagnostics and invoked.
   - Candidates are versioned as v1, v2, v3 and appended to history.
2. **A2 (Offset & Depth Checks):**
   - Confirmed in `src/ids_agent/rule_linter.py` that `CONTENT_OFFSET_EXCLUDES_EVIDENCE` inspects actual URI and body evidence.
   - Exact method offset check rejects nonzero offsets for standard HTTP methods.
   - Valid nonzero offsets remain allowed when evidence supports them.
3. **A3 (Accurate Bookkeeping):**
   - In `src/ids_agent/refinement/schemas.py`, `CandidateRule` defines `syntax_valid: Optional[bool]`, `syntax_validation_status`, and `evaluation_status`.
   - In `scripts/run_refinement_experiments.py`, metrics for unevaluated candidates are recorded as `None` (`null`), not `0.0`.
4. **A4 (E0–E5 Fairness):**
   - All conditions E0–E5 utilize the identical initial candidate generation and recovery logic in `RefinementEngine.run()`.
   - E0 terminates immediately upon initial candidate acceptance without counterexample refinement.
   - E1–E5 retain their distinct counterexample and mutation refinement strategies.
5. **A5 (Experimental Configuration):**
   - Configuration: `test_suricata_eve.yaml` with `HOME_NET: "[127.0.0.1]"`.
   - Model: `qwen2.5:3b` via Ollama at `http://localhost:11434/v1`.
   - Complete regression test suite: **98 passed, 0 failed in 14.49s**.

---

## 3. Matched Seed Verification

We confirmed the matched seed identity and evidence against historical benchmarks:
- **Seed Dataset ID:** `attack_seed_72001`
- **Original Dataset ID:** `72001`
- **Template Group ID:** `8191ba2c96e919d4`
- **HTTP Method:** `POST`
- **Target URL:** `http://localhost:8080/tienda1/publico/anadir.jsp`
- **Request Body:**
  ```text
  id=2&nombre=Jam%F3n+Ib%E9rico&precio=85&cantidad=%27%3B+DROP+TABLE+usuarios%3B+SELECT+*+FROM+datos+WHERE+nombre+LIKE+%27%25&B1=A%F1adir+al+carrito
  ```
- **Integrity Status:** The seed was preserved identically; no regeneration, modification, or holdout contamination occurred.

---

## 4. Experimental Configuration & Environment

| Parameter | Value |
|---|---|
| **Git Branch** | `phase4-5-counterexample-refinement` |
| **Commit Hash** | `ad1f1fc03740934dbca2fc6d90fcbf47874f4b94` |
| **Python Version** | Python 3.14.6 (`.venv`) |
| **Suricata Version** | Suricata 8.0.7 RELEASE |
| **Canonical Suricata Config** | `test_suricata_eve.yaml` (`HOME_NET: "[127.0.0.1]"`) |
| **LLM Provider / Model** | Ollama / `qwen2.5:3b` |
| **Endpoint** | `http://localhost:11434/v1` |
| **Temperature / Max Tokens** | `0.1` / `512` |
| **Modes Tested** | E0, E1, E2, E3, E4, E5 |
| **Seeds Limit** | 1 (`attack_seed_72001`) |
| **Max Initial Lint Retries** | 2 |
| **Max Refinement Iterations** | 1 |
| **Discovery PCAP** | `results/research_v1/experiments/experiment_discovery.pcap` |
| **Acceptance PCAP** | `results/research_v1/experiments/experiment_acceptance.pcap` |
| **Step 6.2 Output Directory** | `results/research_v1/experiments/pilot_step6_2/` |
| **Historical Directory** | `results/research_v1/experiments/pilot_step6/` (unmodified) |

---

## 5. Candidate Lifecycle & Generation Analysis

### 5.1 Generated Rule Text
Across all 6 conditions (E0–E5), the LLM generated identical rule text for Candidate v1 (`sid: 9900001`):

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

### 5.2 Gate 0 (Semantic Linter) Evaluation
- **Linter Result:** `valid: True`, `errors: 0`, `warnings: 1`.
- **Errors:** None.
  - `METHOD_FULL_TOKEN_OFFSET`: **Resolved**. (No method offset was used).
  - `CORRUPTED_HEX_ENCODING`: **Resolved**. (Percent-encoded characters `%F3` and `%E9` were preserved with 100% fidelity).
- **Warnings:**
  - `OVERLY_SPECIFIC_BODY_LITERAL`: The rule matched the entire 146-character body payload instead of isolating the distinctive SQL injection token `'; DROP TABLE usuarios; SELECT * FROM datos WHERE nombre LIKE '%`.
- **Outcome:** Passed Gate 0. Because no hard errors occurred, the initialization loop did not request a lint recovery retry.

### 5.3 Gate 1 (Suricata 8.0.7 Syntax Validation) Evaluation
- **Syntax Validator Result:** `syntax_valid: false`.
- **Suricata Engine Error:**
  ```text
  Error: detect: previous sticky buffer has no matches
  Error: detect: error parsing signature ... at line 1
  Error: suricata: Loading signatures failed.
  ```
- **Root Cause Analysis:**
  At the end of the rule, the LLM appended a list of sticky buffer keywords:
  `http.method; http.uri; http.header; http.cookie; http.user_agent; http.host;`
  In Suricata 8.0.7, a sticky buffer selector tells the engine that subsequent `content` patterns apply to that buffer. If a sticky buffer is declared without any matching pattern following it, Suricata throws `Error: detect: previous sticky buffer has no matches`.
- **Pipeline Handling:**
  In accordance with the pipeline design, the rule failed Gate 1 and was marked:
  - `syntax_valid: false`
  - `syntax_validation_status: "failed"`
  - `evaluation_status: "syntax_failed"`
  - `metrics: null`

---

## 6. Traffic Evaluation & Acceptance Gates

Because all candidates were rejected at Gate 1 (Suricata syntax), traffic evaluation against discovery and acceptance PCAPs was safely bypassed (`evaluation_status: "syntax_failed"`).

| Condition | Gate 0 (Lint) | Gate 1 (Syntax) | Gate 2 (Evaluation) | Gate 3 (FPR Budget) | Gate 4 (Regression) | Gate 5 (Improvement) | Accepted? |
|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| **E0** | PASSED | FAILED | NOT RUN | NOT RUN | NOT RUN | NOT RUN | **NO** |
| **E1** | PASSED | FAILED | NOT RUN | NOT RUN | NOT RUN | NOT RUN | **NO** |
| **E2** | PASSED | FAILED | NOT RUN | NOT RUN | NOT RUN | NOT RUN | **NO** |
| **E3** | PASSED | FAILED | NOT RUN | NOT RUN | NOT RUN | NOT RUN | **NO** |
| **E4** | PASSED | FAILED | NOT RUN | NOT RUN | NOT RUN | NOT RUN | **NO** |
| **E5** | PASSED | FAILED | NOT RUN | NOT RUN | NOT RUN | NOT RUN | **NO** |

---

## 7. Broad Evaluation Controls

To verify pipeline testbed integrity and Suricata execution, we executed the broad infrastructure control rule on both datasets using `test_suricata_eve.yaml`:

```suricata
alert http any any -> any 8080 (msg:"IMD pipeline control"; flow:to_server; http.uri; content:"/"; sid:9900999; rev:1;)
```

### Empirical Control Results

| Dataset | Total Requests | Malicious (Attacks) | Benign | TP | FP | TN | FN | Recall | FPR | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **Discovery** | 60 | 30 | 30 | 30 | 30 | 0 | 0 | 1.0000 | 1.0000 | 0.6667 |
| **Acceptance** | 60 | 30 | 30 | 30 | 30 | 0 | 0 | 1.0000 | 1.0000 | 0.6667 |

Suricata detected all 60 replayed flows on both datasets with 100% attribution to `sid: 9900999`, confirming complete environment and PCAP validity.

---

## 8. Comparison: Step 6 vs. Step 6.2

| Mode | Step 6 Generated | Step 6 Gate 0 (Lint) | Step 6.2 Generated | Step 6.2 Gate 0 (Lint) | Step 6.2 Gate 1 (Syntax) | Evaluated | Accepted |
|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| **E0** | 1 | REJECTED (`METHOD_FULL_TOKEN_OFFSET`) | 1 | **PASSED** (0 errors) | REJECTED (`dangling_sticky_buffer`) | 0 | 0 |
| **E1** | 1 | REJECTED (`METHOD_FULL_TOKEN_OFFSET`) | 1 | **PASSED** (0 errors) | REJECTED (`dangling_sticky_buffer`) | 0 | 0 |
| **E2** | 1 | REJECTED (`CORRUPTED_HEX_ENCODING`) | 1 | **PASSED** (0 errors) | REJECTED (`dangling_sticky_buffer`) | 0 | 0 |
| **E3** | 1 | REJECTED (`METHOD_FULL_TOKEN_OFFSET`) | 1 | **PASSED** (0 errors) | REJECTED (`dangling_sticky_buffer`) | 0 | 0 |
| **E4** | 1 | REJECTED (`METHOD_FULL_TOKEN_OFFSET`) | 1 | **PASSED** (0 errors) | REJECTED (`dangling_sticky_buffer`) | 0 | 0 |
| **E5** | 1 | REJECTED (`METHOD_FULL_TOKEN_OFFSET`) | 1 | **PASSED** (0 errors) | REJECTED (`dangling_sticky_buffer`) | 0 | 0 |

### Key Improvements Confirmed
1. **Zero Gate 0 Lint Errors:** The severe zero-shot biases (`METHOD_FULL_TOKEN_OFFSET` and `CORRUPTED_HEX_ENCODING`) that paralyzed Step 6 were completely eliminated.
2. **Bookkeeping Precision:** Step 6 misclassified lint failures as syntax failures; Step 6.2 correctly distinguished `valid: true` at Gate 0 and isolated the failure to Gate 1 Suricata syntax validation with `evaluation_status: "syntax_failed"`.
3. **Null Metric Integrity:** Unevaluated metrics were serialized as `null` (`N/A`) rather than erroneous `0.0`.

---

## 9. Diagnosis of the Dangling Sticky Buffer Issue

### Why Did the LLM Append Dangling Sticky Buffers?
In `src/ids_agent/prompts.py`, Section 1 of the `SURICATA HTTP SIGNATURE CORRECTNESS CONTRACT` enumerates:
```text
1. CORRECT HTTP BUFFER SELECTION:
   - Method: Use `http.method;` ONLY for HTTP verbs (e.g. GET, POST, HEAD).
   - Normalized URI: Use `http.uri;` for normalized URI paths...
   - Headers: Use `http.header;` for HTTP request headers.
   - Cookies: Use `http.cookie;` for cookies.
   - User-Agent: Use `http.user_agent;` for User-Agent strings.
   - Host: Use `http.host;` for Host headers.
```
Under few-shot and instruction following, `qwen2.5:3b` interpreted this list as a required checklist of buffers to include in the signature, appending them as dangling options at the end of the rule without subsequent content patterns.

### Why Didn't Gate 0 Catch This?
The semantic rule linter checked for:
- Invalid buffer names (e.g., `http.query`)
- Direct values attached to buffer selectors (`http.uri:"..."`)
- Buffer transitions before content matches

However, the linter did **not** have an explicit check for:
- **`EMPTY_STICKY_BUFFER` / `DANGLING_STICKY_BUFFER`**: A sticky buffer selector declared as the last option in a rule, or followed immediately by another sticky buffer selector without any intervening `content:` keyword.

Because Gate 0 did not flag dangling sticky buffers as an error, the rule passed Gate 0 and reached Gate 1, where Suricata immediately rejected it. Consequently, the initial lint recovery loop was never invoked.

---

## 10. Recommended Next Step (Step 6.3)

1. **Add `EMPTY_STICKY_BUFFER` Check to `RuleLinter`:**
   - Detect when a sticky buffer selector (e.g., `http.method;`, `http.uri;`, `http.header;`, etc.) is followed by another sticky buffer selector or the closing parenthesis without an intervening `content:` pattern.
   - Emit an `ERROR` with diagnostic code `EMPTY_STICKY_BUFFER` and recommendation: *"Do not declare a sticky buffer unless it is followed by a content: pattern matching that buffer."*
2. **Update Initial Recovery Loop:**
   - With `EMPTY_STICKY_BUFFER` detected as a Gate 0 error, the initial lint recovery loop will trigger, feeding the diagnostic to the LLM and generating Candidate v2 without dangling buffers.
3. **Execute Step 6.3 Pilot Rerun:**
   - Run the pilot again with this check in place. Candidates will either omit dangling buffers in v1 or self-correct in v2, proceeding cleanly through Gate 1 to empirical traffic evaluation.

---

## 11. Data and Holdout Integrity Confirmation

- **Historical Step 6 Results:** Preserved untouched in `results/research_v1/experiments/pilot_step6/`.
- **Locked Holdouts:** Neither `attack_holdout.jsonl` nor `benign_holdout.jsonl` was accessed or modified.
- **Synthesized Data:** No PCAPs or ground truth files were regenerated or altered.
- **Rule Integrity:** No rules were manually edited or injected. All candidates reflect genuine LLM responses.

---

## 12. Final Status Classification

```text
PILOT_PARTIALLY_SUCCESSFUL
```

*(Explanation: Initial semantic generation succeeded and passed Gate 0 cleanly, completely eliminating the Step 6 lint failures. Downstream traffic evaluation was blocked at Gate 1 by Suricata syntax rejection of trailing naked sticky buffers emitted by the LLM, pointing to a clear and targeted addition for the linter in Step 6.3).*

