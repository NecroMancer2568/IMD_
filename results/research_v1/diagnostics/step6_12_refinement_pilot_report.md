# STEP 6.12 — Controlled LLM Refinement Pilot Report

## 1. Executive Summary

This report documents the execution of the Step 6.12 controlled LLM refinement pilot across all six experimental conditions (E0–E5) using the local Ollama inference service (`qwen2.5:3b`, temperature 0.1, 512 completion tokens) and the verified SQL injection seed `attack_seed_72167`.

All prompt histories, raw model completions, lint diagnostics, Suricata syntax checks, and stratified evaluation decisions are persisted under [`results/research_v1/experiments/pilot_step6_12/`](file:///d:/IMDAI/results/research_v1/experiments/pilot_step6_12/) and summarized in [`step6_12_pilot_summary.json`](file:///d:/IMDAI/results/research_v1/experiments/pilot_step6_12/step6_12_pilot_summary.json).

---

## 2. Experimental Condition Execution Summary

| Condition | Description | Candidates Evaluated | Incumbent Established? | Termination Status | Primary Failure Mechanism |
| :---: | :--- | :---: | :---: | :--- | :--- |
| **E0** | Zero-Shot Generation | 2 | **NO** | `no_valid_incumbent` | Candidate v1 failed semantic lint (`METHOD_EVIDENCE_MISMATCH`). Recovered v2 generated with `GET http.uri; content:"/tienda1/publico/autenticar.jsp"`, yielding 0 TP on POST discovery traffic. |
| **E1** | Baseline Scalar Feedback | 5 | **NO** | `refinement_stalled_noop` | Candidate retained `http.method; content:"GET"` and matched URI parameters, yielding 0 TP on POST body traffic. Stalled on repeated mutations. |
| **E2** | SQLi Counterexamples | 5 | **NO** | `no_valid_incumbent` | Repeatedly attempted illegal regex alternation `http.method; content:"GET|POST"` and `content:"POST|GET"`, failing Gate 0 semantic linting (`METHOD_BUFFER_CONTENT_MISMATCH`). |
| **E3** | Benign Counterexamples | 5 | **NO** | `refinement_stalled_noop` | Generated multi-content tokens (`DROP`, `TABLE`, `usuarios`, `SELECT`) but scoped strictly under `http.method; content:"GET"`. Stalled on repeated no-ops. |
| **E4** | Dual-Sided Counterexamples | 5 | **NO** | `no_valid_incumbent` | In v4/v5, successfully identified that the payload moved to `http.request_body;`, but coupled it with illegal alternation `http.method; content:"POST|GET"`, failing Gate 0 semantic linting. |
| **E5** | Dual-Sided Regression-Safe | 5 | **NO** | `no_valid_incumbent` | Replicated E4's pattern: attempted `http.request_body;` matching coupled with invalid `content:"POST|GET"`, failing Gate 0 semantic linting. |

---

## 3. Core Scientific Findings on Hypothesis H1 (Method/Buffer Transfer)

1. **Detection of Transferred Buffer:**
   - In conditions E4 and E5, the LLM successfully diagnosed that the stacked SQL injection payload moved from the query string to the HTTP body, emitting `http.request_body; content:"modo=entrar%27%3B+DROP+TABLE+usuarios%3B+SELECT+*+FROM+datos+WHERE+nombre+LIKE+%27%25";`.
2. **Suricata Syntax Hallucination / Semantic Fragility:**
   - Rather than omitting `http.method;` to allow the rule to match both GET and POST requests, the model hallucinated regex alternation inside Suricata's literal byte buffer: `http.method; content:"POST|GET";`.
   - Gate 0 semantic linting strictly blocked this candidate (`METHOD_BUFFER_CONTENT_MISMATCH`), preventing invalid Suricata rules from entering evaluation.
3. **Acceptance Integrity:**
   - Because no candidate passed all gates while achieving confirmed SQLi detection on discovery traffic, **zero incumbents were promoted**.
   - The acceptance policy successfully prevented vacuous or syntactically invalid rules from being accepted.

