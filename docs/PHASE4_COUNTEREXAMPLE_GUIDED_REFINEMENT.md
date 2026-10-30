# Phase 4 — Counterexample-Guided LLM Refinement Architecture & Methodology

## 1. Executive Summary & Problem Formulation

In zero-shot and baseline RAG rule generation (Phase 0/1), an LLM generates a Suricata detection rule by observing a single malicious HTTP request and relevant public rule examples. However, candidate rules produced by this initial generation frequently exhibit two major failure modes:
1. **Brittleness to Attack Variations (False Negatives / FNs):** The model anchors on superficial syntax (e.g., uppercase keywords, literal spaces, or specific URL paths). Trivial evasion mutations (such as case variation, inline comments, or alternative encodings) bypass detection.
2. **Overly Broad Pattern Matching (False Positives / FPs):** The model selects short or generic substrings (such as `'`, `id`, `admin`, or `select`) that occur regularly in legitimate web applications, producing unacceptable false alarms on normal traffic.

Existing baseline refinement relied on coarse aggregate metrics (e.g., aggregate TP/FP/TN/FN counts) without revealing *which specific requests* failed, *why* Suricata failed to alert, or *how* engine buffer semantics affected matching.

**Phase 4 introduces an evidence-driven, counterexample-guided refinement mechanism:**
- Candidate rules are executed against concrete traffic variations using Suricata 8.0.7 with per-SID attribution.
- Individual detection failures are captured as concrete **counterexamples** (missed attack variations and benign false positives).
- A diagnostic analyzer determines the failure relationship to Suricata's HTTP buffer representations.
- Bounded, diverse counterexamples are formatted into structured prompts to instruct a frozen Qwen 4B model to revise the candidate rule.

---

## 2. Architectural Pipeline

```text
               Initial / Incumbent Candidate Rule
                                │
                                ▼
                   Suricata Syntax Validation
                                │
                                ▼
              Discovery Traffic Execution (PCAP Replay)
                                │
                                ▼
                  Request-Level Attribution
                                │
         ┌──────────────────────┴──────────────────────┐
         ▼                                             ▼
 [Missed Attack Variants]                    [Benign False Positives]
  (False Negatives - FN)                      (False Positives - FP)
         │                                             │
         └──────────────────────┬──────────────────────┘
                                │
                                ▼
                  Counterexample Diagnosis
                  (Buffer, Normalization, Casing, Whitespace, Scope)
                                │
                                ▼
                  Selection, Diversity & Budgeting
                  (Deduplication & Token Budget Control)
                                │
                                ▼
                  Structured Feedback Generation
                  (E1 Aggregate, E2 Attack-only, E3 Benign-only, E4/E5 Dual-Sided)
                                │
                                ▼
                     Frozen Qwen 4B Prompting
                                │
                                ▼
                     Candidate Normalization
                     (SID Alignment & Syntax Verification)
                                │
                                ▼
                 Forward to Phase 5 Acceptance Gate
```

---

## 3. Counterexample Discovery & Attribution

Counterexample discovery operates at the individual request level using unique network 5-tuple flow mapping and per-SID attribution established in Phase 1:

### 3.1 Missed-Attack Counterexamples (`CounterexampleType.MISSED_ATTACK`)
A traffic request is classified as a missed attack counterexample if and only if:
1. `expected_label == "malicious"`.
2. The request was executed through Suricata without engine or replay error.
3. The candidate rule's specific SID produced **0 alerts** on that request's network flow.
4. The request has verified semantic status (`verified_equivalent` or `conditionally_verified`). Unverified mutations (`requires_manual_review`, `invalid_transformation`) are strictly excluded.

### 3.2 Benign False-Positive Counterexamples (`CounterexampleType.BENIGN_FALSE_POSITIVE`)
A traffic request is classified as a benign false positive counterexample if and only if:
1. `expected_label == "benign"`.
2. The request originates from verified benign development traffic or approved benign near-misses (`BenignNearMissTokenOverlap`).
3. The candidate rule's SID triggered an attributable alert on that request.

### 3.3 Successful Detection Anchors (`CounterexampleType.SUCCESSFUL_ANCHOR`)
Malicious requests that the candidate rule **successfully detected** are preserved as anchors. These anchors prevent the model from catastrophic forgetting during iterative refinement.

---

## 4. Counterexample Diagnosis Engine

The `CounterexampleDiagnoser` inspects candidate rule options and compares them with the counterexample request characteristics:

```
                          Counterexample Request + Candidate Rule
                                             │
                                             ▼
                               [CounterexampleDiagnoser]
                                             │
         ┌───────────────────┬───────────────┴───────────────┬───────────────────┐
         ▼                   ▼                               ▼                   ▼
 [Buffer Mismatch]  [Normalization Mismatch]        [Case Sensitivity]   [Overly Broad Content]
 (POST body vs URI) (URL-decode %20 -> space)      (Missing nocase;)    (Generic tokens on benign)
```

### Diagnostic Categories:
1. **`BUFFER_MISMATCH`:** Rule targets `http.uri`, but the attack payload is located in the POST `http.request_body` (or vice-versa).
   - *Suggested Action:* Switch buffer selector to `http.request_body;` or `http.uri;`.
2. **`NORMALIZATION_MISMATCH`:** Rule searches `http.uri` for raw percent-encoded strings (`%20`, `%2F`). Suricata URL-decodes `http.uri` during normalization.
   - *Suggested Action:* Use decoded characters in `http.uri` or use `http.uri.raw;` to inspect wire encodings.
3. **`CASE_SENSITIVITY`:** Rule specifies uppercase SQL keywords without the `nocase` modifier, and traffic contains lowercase or mixed-case tokens.
   - *Suggested Action:* Append `nocase;` after the content pattern.
4. **`WHITESPACE_SENSITIVITY`:** Rule matches literal space sequences (`UNION SELECT`), while traffic used inline SQL comments (`UNION/**/SELECT`) or tabs/newlines (`%09`, `%0a`).
   - *Suggested Action:* Match key tokens independently or avoid rigid whitespace constraints.
5. **`OVERLY_RESTRICTIVE_CONTENT`:** Rule matches a specific endpoint path (`/tienda1/publico/anadir.jsp`) that does not generalize to other vulnerable routes.
   - *Suggested Action:* Remove path-specific prefixes; isolate the vulnerability signature.
6. **`OVERLY_BROAD_CONTENT`:** Rule matches short, generic tokens (`'`, `user`, `admin`, `id`) that trigger on legitimate benign requests.
   - *Suggested Action:* Increase specificity by matching attack syntax or multi-token sequences.
7. **`ENCODING_REPRESENTATION_MISMATCH`:** Target buffer representation does not align with encoding depth.
8. **`INSUFFICIENT_SCOPE` / `UNKNOWN`:** Generic failure to match attack semantics. Uncertainty is preserved explicitly in the diagnosis report.

---

## 5. Selection, Diversity & Prompt Token Management

To avoid context window overflow and redundant feedback, the `CounterexampleSelector` implements bounded selection:
- **Maximum Quotas:** Configurable limits ($K_{\text{attack}} \le 5$, $K_{\text{benign}} \le 5$, $K_{\text{anchor}} \le 3$).
- **Diversity Clustering:** Grouped by `(mutation_operator, diagnosis, target_http_buffer)` to guarantee that feedback spans distinct failure modes rather than repeating near-identical examples.
- **Deterministic Ranking:** Prioritizes `verified_equivalent` samples with high diagnostic confidence.
- **Prompt Token Budget:** Enforces an upper bound (default 4,000 tokens) with graceful degradation.
- **Holdout Exclusion Guard:** Hard runtime assertion that terminates execution if any sample from `attack_holdout` or `benign_holdout` is encountered.

---

## 6. Structured Feedback Construction & Prompts

The `FeedbackFormatter` constructs prompts tailored to each comparative mode:
- **E0 (Zero-Shot):** Initial RAG prompt without refinement.
- **E1 (Baseline):** Aggregate metric counts ($\text{TP}, \text{FP}, \text{TN}, \text{FN}, \text{Recall}, \text{FPR}, F_1$).
- **E2 (Attack-Only):** Verified missed attacks (FN) with diagnostic evidence and recommendations.
- **E3 (Benign-Only):** Verified benign false positives (FP) with over-broad pattern warnings.
- **E4 & E5 (Dual-Sided):** Combined missed attacks (FN) + benign false positives (FP) + successful anchors (TP) + Suricata 8.0.3 buffer calibration guidelines.

### Canonical Suricata 8.0.3 Structure Enforced in Prompts:
```text
alert http $HOME_NET any -> $HOME_NET any (
    msg:"description";
    http.uri;
    content:"/malicious-path";
    nocase;
    sid:9900001;
    rev:2;
)
```

---

## 7. Model Output Parsing & SID Normalization

For each LLM response:
1. Rule is extracted via regex from raw response text.
2. SID and revision numbers are normalized deterministically (`sid:{sid}; rev:{iteration};`).
3. Rule is validated using the local `suricata -T` binary.
4. If syntax validation fails, the candidate is rejected, and the incumbent rule is retained.
