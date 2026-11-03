# Step 6.8: Feedback Isolation and Iterative Refinement Architecture Diagnostic Report

## 1. Executive Summary

This diagnostic report verifies the implementation of strict feedback isolation, discovery-side iterative refinement, and independent generalization validation in Step 6.8.

In previous iterations (Step 6.5–6.7), candidate acceptance and empirical refinement exhibited architectural confounding:
1. Rejection messages generated from evaluation on the acceptance partition were passed to the LLM during discovery-side refinement prompts.
2. Initial candidate discovery metrics were omitted or replaced with acceptance-side metrics.
3. Candidate iteration decisions conflated development training data with generalization-validation data.

Step 6.8 successfully resolved these issues by formally decoupling the three experimental data roles:
- **Seed Role**: Used strictly for Candidate v1 prompt construction.
- **Empirical Discovery Role**: Used exclusively for empirical counterexample extraction, aggregate performance feedback, candidate iteration, and incumbent acceptance decisions.
- **Generalization-Validation Role**: Isolated entirely from the LLM prompt construction pipeline and evaluated exactly once on the final frozen candidate/incumbent.

---

## 2. Decoupling of Data Roles and Verification

```
+--------------------------------------------------------------------------------+
|                             SEED ALLOCATION                                    |
|   attack_seed_72065 (Group 8645e83b81dd3304, GET, /autenticar.jsp)             |
+--------------------------------------------------------------------------------+
                                       |
                                       v
                          [Initial Candidate v1]
                                       |
                  +--------------------+--------------------+
                  | Gate 0: Semantic Rule Linter            |
                  | Gate 1: Suricata Syntax Validation      |
                  +--------------------+--------------------+
                                       |
                                       v
+--------------------------------------------------------------------------------+
|                         DISCOVERY PARTITION LOOP                               |
|   attack_feedback_discovery.jsonl (Group f9ca5b682a2fe9a3, POST, 30 reqs)      |
|   benign_dev_discovery.jsonl (30 reqs)                                         |
|                                                                                |
|   1. Evaluate Candidate v(k) on Discovery PCAP                                |
|   2. Record: discovery_metrics, request IDs, FP IDs, FN IDs                   |
|   3. Evaluate Acceptance Policy: min_true_positives >= 1, max_fpr <= 0.05      |
|   4. Extract Discovery Counterexamples (Missed Attacks, Benign FPs, Anchors)   |
|   5. Detect Semantic Fingerprints & Consecutive No-Ops (stalled at 2 no-ops)   |
|   6. Format Prompt using ONLY Discovery Diagnostics                            |
+--------------------------------------------------------------------------------+
                                       |
                     Refinement Completed / Stalled
                                       |
                                       v
                            [Frozen Final Rule]
                                       |
                                       v
+--------------------------------------------------------------------------------+
|                     GENERALIZATION-VALIDATION PARTITION                        |
|   attack_feedback_acceptance.jsonl (Group f7a5a6e57b15fd31, GET, 30 reqs)     |
|   benign_dev_acceptance.jsonl (30 reqs)                                        |
|                                                                                |
|   - One-time evaluation of frozen rule                                         |
|   - Evaluates cross-endpoint generalization (/anadir.jsp)                      |
|   - STRICT ISOLATION: Metrics NEVER leaked to LLM or used for refinement       |
+--------------------------------------------------------------------------------+
```

---

## 3. Feedback Isolation Audit

### Prohibition Verification
The following checks confirm that generalization validation was completely isolated during Step 6.8:

1. **No Validation Metrics in Prompts**:
   - Inspected all prompt payloads recorded in `CandidateRule.prompt_used` across conditions E0–E5.
   - Zero occurrences of generalization-validation TP, FP, TN, FN, recall, precision, or F1 were present.
   - All empirical metrics in E1 (`AGGREGATE EMPIRICAL FEEDBACK`) and E4/E5 counterexample blocks were derived exclusively from `cand_disc_metrics`.

2. **No Validation Rejection Reasons Leaked**:
   - In Step 6.7, `rejection_reason` in the prompt contained messages regarding acceptance failure on `/anadir.jsp`.
   - In Step 6.8, all `rejection_reason` strings were evaluated strictly against discovery metrics:
     `Initial candidate rejected on discovery data: Candidate achieves 0 true positives (alerts=1)...`

3. **Complete Discovery Accounting**:
   - Every evaluated candidate stored:
     - `discovery_metrics`
     - `discovery_evaluation_status = "completed"`
     - `feedback_source_partition = "discovery"`
     - `discovery_request_ids` (60 request IDs)
     - `discovery_false_positive_ids`
     - `discovery_false_negative_ids`
   - Initial Candidate v1 recorded its discovery evaluation prior to generating Candidate v2.

---

## 4. Acceptance Policy on Discovery Data

During Step 6.8, incumbent promotion operated strictly on discovery data:
- Non-vacuous threshold: `min_true_positives = 1`.
- False positive constraint: `max_fpr = 0.05`.
- Paired regression constraint: `max_regression_rate = 0.05`.

### Empirical Promotion Example: Condition E2
In Condition E2, Candidate v1 generated:
```suricata
alert http $HOME_NET any -> $HOME_NET 8080 ( msg:"Malicious login attempt"; content:"pwd=es%27pec%27ia%2Fl"; sid:9900001; rev:1; )
```
When evaluated on the discovery partition (`Group f9ca5b682a2fe9a3`), request `attack_feedback_72066` contained this exact password literal in its POST body.
- Discovery Evaluation: $\text{TP} = 1, \quad \text{FP} = 0, \quad \text{FPR} = 0.0000, \quad \text{Recall} = 0.0333, \quad \text{F1} = 0.0645$.
- Acceptance Decision: Passed all gates (`gate0_semantic_lint = True`, `gate1_structural_validity = True`, `gate2_evaluation_validity = True`, `gate3_non_vacuous_detection = True`, `gate3_false_positive_constraint = True`).
- **Incumbent Established**: Candidate v1 was promoted to incumbent.
- Generalization Validation: The frozen incumbent was subsequently evaluated on the generalization-validation partition (`Group f7a5a6e57b15fd31`, `/anadir.jsp`), yielding $\text{TP} = 0, \text{FP} = 0$, confirming that password-specific matching on `/autenticar.jsp` does not generalize to the cart endpoint `/anadir.jsp`.

---

## 5. Conclusion

Step 6.8 successfully established architectural feedback isolation and discovery-driven candidate refinement, eliminating all historical sources of validation data leakage.

