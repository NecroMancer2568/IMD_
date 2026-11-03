# STEP 6.11 — Generalization Experiment Protocol Specification

## 1. Executive Summary

This document specifies the formal experimental protocol for future LLM rule refinement pilots.
The protocol is designed based on findings from Phase 2 (Partition Independence and Payload Fingerprinting) to prevent conflation between different forms of generalization.

---

## 2. Three-Tier Evaluation Framework

Future experimental pilots must evaluate candidate rules across three distinct generalization dimensions:

```
+-----------------------------------------------------------------------------------------+
|                                EXPERIMENTAL EVALUATION HIERARCHY                        |
+-----------------------------------------------------------------------------------------+
|  Level 1: Within-Endpoint Generalization                                                |
|  - Endpoint: GET /tienda1/publico/autenticar.jsp                                        |
|  - Discovery: Group f9ca5b682a2fe9a3 (28 confirmed SQLi)                                |
|  - Measures: Ability to detect unseen SQLi variations on the same trained endpoint.     |
+-----------------------------------------------------------------------------------------+
|  Level 2: Method / Sticky-Buffer Transfer                                               |
|  - Endpoint: POST /tienda1/publico/autenticar.jsp                                       |
|  - Discovery / Transfer: Group 8645e83b81dd3304 (GET) vs f9ca5b682a2fe9a3 (POST)        |
|  - Measures: Transfer from query string (`http.uri`) to request body (`http.request_body`)|
|  - Caveat: Shared payload templates (100% dictionary match) means this tests buffer     |
|    adaptation, NOT unseen payload generalization.                                       |
+-----------------------------------------------------------------------------------------+
|  Level 3: Cross-Endpoint Blind Generalization (True Unseen Test)                         |
|  - Endpoint: GET /tienda1/publico/registro.jsp                                          |
|  - Clean Partitions: Groups 6fb42be11213009c (GET) and ef3f1a3d00f5816b (POST)         |
|  - Target Count: 121 confirmed SQLi requests each.                                      |
|  - Exploitation Overlap: 93.6% novel tokens never seen in /autenticar or /anadir.        |
|  - Status: Strictly unexposed development partitions reserved for blind evaluation.     |
+-----------------------------------------------------------------------------------------+
```

---

## 3. Strict Experimental Invariants

1. **Seed Request Invariant**:
   Seed request must be a confirmed SQL injection request (`attack_seed_72167`) from group `8645e83b81dd3304`.
2. **Acceptance Invariant**:
   A candidate is accepted if and only if:
   - `target_tp >= 1` on confirmed SQL injection requests.
   - `benign_fpr <= 0.05` on benign requests.
   - `regression_rate <= 0.05` on protected target SQL injection detections.
   - Suricata syntax validation passes (`Gate 1`).
   - Semantic linting passes (`Gate 0`).
3. **Partition Cleanliness Invariant**:
   Locked holdouts (`attack_holdout.jsonl`, `benign_holdout.jsonl`) remain strictly untouched and uninspected.

