# STEP 6.11.1 — Experiment Type Reconciliation & Terminology Framework

## 1. Executive Summary

This report establishes the reconciled scientific terminology for all experimental conditions across MG-SARR, resolving the conflation between buffer transfer and true payload generalization.

---

## 2. Formal Classification of Evaluation Levels

```
+-----------------------------------------------------------------------------------------------+
| LEVEL 1: Within-Endpoint Method & Sticky-Buffer Transfer (Discovery Refinement)               |
| - Seed: Group 8645e83b81dd3304 (GET /autenticar.jsp, query string)                            |
| - Target: Group f9ca5b682a2fe9a3 (POST /autenticar.jsp, request body)                         |
| - Payload Overlap: 100% dictionary match (identical exploit tokens replayed across verbs)      |
| - Evaluation Scope: Tests IDS adaptation across HTTP verbs and Suricata sticky buffers         |
|   (`http.uri` -> `http.request_body`).                                                        |
| - Scientific Claim: "Method/Buffer Transfer" (NOT unseen payload generalization).             |
+-----------------------------------------------------------------------------------------------+
| LEVEL 2: Exposed Retrospective Cross-Endpoint Transfer                                         |
| - Partition: Group f7a5a6e57b15fd31 (/anadir.jsp)                                             |
| - Status: Formally EXPOSED due to historical use in Step 6.8 and Step 6.9 development.        |
| - Scientific Claim: Retrospective historical baseline only. CANNOT serve as blind validation. |
+-----------------------------------------------------------------------------------------------+
| LEVEL 3: Unexposed Blind Cross-Endpoint Generalization (True Unseen Test)                      |
| - Primary Blind Group: 6fb42be11213009c (GET /registro.jsp)                                   |
| - Correlated Paired Group: ef3f1a3d00f5816b (POST /registro.jsp)                              |
| - Novelty: 93.6% unique exploit tokens never present in /autenticar or /anadir.                |
| - Protocol Constraint: Frozen candidate evaluation only. Zero access during prompt feedback.   |
| - Scientific Claim: "Blind Cross-Endpoint Generalization".                                    |
+-----------------------------------------------------------------------------------------------+
```

---

## 3. Unsupported Experimental Configurations

- **Same-Method, Same-Endpoint Unseen-Template Experiment:** The CSIC 2010 dataset partition topology does not provide a disjoint same-verb, same-endpoint group with distinct templates for `/autenticar.jsp`. Attempting to split the group would violate group-disjoint partitioning. Therefore, this configuration is **unsupported** by the current dataset topology and must not be claimed.

