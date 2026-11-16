# STEP 6.11.1 — Blind Cross-Endpoint Validation Protocol Specification

## 1. Executive Summary

This document formalizes the rigorous evaluation protocol for testing cross-endpoint blind generalization in Step 6.12+.
To maintain scientific integrity, the evaluation architecture guarantees that unexposed test traffic is kept strictly isolated from the LLM prompt-generation, counterexample extraction, and candidate selection loops.

---

## 2. Partition Inventory and Exposure Status

| Group ID | HTTP Verb | Target Endpoint | Confirmed SQLi | Status | Role in Pipeline |
| :--- | :---: | :--- | :---: | :--- | :--- |
| **`f7a5a6e57b15fd31`** | GET | `/tienda1/publico/anadir.jsp` | 16 | **Exposed Retrospective** | Historical comparability only (Step 6.8/6.9 baseline). |
| **`6fb42be11213009c`** | GET | `/tienda1/publico/registro.jsp` | **121** | **Unexposed Clean** | **Primary Blind Cross-Endpoint Validation Partition**. |
| **`ef3f1a3d00f5816b`** | POST | `/tienda1/publico/registro.jsp` | **121** | **Unexposed Clean** | Correlated Paired Method-Transfer Evaluation. |

---

## 3. Mandatory Protocol Safeguards

1. **Strict Holdout / Validation Isolation:**
   Neither `6fb42be11213009c` nor `ef3f1a3d00f5816b` shall ever be passed into `discovery_requests`, `CounterexampleExtractor`, `FeedbackFormatter`, or LLM prompts.
2. **Post-Refinement Frozen Evaluation Only:**
   Evaluation on `/registro.jsp` occurs **only once** at the conclusion of refinement on the terminal frozen candidate or accepted incumbent.
3. **Prevention of Feedback Leakage Across Counterparts:**
   Evaluating GET `/registro.jsp`, inspecting errors, refining a candidate, and then evaluating POST `/registro.jsp` is **strictly prohibited**. Both counterparts must be evaluated as a simultaneous post-freezing assessment.
4. **Correlated Evaluation Acknowledgment:**
   Because group `6fb42be11213009c` (GET) and group `ef3f1a3d00f5816b` (POST) share identical payload dictionaries (121 SQLi each), they represent **correlated paired evaluations** testing buffer transfer on an unseen endpoint, not two independent replications. Buffer-specific results must be reported separately:
   - $Recall_{\text{blind-GET}}$ (`http.uri` buffer on unseen `/registro.jsp`)
   - $Recall_{\text{blind-POST}}$ (`http.request_body` buffer on unseen `/registro.jsp`)

