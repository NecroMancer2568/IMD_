# STEP 6.12 — Frozen Blind Cross-Endpoint Generalization Evaluation Report

## 1. Executive Summary

This report documents Phase 5 of Step 6.12: the blind cross-endpoint evaluation of frozen candidate rules against unexposed registration traffic on `/tienda1/publico/registro.jsp`.

- **Primary Blind Partition (GET):** Group `6fb42be11213009c` ($N=282$, 121 confirmed SQLi) evaluated in `http.uri`.
- **Correlated Blind Partition (POST):** Group `ef3f1a3d00f5816b` ($N=282$, 121 confirmed SQLi) evaluated in `http.request_body`.
- **Pre-Registration Integrity:** All candidate rules were frozen and hashed prior to launching blind evaluation. Zero blind registration traffic entered prompts, counterexamples, or refinement loops.

Evaluation results are preserved in [`results/research_v1/experiments/pilot_step6_12/blind_evaluation/blind_generalization_results.json`](file:///d:/IMDAI/results/research_v1/experiments/pilot_step6_12/blind_evaluation/blind_generalization_results.json).

---

## 2. Quantitative Blind Evaluation Results

| Candidate ID | Rule Summary | GET Blind SQLi TP ($N=121$) | GET SQLi Recall | POST Blind SQLi TP ($N=121$) | POST SQLi Recall | Non-Target Alerts (XSS/SSI) |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| **`cand_v5_e1`** (Primary) | Scoped to `/autenticar.jsp` and `modo=entrar'` | **0** | **0.0%** (0/121) | **0** | **0.0%** (0/121) | 0 |
| **`cand_v5_e3`** (Secondary)| Decomposed keywords (`DROP`, `TABLE`, `SELECT`) | **0** | **0.0%** (0/121) | **0** | **0.0%** (0/121) | 0 |
| **`cand_v2_e0`** (Zero-Shot)| Scoped to `/autenticar.jsp` path | **0** | **0.0%** (0/121) | **0** | **0.0%** (0/121) | 0 |

---

## 3. Forensic Generalization Failure Analysis on Hypothesis H2

1. **Endpoint Coupling Failure:**
   - Both `cand_v5_e1` and `cand_v2_e0` coupled their detection logic to the training endpoint path:
     `content:"/tienda1/publico/autenticar.jsp";`
   - Because all blind test traffic was directed to the unseen registration endpoint (`/tienda1/publico/registro.jsp`), these rules suffered **complete endpoint path failure**, matching 0 requests on both GET and POST traffic.
2. **Multi-Keyword Conjunction Failure (`cand_v5_e3`):**
   - Candidate `cand_v5_e3` required all four tokens in conjunction: `content:"DROP"; content:"TABLE"; content:"usuarios"; content:"SELECT";`.
   - While 17 SQLi requests in `/registro.jsp` contain stacked `DROP TABLE usuarios`, `cand_v5_e3` also scoped its inspection under `http.method; content:"GET"; http.uri; content:"/tienda1/publico/autenticar.jsp";`. Consequently, the endpoint mismatch prevented any alerts from firing.
3. **Absence of Blind Benign False Alarms:**
   - Because the registration groups contain zero benign requests ($N_{\text{benign}} = 0$), no empirical blind benign FPR is computed or claimed, in strict compliance with Step 6.11.1 rules.

