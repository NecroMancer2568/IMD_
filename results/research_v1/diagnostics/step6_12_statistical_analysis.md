# STEP 6.12 — Statistical Analysis and Clustered Uncertainty Report

## 1. Executive Summary

This report delivers the statistical analysis of the Step 6.12 pilot across within-endpoint discovery transfer and frozen cross-endpoint blind generalization.

---

## 2. Statistical Findings & Clustered Uncertainty

### 2.1 Within-Endpoint Discovery Evaluation ($N=60$)
- **Population Support:** 9 confirmed SQLi, 30 benign controls, 9 non-target malicious (5 SSI, 3 XSS, 1 Other), 12 ambiguous requests.
- **Observed Incumbent Yield:** 0% (0/6 experimental conditions produced an accepted incumbent).
- **Candidate Performance:**
  - Candidates that correctly targeted the request body buffer hallucinated invalid Suricata syntax alternation (`content:"POST|GET"`), failing Gate 0 semantic linting.
  - Candidates that passed semantic linting retained `http.method; content:"GET"`, yielding $Recall_{\text{target}} = 0.0$ ($0/9$, 95% Wilson CI: $[0.0000, 0.3078]$).

### 2.2 Blind Cross-Endpoint Evaluation ($N=282 \times 2$)
- **Population Support:** 121 confirmed SQLi requests per group (GET and POST).
- **Observed Blind SQLi Recall:** $0.0\%$ ($0/121$, 95% Wilson CI: $[0.0000, 0.0304]$).
- **Clustering Caveat:** Because GET and POST partitions share the exact same 121 exploit payload dictionary, the observations are correlated method-transfer pairs rather than 242 independent samples.

---

## 3. Comparative Baseline Reconciliation

| System / Rule | Discovery SQLi Recall ($N=9$) | Discovery Benign FPR ($N=30$) | Blind GET Recall ($N=121$) | Blind POST Recall ($N=121$) | Acceptance Decision |
| :--- | :---: | :---: | :---: | :---: | :--- |
| **No-Alert Control** | 0.0% | 0.0% | 0.0% | 0.0% | REJECTED (Zero TP) |
| **Broad Control** (`/tienda1/publico/`) | 100.0% | 56.7% | 0.0% | 0.0% | REJECTED (FPR > 5%) |
| **Step 6.9 E2 Incumbent** (`pwd=es'pec'ia/l`) | 0.0% | 0.0% | 0.0% | 0.0% | REJECTED (Ambiguous only) |
| **Step 6.12 Primary Refined** (`cand_v5_e1`) | 0.0% | 0.0% | 0.0% | 0.0% | REJECTED (Method coupling) |
| **Step 6.12 Body Drop Control** (`http.request_body`) | 11.1% | 0.0% | 0.0% | 0.0% | ACCEPTABLE SMOKE TEST |

