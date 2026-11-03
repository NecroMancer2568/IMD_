# Step 6.10 Audit: Stratified Metrics Audit and Retrospective Candidate Re-evaluation

## 1. Executive Summary

In Step 6.9, candidates E2 Candidate v1 and E4 Candidate v6 were accepted as discovery incumbents on the basis of achieving 1 True Positive on discovery data (`attack_feedback_72066`).

Using the newly established Step 6.10 per-request attack family ground truth, we conducted a rigorous retrospective evaluation of all Step 6.9 candidates.

### Key Retrospective Findings:
1. **The Detected Request (`attack_feedback_72066`) is NOT Confirmed SQL Injection:**
   - Payload: `pwd=es%27pec%27ia%2Fl` (unstructured quote insertion into the Spanish word *especial*).
   - Classified under Step 6.10 as `ambiguous_or_unclassified`.
   - It contains zero SQL keywords, zero comment syntax, and zero Boolean tautology logic.
2. **True Target-Family Performance of Accepted Rules is Zero:**
   - **E2 Candidate v1:**
     - Target SQL Injection TP = 0 (out of 9 confirmed SQLi requests in discovery).
     - Target SQL Injection FN = 9.
     - **SQL Injection Recall = 0.00%**.
     - **SQL Injection F1 = 0.00%**.
   - **E4 Candidate v6:**
     - Target SQL Injection TP = 0 (out of 9 confirmed SQLi requests in discovery).
     - Target SQL Injection FN = 9.
     - **SQL Injection Recall = 0.00%**.
     - **SQL Injection F1 = 0.00%**.
3. **Identity of Detections:**
   - Both E2 v1 and E4 v6 alerted on the exact same request: `attack_feedback_72066`.
   - Neither rule learned any generalizable SQL injection property. Both rules merely memorized the exact characters `pwd=es%27pec%27ia%2Fl` present in request 72066.

---

## 2. Comparative Retrospective Metrics Table

Below is the stratified audit comparing the original binary metrics with the newly calculated target-family and non-target metrics on the Discovery partition (`f9ca5b682a2fe9a3`):

| Condition & Candidate | Rule Summary | Original Binary Metrics (30 Malicious Denominator) | Stratified Target-Family Metrics (9 Confirmed SQLi Denominator) | Non-Target Malicious Alerts | Stratified Evaluation Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **E0 Candidate v1** | `GET /autenticar.jsp` | TP=0, FP=1, Recall=0.000, F1=0.000 | Target TP=0, FN=9, Benign FP=1, **Recall=0.000, F1=0.000** | Ambiguous: 0, XSS: 0, SSI: 0 | Rejected on discovery |
| **E1 Candidate v1** | `GET /autenticar.jsp` | TP=0, FP=1, Recall=0.000, F1=0.000 | Target TP=0, FN=9, Benign FP=1, **Recall=0.000, F1=0.000** | Ambiguous: 0, XSS: 0, SSI: 0 | Rejected on discovery |
| **E2 Candidate v1** | `content:"pwd=es%27pec%27ia%2Fl"` | TP=1, FP=0, Recall=0.033, F1=0.065 | Target TP=0, FN=9, Benign FP=0, **Recall=0.000, F1=0.000** | Ambiguous: 1 (Req 72066), XSS: 0, SSI: 0 | **Vacuous Incumbent** (0 SQLi TP) |
| **E3 Candidate v1** | `GET /autenticar.jsp` | TP=0, FP=1, Recall=0.000, F1=0.000 | Target TP=0, FN=9, Benign FP=1, **Recall=0.000, F1=0.000** | Ambiguous: 0, XSS: 0, SSI: 0 | Rejected on discovery |
| **E4 Candidate v6** | Full body string with `pwd=es%27pec%27ia%2Fl` | TP=1, FP=0, Recall=0.033, F1=0.065 | Target TP=0, FN=9, Benign FP=0, **Recall=0.000, F1=0.000** | Ambiguous: 1 (Req 72066), XSS: 0, SSI: 0 | **Vacuous Incumbent** (0 SQLi TP) |
| **E5 Candidate v1** | `content:"pwd=es%27pec%27ia%2FL"` | TP=0, FP=0, Recall=0.000, F1=0.000 | Target TP=0, FN=9, Benign FP=0, **Recall=0.000, F1=0.000** | Ambiguous: 0, XSS: 0, SSI: 0 | Rejected on discovery |

---

## 3. Generalization-Validation Retrospective Audit

On the held-out generalization validation partition (`f7a5a6e57b15fd31`):
- **Confirmed SQL Injection Requests:** 16
- **XSS Requests:** 5
- **SSI Requests:** 5
- **Ambiguous Requests:** 3
- **Other Malicious:** 1
- **Benign Requests:** 30

### E2 Candidate v1 & E4 Candidate v6 Performance:
- Target SQL Injection TP: 0 / 16.
- Target SQL Injection FN: 16 / 16.
- Non-Target Alerts: 0.
- Benign FP: 0 / 30.
- **Stratified Target Recall:** **0.00%**.
- **Broad Binary Recall:** **0.00%**.

### Forensic Conclusion:
The 0% generalization recall reported in Step 6.9 was not merely due to cross-endpoint differences (`/autenticar.jsp` vs `/anadir.jsp`). The candidates failed because they had never learned a valid SQL injection pattern in the first place—they had merely overfitted to an ambiguous Spanish natural language token in discovery request `attack_feedback_72066`.

