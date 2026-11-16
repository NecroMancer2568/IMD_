# STEP 6.11.1 — Readiness Decision

## 1. Formal Decision

**DECISION**: **`STEP6_11_1_SUCCESSFUL`**
**AUTHORIZATION**: **APPROVED TO PROCEED TO STEP 6.12** (Subject to strict enforcement of the experimental protocol).

---

## 2. Review Checklist Against Success Criteria

| Evaluation Criterion | Requirement | Audit Finding | Status |
| :--- | :--- | :--- | :---: |
| **Criterion 1: Canonical Denominators** | Agree across reports and runtime calculations | Reconciled to exact 9 SQLi (discovery) and 16 SQLi (acceptance) | **SATISFIED** |
| **Criterion 2: SQLi Precision** | Accounts for confirmed non-target malicious alerts | Replaced benign-only precision with primary target precision | **SATISFIED** |
| **Criterion 3: Benign FPR Independence** | Strictly computed against benign population only | $FP_{\text{benign}} / (FP_{\text{benign}} + TN_{\text{benign}})$ strictly preserved | **SATISFIED** |
| **Criterion 4: Acceptance Safeguards** | Accounts for non-target false alerts | Implemented Gate 3b `min_target_precision` | **SATISFIED** |
| **Criterion 5: Seed/Discovery Overlap** | Payload overlap explicitly resolved | Verified exact token match between 72167 and 72168 | **SATISFIED** |
| **Criterion 6: Experimental Terminology** | Reconciled method transfer vs unseen generalization | Reconciled in protocol specification | **SATISFIED** |
| **Criterion 7: Blind Registration Validation** | Isolated until candidate freezing | Verified 0 occurrences in refinement prompts; protocol set | **SATISFIED** |
| **Criterion 8: Annotation Claims** | Properly qualified without over-claiming | Renamed to Dual-Pass Annotation Consistency | **SATISFIED** |
| **Criterion 9: Historical Results** | Historical records preserved and reproducible | Step 6.9 logs preserved; retrospective reconciled | **SATISFIED** |
| **Criterion 10: Test Suite Verification** | All relevant tests pass cleanly | 150/150 passed in 17.90s | **SATISFIED** |
| **Criterion 11: Locked Holdout Boundary** | Final locked holdouts remain untouched | `attack_holdout.jsonl` strictly untouched | **SATISFIED** |

---

## 3. Mandatory Governance for Step 6.12 Pilot Execution

When initiating Step 6.12:
1. **Seed Request**: Must use `attack_seed_72167` (GET `/autenticar.jsp`, stacked `DROP TABLE`).
2. **Discovery Evaluation**: Must report as **Within-Endpoint Method/Buffer Transfer** (GET query -> POST body).
3. **Acceptance Evaluation**:
   - `min_true_positives = 1` (non-vacuity smoke test).
   - `max_fpr = 0.05` (benign traffic).
   - `min_target_precision` applied to filter out rules that alert indiscriminately on XSS or SSI.
4. **Generalization Evaluation**:
   - Must freeze the terminal candidate rule prior to replaying blind traffic on `/registro.jsp` (groups `6fb42be11213009c` and `ef3f1a3d00f5816b`).
   - Must report buffer-specific recall separately for GET (`http.uri`) and POST (`http.request_body`).

