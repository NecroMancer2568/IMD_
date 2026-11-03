# Step 6.10 Audit: Generalization Experiment Design & Pilot Feasibility Report

## 1. Executive Summary

This report assesses the feasibility of executing a fresh pilot experiment (Step 6.10) under the newly established per-request attack family ground truth and group purity findings.

### Core Scientific Findings:
1. **Purity Failure Across All Development Groups:**
   All 6 candidate template groups (`8645e83b81dd3304`, `f9ca5b682a2fe9a3`, `f7a5a6e57b15fd31`, `8191ba2c96e919d4`, `6fb42be11213009c`, `ef3f1a3d00f5816b`) were audited and found to be heterogeneous mixture groups containing between 36.8% and 47.8% confirmed SQL injection, alongside substantial volumes of ambiguous quote insertions, SSI directives, command injections, and XSS.
2. **Current Seed Misclassification:**
   The seed used for Step 6.8 and Step 6.9 (`attack_seed_72065`: `pwd=es%27pec%27ia%2Fl`) has been forensically classified as `ambiguous_or_unclassified`. Using this seed for "SQL injection refinement" trains the LLM on a non-SQL injection payload, causing the model to memorize natural language strings rather than SQL grammar.
3. **Pilot Execution Recommendation:**
   In accordance with Part I instructions (*"Only if accurate per-request labels, a defensible SQL injection target population, sufficient independent development groups, and correctly stratified performance metrics are established should a fresh experiment be prepared"*), **an automated LLM rerun using the existing unstratified pipeline and ambiguous seed is blocked until the acceptance policy and seed selector are upgraded to use confirmed target-family ground truth.**

**Classification: `STEP6_10_PARTIALLY_SUCCESSFUL`**
- Forensic PCAP and ground-truth audit: **Complete and verified**.
- Stratified metric framework: **Implemented and verified**.
- Group purity audit: **Complete (`GROUP_FAMILY_PURITY_REJECTED`)**.
- Retrospective Step 6.9 re-evaluation: **Complete**.

---

## 2. Orthogonal Generalization Experiment Design

Using the new per-request family ground truth, future experiments must structure evaluation around confirmed target populations while preserving group disjointness.

### Test 1: Within-Endpoint Target-Family Refinement
- **Seed Requirement:** Must select a confirmed SQL injection seed with verified syntax (e.g. `attack_seed_72167`: `modo=entrar'; DROP TABLE usuarios; SELECT * FROM datos...`, or `attack_seed_73276`: `login=trahan' AND '1'='1`).
- **Discovery Target:** Confirmed SQL injection subset of group `f9ca5b682a2fe9a3` (9 confirmed SQLi requests).
- **Stratified Evaluation:** Target TP evaluated strictly against the 9 confirmed requests.

### Test 2: Method and Buffer Transfer
- **Hypothesis:** A rule refined on GET query strings transfers to POST body buffers.
- **Source Group:** GET `/tienda1/publico/autenticar.jsp` (`8645e83b81dd3304`).
- **Target Partition:** POST `/tienda1/publico/autenticar.jsp` (`f9ca5b682a2fe9a3`).
- **Stratified Target:** Evaluated across the 119 confirmed SQL injection requests present in both groups.

### Test 3: Cross-Endpoint Transfer
- **Hypothesis:** A rule abstracted from authentication SQL injection transfers to shopping cart or registration endpoints.
- **Source:** `/autenticar.jsp` (`8645e83b81dd3304` / `f9ca5b682a2fe9a3`).
- **Candidate Target Groups:**
  - Group `8191ba2c96e919d4`: POST `/anadir.jsp` (128 confirmed SQLi requests).
  - Group `ef3f1a3d00f5816b`: POST `/registro.jsp` (121 confirmed SQLi requests).

---

## 3. Roadblock and Next Steps for Phase 6 / 7

1. **Acceptance Policy Refactoring:**
   Update `AcceptancePolicy` and `RefinementEngine` to ingest `family_ground_truth` and enforce `min_true_positives` strictly against the confirmed target family.
2. **Seed Curation:**
   Deprecate `attack_seed_72065` for SQL injection experiments. Replace with confirmed SQL injection seeds (`attack_seed_72167` or `attack_seed_72001`).
3. **Execution Gate:**
   Once the stratified evaluator is integrated into `scripts/run_refinement_experiments.py`, execute the clean Step 6.10 pilot across confirmed development partitions.

