# STEP 6.12 — Data Preflight and Cohort Freezing Report

## 1. Executive Summary

This report establishes Phase 1 of Step 6.12.
All datasets, seed records, discovery cohorts, and blind generalization cohorts have been audited, validated against canonical records, and permanently frozen in [`results/research_v1/experiments/pilot_step6_12/protocol/cohort_manifest.json`](file:///d:/IMDAI/results/research_v1/experiments/pilot_step6_12/protocol/cohort_manifest.json).

---

## 2. Dataset Cohorts & Roles

| Cohort Name | Group / ID | Endpoint | Method & Buffer | Total Reqs | Confirmed SQLi | Role | LLM Access |
| :--- | :--- | :--- | :--- | :---: | :---: | :--- | :---: |
| **Seed Request** | `attack_seed_72167` | `/autenticar.jsp` | GET (`http.uri`) | 1 | 1 | Mandatory Refinement Seed | **YES** |
| **Discovery Replay Cohort** | `f9ca5b682a2fe9a3` | `/autenticar.jsp` | POST (`http.request_body`) | 60 | **9** | Refinement Feedback & Incumbent Acceptance | **YES** (Target SQLi FNs & Benign FPs only) |
| **Broader Discovery Pool** | `f9ca5b682a2fe9a3` | `/autenticar.jsp` | POST (`http.request_body`) | 323 | 119 | Full Development Pool Reference | NO |
| **Retrospective Partition** | `f7a5a6e57b15fd31` | `/anadir.jsp` | GET (`http.uri`) | 60 | 16 | Historical Retrospective Baseline | NO |
| **Blind Registration GET** | `6fb42be11213009c` | `/registro.jsp` | GET (`http.uri`) | 282 | **121** | Primary Frozen Blind Evaluation | **NEVER** |
| **Blind Registration POST**| `ef3f1a3d00f5816b` | `/registro.jsp` | POST (`http.request_body`) | 282 | **121** | Paired Blind Method-Transfer Evaluation | **NEVER** |
| **Final Locked Holdouts** | Holdout partitions | Varied | Varied | Sealed | Sealed | Benchmark Publication Holdout | **NEVER** |

---

## 3. Reconciled Denominators and Cohort Scoping

1. **Discovery Cohort Clarification:**
   - The active discovery cohort used for LLM feedback and acceptance during refinement is the **60-request canonical discovery replay partition** (`discovery_family_gt.json`): 9 confirmed SQLi, 12 Ambiguous, 5 SSI, 3 XSS, 1 Other Malicious, and 30 Benign controls.
   - Denominators are strictly anchored to this 60-request population.
2. **Blind Registration Cohort Scope:**
   - Both registration groups contain 282 requests each (121 Confirmed SQLi, 67 Ambiguous, 52 SSI, 27 XSS, 15 Other Malicious).
   - Neither registration group contains benign requests ($N_{\text{benign}} = 0$).
   - **Crucial Reporting Rule:** Because no benign registration requests exist, no registration-specific benign FPR can or will be computed.

