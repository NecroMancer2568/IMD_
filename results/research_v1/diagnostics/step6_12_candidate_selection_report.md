# STEP 6.12 — Candidate Selection and Freezing Report

## 1. Executive Summary

This report formalizes Phase 4 of Step 6.12.
In accordance with strict experimental governance, candidates undergoing blind cross-endpoint evaluation must be selected and frozen **prior to accessing any blind registration traffic**.

The formal selection manifest and SHA-256 checksums are preserved in [`results/research_v1/diagnostics/step6_12_candidate_freeze_manifest.json`](file:///d:/IMDAI/results/research_v1/diagnostics/step6_12_candidate_freeze_manifest.json).

---

## 2. Selection Rationale & Incumbent Accounting

1. **Incumbent Promotion Outcome:**
   - As established in Phase 3, zero experimental conditions produced an accepted incumbent under the strict Step 6.11.1 acceptance policy.
   - Candidates either failed discovery detection on POST traffic or failed Gate 0 semantic linting due to invalid alternation (`content:"POST|GET"`).
   - In accordance with research integrity: **We do not manufacture or invent an incumbent.**
2. **Terminal Research Candidates Selected for Blind Generalization:**
   - **Primary Candidate (`cand_v5_e1`):** Terminal refined candidate from E1 (`alert http ... content:"GET"; http.uri; content:"/tienda1/publico/autenticar.jsp"; content:"modo=entrar%27"; content:"%3B+DROP+TABLE+usuarios%3B+SELECT+*+FROM+datos+WHERE+nombre+LIKE+%27%25"; ...`). Tested to verify whether multi-token URI matching generalizes to the unseen registration endpoint.
   - **Secondary Candidate (`cand_v5_e3`):** Terminal candidate from E3 decomposed into granular SQL keywords (`DROP`, `TABLE`, `usuarios`, `SELECT`).
   - **Baseline Zero-Shot Candidate (`cand_v2_e0`):** Zero-shot path-matching rule (`content:"/tienda1/publico/autenticar.jsp"`).

---

## 3. Candidate Checksum Table

| Candidate ID | Condition | Status | Rule SHA-256 Checksum |
| :--- | :--- | :--- | :--- |
| **`cand_v5_e1`** (Primary) | E1 | `unaccepted_research_candidate` | `9db090543666b377b0b6d27ecf5cb23fcb59367d32c1c69c6d36ef55fa4fb296` |
| **`cand_v5_e3`** (Secondary) | E3 | `unaccepted_research_candidate` | `753177893a79f0f97063d81b16c802f0dd9bb9d6a36f56a5c25a74e5ce3ca8f1` |
| **`cand_v2_e0`** (Zero-Shot) | E0 | `unaccepted_research_candidate` | `54d5b2cf5e64e5c464ba9f835cb4df816b39cefc7928d3ef7956893699479b4a` |

All candidates are permanently frozen. Proceeding to Phase 5 blind evaluation.

