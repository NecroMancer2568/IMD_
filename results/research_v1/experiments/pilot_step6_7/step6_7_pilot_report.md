# Step 6.7 Controlled Pilot Report: Aligned-Seed Refinement and Candidate Convergence

## 1. Pilot Context & Configuration

- **Research Project**: IMDAI (MG-SARR: Mutation-Guided, Suricata-Aware and Regression-Safe Refinement)
- **Branch**: `phase4-5-counterexample-refinement`
- **Experiment Stage**: Step 6.7 Pilot
- **Aligned Attack Seed**: [`attack_seed_72065`](file:///d:/IMDAI/data/processed/research_v1/partitions/attack_seed.jsonl)
  - Target Path: `/tienda1/publico/autenticar.jsp`
  - Method: `GET`
  - Template Group: `8645e83b81dd3304`
  - Inferred Family: `sql_injection`
- **LLM Configuration**:
  - Model: `qwen2.5:3b`
  - Temperature: 0.1
  - Provider Endpoint: `http://localhost:11434/v1`
- **Suricata Configuration**:
  - Binary Version: Suricata 8.0.7
  - Configuration File: [`test_suricata_eve.yaml`](file:///d:/IMDAI/test_suricata_eve.yaml) (`HOME_NET: "[127.0.0.1]"`)
- **Acceptance Policy Constraints**:
  - `min_true_positives = 1`
  - `max_fpr = 0.05`
  - `max_regression_rate = 0.05`

---

## 2. Quantitative Summary Across Conditions E0–E5

| Condition | Description | Candidates Generated | Evaluated on Suricata | Gate 0 Lint Rejections | Gate 1 Syntax Rejections | Incumbent Accepted | Mean Recall | Mean FPR | Mean F1 |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **E0** | Zero-Shot Initial Generation | 1 | 1 | 0 | 0 | **No** | 0.0000 | 0.0333 | 0.0000 |
| **E1** | Baseline Empirical Feedback | 6 | 6 | 0 | 0 | **No** | 0.0000 | 0.0056 | 0.0000 |
| **E2** | Attack Counterexamples | 6 | 6 | 0 | 0 | **No** | 0.0000 | 0.0000 | 0.0000 |
| **E3** | Benign Counterexamples | 6 | 6 | 0 | 0 | **No** | 0.0000 | 0.0056 | 0.0000 |
| **E4** | Dual-Sided Counterexamples | 6 | 5 | 1 | 0 | **No** | 0.0000 | 0.0000 | 0.0000 |
| **E5** | Dual-Sided Regression-Safe | 6 | 6 | 0 | 0 | **No** | 0.0000 | 0.0056 | 0.0000 |
| **Total** | | **31** | **30** | **1** | **0** | **0** | **0.0000** | **0.0083** | **0.0000** |

---

## 3. Key Technical Achievements in Step 6.7

1. **Elimination of Suricata Syntax Failures (0% Syntax Rejection)**:
   - In Step 6.6, several candidate rules failed Suricata compilation due to illegal pipe alternation syntax (`content:"POST|GET";` or `content:"/path1|/path2";`).
   - In Step 6.7, canonical contract instructions explicitly forbade regex alternation and clarified that pipe `|` triggers hex interpretation in Suricata. As a result, 30 out of 30 evaluated rules compiled cleanly without a single syntax error.

2. **Automated Semantic Fingerprinting and No-Op Detection**:
   - Implemented `compute_rule_semantic_fingerprint()` which strips variable metadata (`sid`, `rev`, `msg`) and normalizes clauses.
   - Identified that small LLMs under aggregate feedback frequently increment `rev` without altering detection logic (up to 80% no-op mutations in E1/E5), while dual-sided counterexamples (E4) stimulated higher rate of actual structural mutations (60% valid predicate mutations).

3. **Strict Partition Accounting**:
   - Recorded `discovery_metrics` and `acceptance_metrics` distinctly across all candidates, verifying that empirical feedback derived from discovery traffic is not conflated with final acceptance decisions.

4. **Rigorous Non-Vacuous Acceptance Enforcement**:
   - Verified that the acceptance policy properly enforced the `min_true_positives >= 1` invariant, preventing 30 zero-detection candidates from becoming false incumbents.

---

## 4. Root Cause Analysis for Candidate Convergence

While the pipeline mechanics achieved high technical reliability, no condition established an accepted incumbent:

1. **Partition Endpoint Divergence**:
   - Discovery PCAP traffic contains 30 malicious requests all targeting `/tienda1/publico/autenticar.jsp` (matching the seed).
   - Acceptance PCAP traffic contains 30 malicious requests all targeting `/tienda1/publico/anadir.jsp`.
   - Because the LLM specialized rules around the endpoint of the seed (`/tienda1/publico/autenticar.jsp`), all evaluated candidates achieved 0 True Positives on the acceptance PCAP.
2. **Generalization Barrier**:
   - For an `autenticar.jsp` seed to achieve true positives on an `anadir.jsp` acceptance partition, the rule would have had to omit the URI endpoint entirely and match generic SQL injection tokens (e.g. `'` or `--`).
   - The LLM (`qwen2.5:3b`) consistently included the seed endpoint in candidate rules, preventing cross-endpoint generalization.

---

## 5. Artifacts and Reports

- Machine-Readable Comparative Results: [`pilot_comparison_report.json`](file:///d:/IMDAI/results/research_v1/experiments/pilot_step6_7/pilot_comparison_report.json)
- Candidate Convergence Diagnostics: [`step6_7_candidate_convergence_report.md`](file:///d:/IMDAI/results/research_v1/diagnostics/step6_7_candidate_convergence_report.md)
- Seed Alignment Diagnostics: [`step6_7_seed_alignment_report.md`](file:///d:/IMDAI/results/research_v1/diagnostics/step6_7_seed_alignment_report.md)

---

## 6. Final Status Classification

**`STEP6_7_PARTIALLY_SUCCESSFUL`**
*(Pipeline execution, syntax/lint gates, schema enhancements, and acceptance enforcement operated with 100% integrity; candidate convergence to an accepted incumbent was prevented by the cross-partition endpoint divergence).*

