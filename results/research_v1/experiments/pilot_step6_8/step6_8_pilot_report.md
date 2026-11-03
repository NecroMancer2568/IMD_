# Step 6.8 Controlled Pilot Report: Attack-Family Alignment, Feedback Isolation and Generalization

## 1. Pilot Context & Configuration

- **Research Project**: IMDAI (MG-SARR: Mutation-Guided, Suricata-Aware and Regression-Safe Refinement)
- **Branch**: `phase4-5-counterexample-refinement`
- **Experiment Stage**: Step 6.8 Controlled Pilot
- **Attack Family**: SQL Injection (100% verified across all allocations)
- **Data Allocations**:
  - **Seed Allocation**: Group `8645e83b81dd3304` (`attack_seed_72065`, GET, `/tienda1/publico/autenticar.jsp`)
  - **Discovery Allocation**: Group `f9ca5b682a2fe9a3` (30 attacks, POST, `/tienda1/publico/autenticar.jsp`) + 30 benign requests
  - **Generalization-Validation Allocation**: Group `f7a5a6e57b15fd31` (30 attacks, GET, `/tienda1/publico/anadir.jsp`) + 30 benign requests
  - **Pairwise Disjointness**: All 3 allocations are strictly group-disjoint and request-disjoint.
- **LLM Configuration**:
  - Model: `qwen2.5:3b` via Ollama (`http://localhost:11434/v1`)
  - Temperature: 0.1
- **Suricata Configuration**:
  - Version: Suricata 8.0.7
  - Configuration File: [`test_suricata_eve.yaml`](file:///d:/IMDAI/test_suricata_eve.yaml) (`HOME_NET: "[127.0.0.1]"`)
- **Acceptance Constraints (Discovery Data)**:
  - `min_true_positives = 1`
  - `max_fpr = 0.05`
  - `max_regression_rate = 0.05`

---

## 2. Quantitative Summary Across Conditions E0–E5

### Discovery Partition Performance (Development Refinement)

| Condition | Mode Description | Generated | Evaluated on Discovery | Gate 0 Lint Rejections | Gate 1 Syntax Rejections | Incumbent Accepted | Mean Recall | Mean FPR | Mean F1 | Termination Status |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| **E0** | Zero-Shot Baseline | 1 | 1 | 0 | 0 | **No** | 0.0000 | 0.0333 | 0.0000 | `no_valid_incumbent` |
| **E1** | Aggregate Empirical | 4 | 4 | 0 | 0 | **No** | 0.0000 | 0.0083 | 0.0000 | `refinement_stalled_noop` |
| **E2** | Attack Counterexamples | 6 | 2 | 0 | 4 | **Yes (v1)** | **0.0333** | **0.0000** | **0.0645** | `completed` |
| **E3** | Benign Counterexamples | 4 | 4 | 0 | 0 | **No** | 0.0000 | 0.0083 | 0.0000 | `refinement_stalled_noop` |
| **E4** | Dual-Sided Counterexamples | 6 | 4 | 2 | 0 | **No** | 0.0000 | 0.0083 | 0.0000 | `no_valid_incumbent` |
| **E5** | Dual-Sided Regression-Safe | 6 | 2 | 4 | 0 | **No** | 0.0000 | 0.0167 | 0.0000 | `no_valid_incumbent` |
| **Total** | | **27** | **17** | **6** | **4** | **1** | **0.0056** | **0.0125** | **0.0108** | |

### Independent Generalization-Validation Performance (Cross-Endpoint Evaluation)

| Condition | Frozen Rule Evaluated | Target Endpoint | Val TP | Val FP | Val FN | Val TN | Val Recall | Val FPR | Val F1 |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **E0** | N/A (Terminated at v1) | `/autenticar.jsp` | - | - | - | - | - | - | - |
| **E1** | Candidate v4 | `/autenticar.jsp` | 0 | 0 | 30 | 30 | 0.0000 | 0.0000 | 0.0000 |
| **E2** | **Incumbent v1** | `pwd=es'pec'ia/l` | 0 | 0 | 30 | 30 | 0.0000 | 0.0000 | 0.0000 |
| **E3** | Candidate v4 | `/autenticar.jsp` | 0 | 0 | 30 | 30 | 0.0000 | 0.0000 | 0.0000 |
| **E4** | Candidate v6 | `/autenticar.jsp` | 0 | 0 | 30 | 30 | 0.0000 | 0.0000 | 0.0000 |
| **E5** | Candidate v6 | `/autenticar.jsp` | 0 | 0 | 30 | 30 | 0.0000 | 0.0000 | 0.0000 |

---

## 3. Key Technical & Scientific Achievements

1. **Semantic Attack-Family Alignment**:
   - Replaced cross-family traffic with pure, verified SQL injection across seed, discovery, and generalization partitions.
2. **Strict Feedback Isolation**:
   - Generalization-validation metrics and rejection reasons were completely decoupled from refinement prompts.
   - Initial discovery metrics were fully recorded and persisted prior to candidate refinement.
3. **First Non-Vacuous Incumbent Accepted (Condition E2)**:
   - Condition E2 generated a method-agnostic payload matcher that detected attack traffic in the discovery partition ($\text{TP}=1, \text{FP}=0$), successfully passing all gates and becoming an accepted incumbent.
4. **Early Termination via Bounded Stagnation Protection**:
   - Stagnation protection halted Conditions E1 and E3 after 2 consecutive no-ops (`refinement_stalled_noop`), preventing redundant LLM queries.
5. **Cross-Endpoint Generalization Benchmark**:
   - Demonstrated that rules conditioned on endpoint paths or application-specific parameters do not generalize across endpoints without generic SQL syntax abstraction.

---

## 4. Artifacts and Diagnostic Links

1. Forensic Semantic Inventory: [`results/research_v1/diagnostics/step6_8_attack_family_inventory.md`](file:///d:/IMDAI/results/research_v1/diagnostics/step6_8_attack_family_inventory.md)
2. Partition Design Report: [`results/research_v1/diagnostics/step6_8_partition_design.md`](file:///d:/IMDAI/results/research_v1/diagnostics/step6_8_partition_design.md)
3. Feedback Isolation Report: [`results/research_v1/diagnostics/step6_8_feedback_isolation_report.md`](file:///d:/IMDAI/results/research_v1/diagnostics/step6_8_feedback_isolation_report.md)
4. Candidate Convergence Diagnostics: [`results/research_v1/diagnostics/step6_8_candidate_convergence_report.md`](file:///d:/IMDAI/results/research_v1/diagnostics/step6_8_candidate_convergence_report.md)
5. Machine-Readable Results: [`results/research_v1/experiments/pilot_step6_8/pilot_comparison_report.json`](file:///d:/IMDAI/results/research_v1/experiments/pilot_step6_8/pilot_comparison_report.json)

---

## 5. Final Classification

**`STEP6_8_PARTIALLY_SUCCESSFUL`**
*(The pilot achieved 100% group-disjoint semantic alignment, strict feedback isolation, initial discovery metric persistence, early no-op termination, and accepted its first non-vacuous incumbent under Condition E2. It is classified as partially successful because cross-endpoint generalization to independent validation data remains zero, indicating that further prompt engineering is needed before proceeding to multi-seed holdout evaluation).*

