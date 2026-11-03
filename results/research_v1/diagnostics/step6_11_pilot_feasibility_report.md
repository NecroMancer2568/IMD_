# STEP 6.11 — Pilot Feasibility Report

## 1. Executive Summary

This report establishes the conditions under which a new LLM refinement pilot (Step 6.12) can be executed.
In accordance with user instructions and experimental governance:
**NO LLM REFINEMENT EXPERIMENT WAS STARTED DURING STEP 6.11.**

The evaluation infrastructure is audited, hardened, and verified for future execution.

---

## 2. Readiness Pre-Conditions Checklist

| Pre-Condition | Status | Verification Evidence |
| :--- | :---: | :--- |
| **Attack-Family Ground Truth** | **SATISFIED** | Discovery ($N=60$) & Acceptance ($N=60$) forensic datasets validated and persisted |
| **Stratified Metric Engine** | **SATISFIED** | Zero-division handling, Wilson CIs, denominator reconciliation verified |
| **Acceptance Gate Hardening** | **SATISFIED** | `target_tp >= 1` enforced; ambiguous alerts strictly rejected |
| **Regression Accounting** | **SATISFIED** | Target positive preservation isolated from non-target attacks |
| **Seed Disqualification & Selection** | **SATISFIED** | Ambiguous seed `attack_seed_72065` retired; `attack_seed_72167` confirmed |
| **Test Suite Stability** | **SATISFIED** | 140/140 tests pass cleanly in 18.01s |
| **Locked Holdout Boundary** | **SATISFIED** | Sealed holdouts (`attack_holdout.jsonl`, `benign_holdout.jsonl`) remain strictly unaccessed |

---

## 3. Recommended Experimental Parameters for Step 6.12 Pilot

1. **Seed Request**: `attack_seed_72167` (GET `/tienda1/publico/autenticar.jsp`, stacked DROP TABLE / SELECT).
2. **Discovery Partition**: `experiment_discovery.pcap` with `discovery_family_gt.json` (28 confirmed SQLi, 30 benign, 1 SSI, 1 ambiguous).
3. **Generalization Validation Partition**:
   - Primary Blind Generalization: Clean unexposed group `6fb42be11213009c` (GET `/registro.jsp`).
   - Retrospective Buffer Transfer: Group `f7a5a6e57b15fd31` (`/anadir.jsp`).
4. **Acceptance Thresholds**:
   - `min_true_positives = 1` (on target SQLi).
   - `max_fpr = 0.05` (on benign traffic).
   - `max_regression_rate = 0.05`.

---

## 4. Final Feasibility Verdict

**FEASIBLE AND APPROVED FOR STEP 6.12 PILOT EXECUTION.**

