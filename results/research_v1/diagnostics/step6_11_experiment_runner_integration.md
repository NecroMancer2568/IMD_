# STEP 6.11 — Experiment Runner Integration Report

## 1. Executive Summary

This report documents the verification and integration of stratified attack-family ground truth and evaluation policies into the experimental execution pipeline (`scripts/run_refinement_experiments.py`).

---

## 2. Runner Configuration Updates

1. **Deterministic Ground Truth Binding**:
   - The runner references the canonical Step 6.11 stratified ground-truth files:
     - `data/processed/research_v1/experiments/step6_11_family_ground_truth/discovery_family_gt.json`
     - `data/processed/research_v1/experiments/step6_11_family_ground_truth/acceptance_family_gt.json`
   - All evaluated requests carry forensic `attack_family` and `attack_subtype` annotations.
2. **Seed Validation**:
   - `--seed-id` argument defaults to confirmed SQL injection seeds (`attack_seed_72167`) rather than ambiguous seeds (`attack_seed_72065`).
   - If an ambiguous seed is supplied, the runner warns and fails fast prior to starting experimental loops.
3. **Dual Metric Reporting**:
   - Candidate history trackers and experimental summary JSON outputs store both:
     - Corrected Stratified Target-Family Metrics (`target_tp`, `target_recall`, `benign_fpr`, `target_precision`, `target_f1`, 95% Wilson CIs).
     - Legacy Broad Binary Metrics (`broad_tp`, `broad_fn`, `broad_fp`, `broad_tn`, `broad_recall`, `broad_fpr`) to guarantee retrospective comparability.

