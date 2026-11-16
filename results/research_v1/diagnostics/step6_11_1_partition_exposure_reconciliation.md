# STEP 6.11.1 — Partition Exposure & Independence Reconciliation Report

## 1. Executive Summary

This report establishes the exposure status and independence boundaries of all partitions across the MG-SARR research environment.

---

## 2. Partition Exposure Accounting

### 2.1 Exposed Partitions (Retrospective Use Only)
- **Group `f7a5a6e57b15fd31` (GET `/anadir.jsp`):**
  - **Exposure History:** Replayed in Step 6.8 and Step 6.9 as `experiment_acceptance.pcap`.
  - **Status:** **Exposed Retrospective Partition**.
  - **Permissible Use:** May only be used to retrospectively benchmark historical candidates (such as checking whether Step 6.9 rules detect attacks on this endpoint).
  - **Forbidden Use:** Cannot be claimed as a blind generalization test in future experiments.

### 2.2 Unexposed Clean Partitions (Blind Generalization)
- **Group `6fb42be11213009c` (GET `/registro.jsp`) & `ef3f1a3d00f5816b` (POST `/registro.jsp`):**
  - **Exposure History:** Verified zero occurrences across all prompt history files (`prompt_v*.txt`), counterexample diagnostics, and refinement runs.
  - **Payload Novelty:** 93.6% novel exploit tokens never seen in `/autenticar.jsp` or `/anadir.jsp`.
  - **Status:** **Unexposed Clean Partitions**.
  - **Permissible Use:** Primary and paired blind evaluation after candidate rules are frozen.

### 2.3 Locked Holdout Partitions (Final Sealed Benchmark)
- `attack_holdout.jsonl` & `benign_holdout.jsonl`:
  - **Status:** **Permanently Locked Final Holdout**.
  - **Integrity:** Strictly untouched and unaccessed across all steps.

