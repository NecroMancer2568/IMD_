# Step 6.11 Audit: Ground-Truth Integrity and Mapping Audit Report

## 1. Executive Summary

This report certifies the ground-truth integrity, record completeness, and mapping fidelity of the newly created Step 6.11 family ground truth datasets:
- `data/processed/research_v1/experiments/step6_11_family_ground_truth/discovery_family_gt.json`
- `data/processed/research_v1/experiments/step6_11_family_ground_truth/discovery_family_gt.jsonl`
- `data/processed/research_v1/experiments/step6_11_family_ground_truth/acceptance_family_gt.json`
- `data/processed/research_v1/experiments/step6_11_family_ground_truth/acceptance_family_gt.jsonl`

---

## 2. Integrity Verification Checks

| Check Item | Discovery Partition | Acceptance Partition | Status |
| :--- | :---: | :---: | :---: |
| **Total Replay Requests** | 60 | 60 | **PASS** |
| **Benign Requests Count** | 30 (`label: benign`) | 30 (`label: benign`) | **PASS** |
| **Malicious Requests Count** | 30 (`label: malicious`) | 30 (`label: malicious`) | **PASS** |
| **Confirmed SQLi Count** | 9 | 16 | **PASS** |
| **Ambiguous / Unclassified Count** | 12 | 3 | **PASS** |
| **SSI Directives Count** | 5 | 5 | **PASS** |
| **XSS Payloads Count** | 3 | 5 | **PASS** |
| **Other Malicious Count** | 1 | 1 | **PASS** |
| **Exact 5-Tuple PCAP Mapping** | 60/60 (100%) | 60/60 (100%) | **PASS** |
| **Preservation of Raw Bytes** | 100% | 100% | **PASS** |
| **Preservation of Original Binary Labels** | 100% | 100% | **PASS** |

---

## 3. Denominator Reconciliations

1. **Discovery Denominators:**
   $$\text{Total (60)} = \text{Benign (30)} + \text{Confirmed SQLi (9)} + \text{Ambiguous (12)} + \text{SSI (5)} + \text{XSS (3)} + \text{Other (1)}$$
   $$\text{Malicious Total (30)} = 9 + 12 + 5 + 3 + 1 = 30$$
2. **Acceptance Denominators:**
   $$\text{Total (60)} = \text{Benign (30)} + \text{Confirmed SQLi (16)} + \text{Ambiguous (3)} + \text{SSI (5)} + \text{XSS (5)} + \text{Other (1)}$$
   $$\text{Malicious Total (30)} = 16 + 3 + 5 + 5 + 1 = 30$$

Every single request reconciles perfectly. No orphaned, unindexed, or missing requests exist in either partition.

---

## 4. Phase 1 Gate Decision

**Phase 1 Gate: PASSED.**
Attack-family ground truth has been established, verified, and certified across all 120 replayed requests.
Step 6.11 execution proceeds to Phase 2 (Payload Fingerprinting and Experimental Partition Independence).

