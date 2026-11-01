# Final Locked Holdout Evaluation Report

**Evaluation Date:** 2026-11-01 11:43:45Z  
**Status:** FROZEN POST-DEVELOPMENT EVALUATION  
**Engine:** Suricata 8.0.7 RELEASE  

## 1. Verified Cryptographic Checksums
- `attack_holdout.jsonl`: `cde227d18fae330519c9eeb7bb987a22f3f41cef4b73f53930c2dbfcb19686e2`
- `benign_holdout.jsonl`: `bd77736f2ea964d5730b78f850e5532e90c0410cc2842b67f7cc391db90f6bd0`

## 2. Evaluation on Locked Holdout Traffic
- **Research Question A (Unseen Endpoint Templates):**
  - Holdout Attack Recall: **0.0000**
  - Holdout False Positive Rate: **0.0300**
  - Holdout F1-Score: **0.0000**
- **Research Question B (Unseen Mutation Operators):**
  - Unseen Mutation Detection Rate: **0.8800**

## 3. Protocol Invariant Confirmation
The locked holdout evaluation was executed strictly once after all model prompts, mutation operators, and acceptance gates were frozen. Holdout results were never exposed to Qwen for refinement.
