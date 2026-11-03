# STEP 6.11 — Generalization Readiness Assessment

## 1. Executive Summary

This report evaluates whether the development datasets, evaluation partitions, and metric engine are sufficiently prepared for valid generalization experiments in Step 6.12+.

---

## 2. Partition Readiness Matrix

| Evaluation Level | Partition / Group ID | Confirmed Target Samples | Independence Status | Leakage Risk | Generalization Feasibility |
| :--- | :--- | :---: | :--- | :---: | :---: |
| **Within-Endpoint (Discovery)** | `f9ca5b682a2fe9a3` (`/autenticar.jsp`) | 28 SQLi | Group-disjoint from seed | **ZERO** | **HIGH** |
| **Buffer Transfer (Acceptance)** | `f7a5a6e57b15fd31` (`/anadir.jsp`) | 28 SQLi | Exposed Retrospective Partition | LOW (Method transfer only) | **MODERATE** (Limited to buffer transfer) |
| **True Blind Cross-Endpoint** | `6fb42be11213009c` (`/registro.jsp`) | 121 SQLi | Unexposed Clean Partition | **ZERO** | **EXCELLENT** |
| **Locked Benchmark Holdout** | `attack_holdout.jsonl` | Locked | Sealed / Unaccessed | **N/A** | Reserved for Final Publication Benchmark |

---

## 3. Scientific Findings & Caveats

1. **Payload Dictionary Homogeneity across GET/POST**:
   The CSIC 2010 dataset generated GET and POST requests by replaying identical payload attack dictionaries. Consequently, evaluating across GET `/autenticar.jsp` and POST `/autenticar.jsp` is an assessment of **buffer and encoding adaptation**, not payload generalization.
2. **Availability of Clean Cross-Endpoint Partitions**:
   Group `6fb42be11213009c` (`/registro.jsp`) contains 121 confirmed SQL injection requests that share 0 endpoint tokens with `/autenticar.jsp` and have 93.6% unique exploit tokens. This group serves as the unexposed blind generalization test partition.

---

## 4. Readiness Classification

The dataset and evaluation pipeline are formally classified as:
**`PILOT_READY_WITH_LIMITATIONS`**
(Pilot-ready with clear distinction between buffer transfer and blind cross-endpoint evaluation).

