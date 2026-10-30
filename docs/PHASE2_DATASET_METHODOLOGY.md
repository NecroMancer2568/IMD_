# Phase 2 — Research Dataset Methodology & Splitting Protocol

## 1. Overview and Problem Statement

The experimental objective of this research project (*Mutation-Guided, Suricata-Aware and Regression-Safe Refinement of LLM-Generated IDS Rules*) is to assess whether LLM-generated intrusion detection rules generalize beyond their training examples, resist evasion mutations, and avoid false-positive regressions.

Evaluating such generalization requires a rigorous dataset partitioning methodology. In web application traffic datasets such as **CSIC-2010**, requests are generated against simulated web applications (e.g., an e-commerce shopping cart, payment gateway, user registration). Consequently, hundreds of requests target identical URL paths and parameter structures, varying only in dynamically injected values or session cookies.

If an evaluation pipeline performs **naive random request-level splitting**, requests with identical endpoint templates and identical attack payloads will appear in both the training/seed set and the evaluation set. Under such contamination, high detection performance reflects memorization of specific URL structures or repetitive parameter strings rather than true rule generalization.

Phase 2 replaces naive partitioning with a **group-wise template clustering protocol**, verifies partition isolation with automated cross-partition leakage audits, and defines an explicit schema for provenance tracking.

---

## 2. Source Dataset Verification (CSIC-2010)

The source dataset is the CSIC-2010 HTTP dataset, stored in `data/csic2010/`. The raw source files were independently audited and hashed to establish ground truth:

| Source File | Exact Byte Size | Line/Record Count | Verified SHA-256 Checksum | Native Category |
|---|---:|---:|---|---|
| `normalTrafficTraining.txt` | 20,640,988 | 36,000 | `d3344377d4721b03b906ca232ab44bfd81b9c1356f967ec9d348532ec420f000` | Benign |
| `normalTrafficTest.txt` | 20,599,204 | 36,000 | `f4526669566789be7fd99f79e1bc2989ab39e74ab7ed5d667621fe23dce4ea6f` | Benign |
| `anomalousTrafficTest.txt` | 16,090,299 | 25,065 | `ec77d784966896330869c5b596ede6a716101c14b5f139144915bb10822a03e1` | Malicious (Anomalous) |
| **Total** | **57,330,491** | **97,065** | — | — |

### Key Dataset Realities & Constraints
1. **No Malicious Training Split:** CSIC-2010 provides only `normalTrafficTraining.txt` (benign training) and two test files (`normalTrafficTest.txt` and `anomalousTrafficTest.txt`). There is *no official attack training split*. Any division of the 25,065 anomalous requests into seed, feedback, and holdout sets is a **derived research partition**, not an official CSIC split.
2. **Asymmetric Class Balance:** Benign traffic comprises 72,000 total requests (74.17%), while anomalous traffic comprises 25,065 requests (25.83%).
3. **Repeated Templates:** Attacks are injected into a limited set of application routes (`/tienda1/`, etc.), producing substantial structural repetition.

---

## 3. Group-Wise Template Clustering Protocol

To prevent structural template leakage across partitions, requests are clustered into deterministic equivalence classes (**groups**) prior to splitting.

### 3.1 Template Extraction Algorithm (`grouping.py`)
For each request:
1. **Method & Path Extraction:** The HTTP method (`GET`, `POST`, `PUT`, `DELETE`) and path are extracted.
2. **Path Normalization:** Dynamic numeric path segments (e.g., `/items/12345/view`) are replaced with `{id}` tokens, while maintaining endpoint identity.
3. **Parameter Structure Invariance:**
   - URL query parameters (`?user=admin&pass=123`) are parsed. Parameter keys are extracted and sorted alphabetically (`["pass", "user"]`), discarding parameter values.
   - For `POST` requests with `Content-Type: application/x-www-form-urlencoded`, the body parameters are similarly parsed, extracted, and sorted.
4. **Group Signature Computation:** A canonical group signature string is formed:
   $$\text{Signature} = \text{Method} \parallel \text{NormPath} \parallel \text{SortedQueryKeys} \parallel \text{SortedBodyKeys}$$
5. **Deterministic Group ID:** A SHA-256 hash of the signature string is computed:
   $$\text{group\_id} = \text{SHA256}(\text{Signature})[:16]$$

### 3.2 Grouping Results
Applying this clustering to the 25,065 anomalous requests produces:
- **Total Unique Anomalous Groups:** 1,362
- **Minimum Group Size:** 1 request
- **Maximum Group Size:** 3,842 requests (e.g., primary shopping cart index search)
- **Average Group Size:** 18.4 requests per group

All requests within a given `group_id` share the exact same endpoint and parameter schema.

---

## 4. Attack Family Inference Heuristics

CSIC-2010 provides binary labels (`Normal` vs. `Anomalous`) without fine-grained attack taxonomy labels. To facilitate stratified sampling and category-aware error analysis, a rule-based heuristic classifier was implemented in `grouping.py`.

### 4.1 Heuristic Classifier Rules
- **SQL Injection (`sql_injection`):** Matches case-insensitive SQL keywords, comments, and tautologies:
  `select`, `union`, `insert`, `update`, `delete`, `drop`, `exec`, `waitfor delay`, `or 1=1`, `' or '`, `--`, `/*`, `char\(`, `benchmark\(`.
- **Cross-Site Scripting (`xss`):** Matches script tags and event handlers:
  `<script`, `javascript:`, `onerror=`, `onload=`, `alert\(`, `document\.cookie`, `<img src=`.
- **Path Traversal (`path_traversal`):** Matches directory traversal patterns:
  `\.\./`, `\.\.\\`, `%2e%2e%2f`, `%2e%2e/`, `boot\.ini`, `/etc/passwd`.
- **Command Injection (`command_injection`):** Matches shell execution characters:
  `;\s*cat\s`, `\|\s*cat\s`, `;\s*id\s`, `\|\s*id\s`, `;\s*ls`, `\$\(`, `\bcmd\.exe\b`, `\b/bin/sh\b`.
- **Other Anomalous (`other_anomalous`):** Assigned when an anomalous request exhibits non-standard headers, parameter length overflows, or atypical characters that do not match the above signatures.

### 4.2 Explicit Limitations of Heuristic Classification
> [!WARNING]
> The heuristic attack family labels are **diagnostic approximations**, not verified ground truth. In CSIC-2010:
> - 20,781 of 25,065 anomalous requests (82.9%) fall under `other_anomalous`.
> - 4,088 requests are classified as `sql_injection` (16.3%).
> - 196 requests are classified as `xss` (0.8%).
>
> These labels are used solely for stratified partition balancing and diagnostic failure breakdown. They must **never** be cited as formal classification benchmarks.

---

## 5. Research Splitting Protocol (60/20/20 Group Split)

The 1,362 anomalous groups and 72,000 benign requests were partitioned using a fixed random seed (`seed = 42`) into distinct research partitions.

### 5.1 Anomalous Group Stratification
The 1,362 anomalous groups were sorted deterministically by their primary inferred attack family and hash, then partitioned 60% / 20% / 20%:
1. **Attack Seed Split (60% groups):**
   - **Groups:** 818
   - **Requests:** 14,388
   - **Role:** Source traffic for extracting attack features, RAG retrieval context, and baseline rule generation prompt construction.
2. **Attack Feedback Split (20% groups):**
   - **Groups:** 273
   - **Requests:** 6,473
   - **Role:** Empirical validation split for the closed-loop refinement agent. Detection failures on this split provide the empirical evidence (counterexamples) for iterative refinement.
3. **Attack Locked Holdout Split (20% groups):**
   - **Groups:** 271
   - **Requests:** 4,204
   - **Role:** Strictly held-out test split for final evaluation (Research Question A: generalization to unseen endpoint templates). **Never exposed to LLM prompts, retrieval indices, or refinement loops.**

### 5.2 Benign Split Separation
Benign traffic preserves the official CSIC source division:
1. **Benign Development (`benign_dev`):**
   - **Source:** `normalTrafficTraining.txt`
   - **Requests:** 36,000
   - **Role:** Negative examples for training validation and regression monitoring during closed-loop refinement.
2. **Benign Locked Holdout (`benign_holdout`):**
   - **Source:** `normalTrafficTest.txt`
   - **Requests:** 36,000
   - **Role:** Held-out benign evaluation traffic for measuring true false-positive rates on unseen production-like traffic.

### 5.3 Family Breakdown Across Partitions

| Partition | Total Requests | SQL Injection | XSS | Path Traversal | Other Anomalous | Benign |
|---|---:|---:|---:|---:|---:|---:|
| `attack_seed` | 14,388 | 2,497 | 117 | 0 | 11,774 | 0 |
| `attack_feedback` | 6,473 | 883 | 40 | 0 | 5,550 | 0 |
| `attack_holdout` | 4,204 | 708 | 39 | 0 | 3,457 | 0 |
| `benign_dev` | 36,000 | 0 | 0 | 0 | 0 | 36,000 |
| `benign_holdout` | 36,000 | 0 | 0 | 0 | 0 | 36,000 |
| **Total** | **97,065** | **4,088** | **196** | **0** | **20,781** | **72,000** |

---

## 6. Data Integrity and Cross-Partition Leakage Audit

A comprehensive automated audit was implemented in `leakage_audit.py` and executed via `scripts/audit_research_dataset.py`.

### 6.1 Audit Verification Criteria
1. **Strict ID Disjointness:** No `request_id` may appear in more than one partition:
   $$\mathcal{S}_{\text{seed}} \cap \mathcal{S}_{\text{feedback}} = \emptyset, \quad \mathcal{S}_{\text{seed}} \cap \mathcal{S}_{\text{holdout}} = \emptyset, \quad \mathcal{S}_{\text{feedback}} \cap \mathcal{S}_{\text{holdout}} = \emptyset$$
   *Result:* **PASSED** (0 overlapping IDs across all partitions).
2. **Strict Group Disjointness:** No `group_id` may span across multiple attack partitions:
   $$\mathcal{G}_{\text{seed}} \cap \mathcal{G}_{\text{feedback}} = \emptyset, \quad \mathcal{G}_{\text{seed}} \cap \mathcal{G}_{\text{holdout}} = \emptyset, \quad \mathcal{G}_{\text{feedback}} \cap \mathcal{G}_{\text{holdout}} = \emptyset$$
   *Result:* **PASSED** (0 overlapping groups; 818 + 273 + 271 = 1,362 total distinct groups).
3. **Cross-Partition Payload Leakage Audit:**
   - Sampled 500 requests per partition to compute cross-partition Jaccard token similarity on parameter payloads.
   - Exact payload matches across distinct endpoints: 0.
   - High similarity (>0.85 Jaccard) across distinct endpoints: 0.
   - *Result:* **PASSED**.

### 6.2 Audit Finding on Generalization (Question A vs. Question B)
The audit established an essential scientific insight: while template grouping guarantees disjointness of endpoints, standard attack payloads (e.g. `' OR '1'='1`) are inherently generic. Therefore, evaluating generalization on template-holdout traffic (Research Question A) tests whether rules overfit to *URL structure*. Testing whether rules generalize to *novel attack encodings or variations* requires evaluating on unseen **mutation operator families** (Research Question B), as implemented in Phase 3.

---

## 7. Partition Artifacts and Cryptographic Checksums

All partition manifests and audit reports are stored under `data/processed/research_v1/`:

| Partition File | Record Count | File Size (Bytes) | SHA-256 Checksum |
|---|---:|---:|---|
| `partitions/attack_seed.jsonl` | 14,388 | 27,235,394 | `f574de4d94dfe9dbdc22e600a32bd82e4bf475ef15a6ac29909859abbf128a76` |
| `partitions/attack_feedback.jsonl` | 6,473 | 11,591,434 | `126a3120d1418430dbac43c2c565e9c6a8656611f9f6f555ee0be24a59774693` |
| `partitions/attack_holdout.jsonl` | 4,204 | 8,043,888 | `cde227d18fae330519c9eeb7bb987a22f3f41cef4b73f53930c2dbfcb19686e2` |
| `partitions/benign_dev.jsonl` | 36,000 | 60,683,250 | `299a37840ff263279b0bbb7b1f3a9cf6c7001ab078b507cd2eb6411be6c8113d` |
| `partitions/benign_holdout.jsonl` | 36,000 | 60,783,010 | `bd77736f2ea964d5730b78f850e5532e90c0410cc2842b67f7cc391db90f6bd0` |

---

## 8. Record Schema Definition

Each record in `partitions/*.jsonl` adheres to the following JSON schema:

```json
{
  "request_id": "csic_anom_000001",
  "source_file": "anomalousTrafficTest.txt",
  "source_index": 1,
  "method": "POST",
  "uri": "/tienda1/miembros/editar.jsp?modo=1",
  "headers": {
    "User-Agent": "Mozilla/5.0",
    "Content-Type": "application/x-www-form-urlencoded",
    "Content-Length": "45"
  },
  "body": "nombre=admin&cargo=%27+OR+1%3D1--",
  "raw": "POST /tienda1/miembros/editar.jsp?modo=1 HTTP/1.1\r\n...",
  "label": "anomalous",
  "metadata": {
    "group_id": "a1b2c3d4e5f67890",
    "endpoint_template": "POST /tienda1/miembros/editar.jsp",
    "param_keys": ["modo", "cargo", "nombre"],
    "inferred_attack_family": "sql_injection",
    "partition": "attack_seed",
    "provenance": {
      "pipeline_version": "1.0",
      "timestamp": "2026-10-30T14:16:00Z"
    }
  }
}
```
