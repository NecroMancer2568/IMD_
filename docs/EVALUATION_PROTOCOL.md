# Evaluation Protocol and Dataset Separation Specification

**Project:** Mutation-Guided, Suricata-Aware and Regression-Safe Refinement of LLM-Generated IDS Rules  
**Document:** `docs/EVALUATION_PROTOCOL.md`  
**Status:** Approved Reference Standard for Phase 1 and Beyond  

---

## 1. Overview and Scientific Motivation

The integrity of our research into mutation-guided IDS rule refinement rests entirely on the accuracy and fairness of our evaluation infrastructure. In an automated rule-generation setting:
1. An evaluation harness that mismatches network flows or miscounts alerts will produce meaningless detection metrics.
2. An evaluation harness that permits data leakage between generation examples, refinement feedback, and test evaluation will report inflated generalization that collapses on unseen attacks.

This document establishes the experimental protocol, dataset partitioning methodology, request-to-flow mapping standard, and metric definitions for all subsequent phases of this research project.

---

## 2. CSIC-2010 Dataset Characteristics and Limitations

### 2.1 Original Distribution Structure
The CSIC-2010 dataset consists of HTTP requests generated targeting an e-commerce web application:
- `normalTrafficTraining.txt`: 36,000 benign requests used for training.
- `normalTrafficTest.txt`: 36,000 benign requests designated for testing.
- `anomalousTrafficTest.txt`: 25,065 malicious/anomalous requests designated for testing.

**Critical Finding:** There are no official malicious training requests in CSIC-2010. All anomalous traffic resides exclusively in the published test split.

### 2.2 Inferred Attack Families vs. Official Annotations
CSIC-2010 does not provide official attack class labels (e.g., distinguishing SQL injection from XSS). The repository uses transparent lexical pattern matching to infer attack categories:
- `sql_injection`: Matches SQL keywords, union queries, tautologies (`or 1=1`), quotes, and comments (`--`).
- `xss`: Matches `<script>`, `javascript:`, event handlers (`onerror=`, `onload=`), and URL-encoded equivalents (`%3cscript`).
- `path_traversal`: Matches `../`, `%2e%2e%2f`, `/etc/passwd`, and Windows system files (`boot.ini`).
- `command_injection`: Matches shell operators (`||`, `&&`, `;`) followed by UNIX binaries (`cat`, `id`, `whoami`, `uname`).
- `other_anomalous`: Residual anomalous requests (e.g., parameter fuzzing, format anomalies).

> [!WARNING]
> These inferred categories are lexical heuristics for research organization and stratified partitioning. They must not be presented as official ground-truth annotations of the original CSIC-2010 benchmark.

---

## 3. Group-Wise Partitioning and Leakage Prevention

### 3.1 Why Naive Random Splitting Causes Catastrophic Leakage
Automated web attack generators iterate systematically over endpoints (e.g., testing `id=1'`, `id=2'`, `id=3'` against `/tienda1/publico/anadir.jsp`). A naive random split places nearly identical requests into the training seed pool and the evaluation test pool. An LLM that simply memorizes the endpoint path or benign parameter prefix would appear to achieve 100% recall while possessing zero generalized detection capability.

### 3.2 Group-Wise Template Clustering
To prevent this leakage, requests are clustered by **Attack Template Groups** before partitioning:
$$\text{Group ID} = \text{SHA256}\Big(\text{Method} \;\Vert\; \text{Path} \;\Vert\; \text{Inferred Family} \;\Vert\; \text{Sorted Parameter Keys}\Big)_{[:16]}$$

All requests sharing the same HTTP method, URL path, inferred attack type, and parameter signature are assigned to the same group.

### 3.3 Partition Allocations
The 25,065 anomalous requests (grouped into 1,789 templates) are partitioned deterministically (`seed=42`) as follows:
- **Attack Seed Pool (60% of groups / 14,775 requests):** Available as input examples for initial rule generation.
- **Attack Feedback / Dev Eval Pool (20% of groups / 6,169 requests):** Used strictly for empirical evaluation during iterative refinement.
- **Locked Attack Holdout Pool (20% of groups / 4,121 requests):** **LOCKED.** Never seen during rule generation, prompt engineering, RAG retrieval, or refinement. Reserved exclusively for final benchmarking.

Benign traffic is cleanly partitioned:
- **Benign Development Pool (36,000 requests):** Sourced from `normalTrafficTraining.txt`. Used for dev evaluation and false positive feedback.
- **Benign Locked Holdout Pool (36,000 requests):** Sourced from `normalTrafficTest.txt`. Reserved exclusively for final benchmarking.

### 3.4 Leakage Prevention Invariants
Every experimental script must assert:
$$\text{Seed Requests} \cap \text{Feedback Requests} = \emptyset$$
$$\text{Seed Requests} \cap \text{Locked Holdout Requests} = \emptyset$$
$$\text{Feedback Requests} \cap \text{Locked Holdout Requests} = \emptyset$$
$$\text{Benign Dev Requests} \cap \text{Benign Holdout Requests} = \emptyset$$

The machine-readable manifest recording every request's partition is committed at:
`data/processed/manifests/dataset_partition_manifest.json`

---

## 4. Request-to-Flow Mapping and Network Identification

### 4.1 Unique 5-Tuple Allocation
In our hardened Scapy replay infrastructure (`src/ids_agent/replay.py`):
1. Every replayed request is assigned a strictly unique network 5-tuple:
   $$\text{Flow Key} = (\text{source\_ip}, \text{source\_port}, \text{destination\_ip}, \text{destination\_port}, \text{"tcp"})$$
2. Allocation utilizes the RFC 1122 loopback subnet (`127.0.0.0/8`):
   - Destination: `127.0.0.1:8080`
   - Client source ports: `10000` through `60000` (50,001 ports per IP).
   - When requests exceed 50,001, client IP advances across `127.0.1.1`, `127.0.1.2`, etc.
3. Capacity exceeds 800 million unique flows without port exhaustion.
4. Duplicate tuple allocation is strictly rejected with a runtime exception.
5. Incomplete replay operations (e.g. dropped packets, empty payloads) immediately fail fast.

### 4.2 Exact Bijection
Because every network flow in the PCAP has a unique 5-tuple, Suricata alert events in `eve.json` map directly and unambiguously to the exact ground-truth request ID. No occurrence counting or order guessing is performed.

---

## 5. Alert Attribution and Confusion Matrix Correctness

### 5.1 Per-SID Attribution
Suricata outputs alerts containing `alert.signature_id` (SID). When evaluating candidate rules:
1. `eve.json` is parsed line by line. Malformed lines are isolated and reported.
2. Alerts are indexed by flow 5-tuple and SID: `sids_by_flow[flow_key] = set(sids)`.
3. Detections are attributed strictly to the candidate rule's SID:
   $$\text{Alerted}(r) = \begin{cases} \text{True} & \text{if } \text{target\_sid} \in \text{sids\_by\_flow}[\text{flow}(r)] \\ \text{False} & \text{otherwise} \end{cases}$$
4. Multiple alerts for the same request from the same rule count as **exactly ONE binary detection**.

### 5.2 Mathematical Definitions
For an evaluation set of $N$ ground-truth requests:
- **True Positive (TP):** A malicious request alerted by the candidate rule.
- **False Negative (FN):** A malicious request that failed to trigger an alert.
- **False Positive (FP):** A benign request that triggered an alert.
- **True Negative (TN):** A benign request that correctly produced no alert.

$$\text{Accuracy} = \frac{\text{TP} + \text{TN}}{\text{TP} + \text{TN} + \text{FP} + \text{FN}}$$
$$\text{Precision} = \frac{\text{TP}}{\text{TP} + \text{FP}} \quad (\text{if } \text{TP} + \text{FP} = 0 \implies 0.0)$$
$$\text{Recall / TPR} = \frac{\text{TP}}{\text{TP} + \text{FN}} \quad (\text{if } \text{TP} + \text{FN} = 0 \implies 0.0)$$
$$\text{FPR} = \frac{\text{FP}}{\text{FP} + \text{TN}} \quad (\text{if } \text{FP} + \text{TN} = 0 \implies 0.0)$$
$$\text{F1} = 2 \cdot \frac{\text{Precision} \cdot \text{Recall}}{\text{Precision} + \text{Recall}} \quad (\text{if } \text{Precision} + \text{Recall} = 0 \implies 0.0)$$

### 5.3 Mandatory Integrity Assertion
Every evaluation execution must verify:
$$\text{TP} + \text{FP} + \text{TN} + \text{FN} = N = \text{len}(\text{ground\_truth})$$
If this equality does not hold, the evaluation is marked corrupted and discarded.

---

## 6. Execution Guidelines for Subsequent Research Phases

1. **Rule Generation:** Input attack prompts must be drawn exclusively from `data/processed/attack_seeds.jsonl`.
2. **Development Refinement:** Candidates must be evaluated against `data/processed/dev_evaluation.jsonl` (attack feedback + benign dev).
3. **Locked Benchmark:** Final evaluation of the frozen ruleset must run against `data/processed/locked_holdout.jsonl`.
4. **Suricata Configuration:** All evaluations must record the exact Suricata binary version and config file in the experiment artifact.
