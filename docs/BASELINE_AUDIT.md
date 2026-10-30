# Baseline Audit Report: LLM IDS Agent (Qwen 4B Baseline)

**Project:** Mutation-Guided, Suricata-Aware and Regression-Safe Refinement of LLM-Generated IDS Rules  
**Repository:** `NecroMancer2568/IMD_`  
**Baseline Branch:** `qwen4b-baseline`  
**Baseline Commit SHA:** `47ac2631b948a451e927c12b9b7e4d89f9e7c7ce`  
**Working Branch:** `phase1-evaluation-hardening`  
**Audit Date:** October 2026  
**Audited By:** Advanced Agentic Systems Pair-Programmer

---

## 1. Executive Summary

This document freezes and establishes an immutable, verifiable reference audit of the baseline IDS rule-generation system in the `qwen4b-baseline` branch of the `IMD_` repository.

The baseline system is a closed-loop agent pipeline designed to take HTTP attack requests from the CSIC-2010 dataset, retrieve relevant Suricata reference rules via a hybrid BM25 + dense vector RAG store, generate Suricata 8.x detection rules using Qwen 4B, validate candidates syntactically with Suricata `-T`, evaluate candidates against offline synthetic PCAPs using Suricata `-r`, compute confusion-matrix metrics, and iteratively refine the rules.

Our audit identified several critical bugs in the baseline evaluation and dataset pipelines:
1. **Request-to-Alert Occurrence Mismatch:** An indexing off-by-one error between `replay.py` (`tuple_occurrence=1`) and `evaluator.py` (`tuple_counts` starting at `0`) caused the original evaluator to record $TP=0, FP=0$ despite Suricata generating 40 valid alerts (actual $TP=26, FP=14$).
2. **Ambiguous Flow Reconstruction & Port Collision:** `replay.py` wrapped source ports after reaching 60,000 using the same IP (`127.0.0.1`), relying on chronological alert occurrence counters that fail whenever Suricata drops, reorders, or skips alerts.
3. **Absence of Per-Rule SID Attribution:** The evaluator treated all EVE alerts as a single pool, unable to attribute detections to individual generated rules in a multi-rule scenario.
4. **Premature and Flawed Stopping Criterion:** The baseline agent stopped refinement immediately if `alerts_count > 0`, terminating even if the alerts were 100% false positives on benign requests while missing all attacks.
5. **Suricata HTTP URI Normalization Semantics Mismatch:** Suricata decodes URL-encoded characters in `http.uri` (e.g. `%2F` becomes `/`). The baseline prompts did not instruct the LLM on this behavior, causing Qwen to generate raw hex matching rules (e.g., `content:"id=2%2F"`) that never trigger in `http.uri`.
6. **Dataset Leakage Risk:** Generation seeds were drawn from the same split (`test`) against which candidate rules were evaluated, creating evaluation leakage.
7. **Environment and Packaging Deficiencies:** Missing dependencies (`scapy` omitted from `requirements.txt`), broken unit tests (`AttributeError` in `test_pipeline.py`), and mismatched script filenames in the README.

All of these issues have been documented, audited, and addressed in the hardened evaluation infrastructure without modifying or overwriting the original baseline branch.

---

## 2. Complete Codebase Architecture & Data Flow

The baseline codebase operates through seven distinct stages:

```
[CSIC-2010 HTTP Data]
        │
        ▼
[1. CSIC Parser (`src/ids_agent/csic.py`)]
        │  Extracts: Method, Path, Query, Headers, Body, Raw CRLF text
        ▼
[2. Hybrid RAG (`src/ids_agent/rag.py`)]
        │  BM25 (k1=1.5, b=0.75) + Dense Transformer (all-MiniLM-L6-v2 / TF-IDF fallback)
        │  Reciprocal Rank Fusion (rrf_k=60) retrieves top-k public Suricata rules
        ▼
[3. LLM Rule Generator (`src/ids_agent/llm.py`, `prompts.py`)]
        │  Zero-shot prompt + RAG examples → Qwen 4B generates Suricata rule candidate
        ▼
[4. Syntax Validator (`src/ids_agent/validator.py`)]
        │  Suricata -T test run verifies rule grammar, valid buffers, and structure
        ▼
[5. Traffic Replay & PCAP Synthesis (`src/ids_agent/replay.py`)]
        │  Scapy synthesizes complete 10-packet TCP handshakes and HTTP payloads
        ▼
[6. Offline Evaluation (`src/ids_agent/evaluator.py`)]
        │  Suricata -r <pcap> -S <rules> parses traffic and emits eve.json
        │  Evaluator maps alerts to ground-truth requests
        ▼
[7. Closed-Loop Refinement (`src/ids_agent/agent.py`)]
        │  Feedback loop passes empirical performance back to LLM for N iterations
        ▼
[Final Validated Rules & Manifests]
```

---

## 3. Baseline Configuration & Parameters

The exact baseline system parameters preserved from the commit reference:

| Component | Configuration Parameter | Baseline Setting | Notes |
| :--- | :--- | :--- | :--- |
| **Repository** | Name | `NecroMancer2568/IMD_` | Baseline reference |
| **Git Commit** | Commit SHA | `47ac2631b948a451e927c12b9b7e4d89f9e7c7ce` | Original reference |
| **Branch** | Branch Name | `qwen4b-baseline` | Frozen baseline branch |
| **LLM Model** | Configured Model | `${LLM_MODEL}` | Resolved via env (Qwen 4B target) |
| **LLM Provider** | Endpoint Type | OpenAI-compatible `/chat/completions` | Configured via `LLM_BASE_URL` |
| **Generation** | Temperature | `0.1` | Low temperature for syntax consistency |
| **Token Limits** | Max Tokens | `1800` (YAML) / `1024` (Client) | Max completion length |
| **Reasoning** | Effort | `low` | Used for reasoning-capable models |
| **Timeout** | Timeout Seconds | `120` seconds | Per LLM HTTP request |
| **RAG Embeddings** | Dense Model | `sentence-transformers/all-MiniLM-L6-v2` | TF-IDF fallback available |
| **RAG Retrieval** | Top-K BM25 / Dense | `20` / `20` | RRF fusion parameter `k=60` |
| **RAG Output** | Top-K Final | `5` public rules | Included in few-shot prompt |
| **Suricata Host**| Engine Version | `Suricata 8.0.7 RELEASE` (Host) | Targets `Suricata 8.0.3` rules |
| **Suricata Net** | Address Group | `HOME_NET: [127.0.0.1]` | Defined in `test_suricata.yaml` |
| **Suricata Port**| Port Groups | `HTTP_PORTS: 80,8080` | Evaluated port is 8080 |
| **Dataset** | CSIC-2010 Source | 3 raw text files in `data/csic2010/` | 97,065 total requests |
| **Replay PCAP** | PCAP Generation | Scapy TCP stream synthesis | Port wrap at 60k; occurrence=1 |
| **Iterations** | Max Refinement | `3` iterations | Configurable via `--iterations` |
| **SID Range** | Base SID | `9900000` | Increments sequentially |

---

## 4. Comprehensive Audit of Discovered Problems & Root Causes

### 4.1 Request-to-Alert Occurrence Mismatch (Critical Evaluator Bug)
- **Symptom:** In `results/archive/qwen4b_fixed_pcap/diagnostic_report.txt`, the baseline run reported:
  $$\text{TP} = 0, \quad \text{FP} = 0, \quad \text{TN} = 500, \quad \text{FN} = 500$$
  despite Suricata firing 40 alert events in `eve.json`.
- **Root Cause:** In `replay.py`, every replayed request had `tuple_occurrence: 1` hardcoded. In `evaluator.py`, `build_alerted_flows()` counted occurrences starting at `0` (`occurrence = tuple_counts[key]; tuple_counts[key] += 1`). Consequently, the evaluator looked for `occurrence == 1` in `{0}` and concluded no request was alerted.
- **Impact:** Complete failure to record true detections, rendering experimental evaluation invalid.
- **Correction:** Replaced occurrence-based counting with guaranteed unique 5-tuple allocation. Every flow key is unique, creating an unambiguous bijection between network flows and request IDs.

### 4.2 Ambiguous Flow Identity and Port Wrap
- **Symptom:** Replay looped over source ports starting at 30,000, resetting to 30,000 once port 60,000 was reached, all with source IP `127.0.0.1`.
- **Root Cause:** Attempted to distinguish identical network tuples using chronological occurrence order. If Suricata skipped an alert or packets were reordered, occurrence matching mapped alerts to the wrong requests.
- **Correction:** Implemented multi-IP allocation across the entire `127.0.0.0/8` loopback subnet (`127.0.0.1`, `127.0.1.1`, etc.). Collision assertions strictly reject duplicate tuples and enforce explicit capacity limits.

### 4.3 Missing Per-Rule SID Attribution
- **Symptom:** The evaluator collected all alerts from `eve.json` into a single set without indexing by `signature_id` (SID).
- **Root Cause:** The evaluator assumed only one rule was tested at a time and did not verify whether the alert was generated by the candidate rule or another rule in the ruleset.
- **Correction:** EVE parsing now extracts `signature_id` and tracks `sids_by_flow`. `evaluate_rule()` accepts `target_sid` and filters detections strictly to the rule being evaluated.

### 4.4 Flawed Stopping Criterion in Agent
- **Symptom:** Line 268 of `agent.py`: `if iteration == (iterations - 1) or status == "alerts_detected": break`.
- **Root Cause:** The baseline treated `alerts_count > 0` as success. If a rule matched 14 benign requests (false positives) and 0 malicious requests, `alerts_detected` was triggered and refinement halted with an empty feedback string!
- **Correction:** Preserved original baseline path under `run(mode="baseline")` and introduced `run_corrected()`. The corrected path requires $TP > 0$ and $FP = 0$ for early stopping, provides actionable feedback detailing TP and FP counts, and retains the candidate with the highest F1 score across all iterations.

### 4.5 Suricata HTTP Buffer Normalization Semantics
- **Symptom:** Qwen generated rules like:
  ```suricata
  alert http $HOME_NET any -> $HOME_NET 8080 (msg:"Malicious query"; http.uri; content:"id=2%2F"; sid:9900007; rev:1;)
  ```
  Suricata produced zero alerts for this rule despite the raw HTTP request containing `id=2%2F`.
- **Root Cause:** Suricata's `http.uri` buffer normalizes (URL-decodes) URI components before inspection. In `http.uri`, `%2F` becomes `/`. Because Qwen was instructed to "account for URL encoding" without explaining Suricata's normalization pipeline, it matched the raw hex encoding instead of the decoded character or `http.uri.raw`.
- **Experimental Verification:** Verified experimentally with Suricata 8.0.7:
  - `http.uri; content:"/bar"` triggers on `/test/foo%2Fbar` (decoded).
  - `http.uri; content:"%2F"` fails on `/test/foo%2Fbar`.
  - `http.uri.raw; content:"%2F"` triggers on `/test/foo%2Fbar`.
  - `http.request_body; content:"foo%2Fbar"` triggers on raw body bytes (no automatic URL decoding).

### 4.6 Dataset Leakage & Unannotated Heuristics
- **Symptom:** The baseline ran the agent against `split="test"` using seed requests from `test` while evaluating against PCAPs containing those same test requests.
- **Root Cause:** Lack of a group-wise partition separating generation seeds from feedback evaluation and locked holdout data.
- **Correction:** Created `scripts/make_research_split.py` producing a group-wise partition (60% seeds, 20% feedback, 20% locked holdout) clustered by request template and endpoint to prevent near-identical request leakage.

---

## 5. Baseline Execution & Verification Instructions

### 5.1 Environment Setup
```bash
# Clone or switch to repository
cd /Users/enigma/Documents/IMD_
git checkout phase1-evaluation-hardening

# Python dependencies
pip install -r requirements.txt

# Verify Suricata
suricata -V
# Confirmed: Suricata version 8.0.7 RELEASE
```

### 5.2 Running the Corrected Test Suite
```bash
PYTHONPATH=. pytest -v
```

### 5.3 Generating Research Partitions
```bash
python scripts/make_research_split.py
```
Outputs:
- `data/processed/manifests/dataset_partition_manifest.json`
- `data/processed/attack_seeds.jsonl`
- `data/processed/dev_evaluation.jsonl`
- `data/processed/locked_holdout.jsonl`

---

## 6. Distinguishing Original Baseline from Hardened Evaluation

To ensure scientific integrity:
- **Original Baseline Metrics:** Preserved in `results/manifests/baseline_manifest.json` under `archived_baseline_results`. The original pipeline recorded $TP=0, FP=0$ due to the evaluator occurrence bug.
- **Independent Recalculation:** The same PCAP evaluated with correct mapping yielded $TP=26, FP=14, TN=486, FN=474$, Precision=0.65, Recall=0.052, FPR=0.028, F1=0.096.
- **Future Benchmark Comparisons:** In Phase 2, all comparisons against the Qwen 4B baseline must use the hardened evaluation harness and the research partitions, ensuring apples-to-apples validity.
