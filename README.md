# LLM IDS Agent — Complete Closed-Loop Codebase

This is the complete implementation of the planned agent:

CSIC HTTP data
→ feature extraction
→ hybrid BM25 + dense RAG
→ LLM rule generation/generalization
→ Suricata syntax validation
→ real HTTP replay / PCAP
→ Suricata evaluation
→ TP/FP/TN/FN feedback
→ LLM refinement
→ final validated rules.

This is an agent system, not a neural network trained from scratch. The LLM performs rule generation/generalization and the public Suricata ruleset is the retrieval memory.

## Setup

Python 3.10+:

    python -m venv .venv
    source .venv/bin/activate
    pip install -r requirements.txt

Copy `.env.example` to `.env` and set an OpenAI-compatible endpoint:

    LLM_API_KEY=...
    LLM_BASE_URL=https://api.openai.com/v1
    LLM_MODEL=...

The LLM client uses `/chat/completions`, so any compatible endpoint can be used.

Install Suricata (Scapy is used for PCAP synthesis natively in Python):

    suricata --version

Put the CSIC files here:

    data/csic2010/normalTrafficTraining.txt
    data/csic2010/normalTrafficTest.txt
    data/csic2010/anomalousTrafficTest.txt

Put the public Suricata rules file here:

    data/rules/suricata.rules

## One-command preparation

    python scripts/01_prepare_csic.py
    python scripts/02_parse_rules.py
    python scripts/03_build_rag.py

## Build real traffic

CSIC is raw HTTP, not PCAP. The replay component directly synthesizes valid TCP/IP flows and payloads using Scapy, generating a perfectly valid PCAP for Suricata offline evaluation.

    python scripts/04_replay_csic.py --split test --limit 500

Omit `--limit` for the complete published test set.

## Run the complete agent

    python scripts/05_run_agent.py --split test --limit 500 --iterations 3

The complete loop is:

1. Select malicious seed requests.
2. Extract HTTP features.
3. Retrieve related rules with BM25.
4. Retrieve semantic neighbors with dense embeddings.
5. Fuse rankings with reciprocal-rank fusion.
6. Ask the LLM to generate/generalize a Suricata rule.
7. Validate the candidate with Suricata.
8. Replay/evaluate the candidate on real captured traffic.
9. Calculate TP/FP/TN/FN, precision, TPR, FPR and F1.
10. Feed empirical misses/false positives back to the LLM.
11. Refine and retest for N iterations.
12. Save final rules and all experiment artifacts.

Outputs:

    results/agent/final.rules
    results/agent/experiment.json
    results/agent/seed_*.json

No experimental metrics are hard-coded.

## Official Qwen 4B Baseline

The infrastructure has been rigorously verified. Using the Scapy PCAP pipeline and corrected mapping metrics, Qwen 4B (zero-shot via RAG) produces reproducible evaluation metrics without any Suricata checksum flags disabled. The current focus is prompt engineering to teach the model Suricata's URI decoding semantics before scaling to Qwen 8B.

## Important

The default `--limit 500` is deliberately practical for a first complete run. Once the environment is confirmed, run:

    python scripts/05_run_agent.py --split test --iterations 3

to use the whole test split.

The original CSIC split is preserved:
- normalTrafficTraining.txt → train/benign
- normalTrafficTest.txt → test/benign
- anomalousTrafficTest.txt → test/malicious

---

## Phase 2 & 3: Research Dataset & Rule-Conditioned Mutation Engine

For our ongoing research (*Mutation-Guided, Suricata-Aware and Regression-Safe Refinement of LLM-Generated IDS Rules*), the codebase includes a group-wise dataset partitioning pipeline and a Suricata-aware mutation engine.

### 1. Research Dataset Preparation (Group-Wise Partitioning)

Partitions anomalous CSIC traffic using deterministic endpoint-parameter template grouping (60% seed, 20% feedback, 20% holdout) and separates benign traffic (36k dev / 36k holdout):

```bash
python scripts/prepare_research_dataset.py
```

Outputs:
- Partitions: `data/processed/research_v1/partitions/*.jsonl`
- Manifests: `data/processed/research_v1/manifests/*.json`
- Reports: `data/processed/research_v1/reports/*.json`

### 2. Leakage & Data Disjointness Audit

Verifies zero cross-partition record ID overlap, zero group overlap, and checks cross-partition payload similarities:

```bash
python scripts/audit_research_dataset.py
```

### 3. Suricata HTTP Buffer Calibration

Calibrates Suricata 8.0.x normalization behavior across `http.uri`, `http.uri.raw`, `http.request_body`, `http.header`, and `http.method`:

```bash
python scripts/calibrate_http_buffers.py
```

### 4. Rule-Conditioned Mutation Generation

Generates dual-sided mutations (attack mutations across dev/feedback/holdout operator splits + benign near-misses) conditioned on candidate rule buffers:

```bash
# Rule-conditioned generation targeting a candidate Suricata rule:
python scripts/generate_mutations.py --limit 100 --rule 'alert http any any -> any any (msg:"Test SQLi"; http.uri; content:"UNION SELECT"; sid:1000001; rev:1;)'

# Independent batch generation:
python scripts/generate_mutations.py --limit 100
```

### 5. Export Mutations to PCAP & Suricata Evaluation

Reconstructs valid PCAPs with distinct TCP 4-tuples for request-level alert attribution and evaluates candidate rules against mutated traffic:

```bash
python scripts/export_mutations_pcap.py \
  --mutations data/processed/research_v1/mutations/attack_dev_mutations.jsonl \
  --output data/processed/research_v1/mutations/attack_dev.pcap \
  --rule-file test_rule.rules
```

### 6. Run Test Suite

Run the full automated test suite (dataset grouping, leakage audits, operator semantics, rule-conditioning, counterexample extraction, acceptance gates, and engine integration):

```bash
pytest -v
```

---

## Phase 4 & 5: Counterexample-Guided Refinement & Regression-Aware Acceptance

Implements the central research contribution: closed-loop refinement using verified counterexamples (missed attack variations & benign false alarms) and multi-stage regression-aware acceptance.

### 1. Counterexample Discovery

Evaluates a candidate Suricata rule against traffic and extracts missed attack variants (FN), benign false positives (FP), and successful detection anchors (TP):

```bash
python scripts/discover_counterexamples.py \
  --rule 'alert http any any -> any any (msg:"Candidate Rule"; http.uri; content:"/tienda1/"; sid:9900001; rev:1;)' \
  --requests results/research_v1/experiments/experiment_discovery_gt.json \
  --pcap results/research_v1/experiments/experiment_discovery.pcap \
  --output-dir results/research_v1/counterexamples
```

### 2. Counterexample Diagnosis & Analysis

Diagnoses root-cause failure modes against Suricata HTTP buffer semantics (buffer mismatch, normalization mismatch, casing, whitespace/comments, overly broad content):

```bash
python scripts/analyze_counterexamples.py \
  --rule 'alert http any any -> any any (msg:"Candidate Rule"; http.uri; content:"/tienda1/"; sid:9900001; rev:1;)' \
  --input-dir results/research_v1/counterexamples \
  --output results/research_v1/reports/counterexample_analysis.json
```

### 3. Evaluate Candidate Rule

Evaluates candidate rules with request-level confusion matrix attribution:

```bash
python scripts/evaluate_candidate.py \
  --rule 'alert http any any -> any any (msg:"Candidate Rule"; http.uri; content:"/tienda1/"; sid:9900001; rev:1;)' \
  --pcap results/research_v1/experiments/experiment_acceptance.pcap \
  --requests results/research_v1/experiments/experiment_acceptance_gt.json \
  --output results/research_v1/reports/candidate_eval.json
```

### 4. Regression-Aware Candidate Acceptance

Evaluates candidate metrics against parent incumbent metrics through multi-stage acceptance gates:

```bash
python scripts/accept_candidate.py \
  --candidate-rule 'alert http any any -> any any (msg:"Refined Rule"; http.uri; content:"admin"; nocase; sid:9900002; rev:2;)' \
  --candidate-metrics results/research_v1/reports/candidate_eval.json \
  --parent-rule 'alert http any any -> any any (msg:"Parent Rule"; http.uri; content:"/tienda1/"; sid:9900001; rev:1;)' \
  --max-fpr 0.05 \
  --max-regression-rate 0.05
```

### 5. Run Single Seed Refinement

Executes closed-loop refinement across E0-E5 experimental modes:

```bash
python scripts/run_refinement.py --mode E5 --seed-index 0 --max-iterations 3
```

### 6. Run Comparative Refinement Experiments (E0 – E5)

Executes comparative benchmarking across all six refinement conditions:

```bash
# Using deterministic local simulation:
python scripts/run_refinement_experiments.py --mock-llm --seeds-limit 3 --max-iterations 2

# Using live frozen Qwen 4B:
python scripts/run_refinement_experiments.py --seeds-limit 5 --max-iterations 3
```

### 7. Run One-Way Final Holdout Evaluation (Post-Development Only)

Executes final evaluation against locked holdout datasets (requires explicit acknowledgement):

```bash
python scripts/run_final_holdout_evaluation.py \
  --rules results/research_v1/refinement/accepted_rules/candidate_v1_9900001.rules \
  --i-understand-this-is-one-time-holdout
```
