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

The code does not create synthetic attack traffic.
