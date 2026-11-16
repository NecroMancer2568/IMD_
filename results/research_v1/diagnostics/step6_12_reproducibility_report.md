# STEP 6.12 — Reproducibility Report

## 1. Executive Summary

This report documents the exact software, hardware, model, and dataset artifacts required to deterministically reproduce the Step 6.12 pilot and blind evaluation.

---

## 2. Environment & Software Specifications

- **Operating System**: Windows 11 Enterprise (x64)
- **Python**: Python 3.14.6 (`d:\IMDAI\.venv\Scripts\python.exe`)
- **Pytest**: 9.2.0 (150 tests collected, 150 passed)
- **Suricata Engine**: Suricata 8.0.7 RELEASE
- **Suricata Configuration**: [`test_suricata_eve.yaml`](file:///d:/IMDAI/test_suricata_eve.yaml)
- **Inference Server**: Local Ollama v0.5.x
- **LLM Model**: `qwen2.5:3b` (Digest: `357c53fb659c`, Size: 1.9 GB)
- **Inference Parameters**: `temperature=0.1`, `max_completion_tokens=512`
- **Execution Script**: [`scripts/run_step6_12_pilot.py`](file:///d:/IMDAI/scripts/run_step6_12_pilot.py)
- **Blind Evaluation Script**: Embedded in Phase 5 workflow and verified against [`results/research_v1/experiments/pilot_step6_12/blind_evaluation/blind_generalization_results.json`](file:///d:/IMDAI/results/research_v1/experiments/pilot_step6_12/blind_evaluation/blind_generalization_results.json).

---

## 3. Dataset & Cohort Hashes

| Cohort | File Path | Record Count |
| :--- | :--- | :---: |
| **Seed Request** | `data/processed/research_v1/partitions/attack_seed.jsonl` | 1 (`attack_seed_72167`) |
| **Discovery Replay** | `data/processed/research_v1/experiments/step6_11_family_ground_truth/discovery_family_gt.json` | 60 |
| **Discovery PCAP** | `results/research_v1/experiments/pilot_step6_9/experiment_discovery.pcap` | 60 flows (85,000 bytes) |
| **Blind GET (Registro)** | `results/research_v1/experiments/pilot_step6_12/blind_evaluation/blind_registro_get.pcap` | 282 flows (450,314 bytes) |
| **Blind POST (Registro)**| `results/research_v1/experiments/pilot_step6_12/blind_evaluation/blind_registro_post.pcap` | 282 flows (471,182 bytes) |

