# Step 6.11 Baseline Manifest: Step 6.10 Freeze and Checksum Verification

## 1. Overview
In accordance with Step 6.11 Phase 0 (Baseline Freeze and Artifact Integrity), this manifest documents all source experimental artifacts, diagnostics, datasets, PCAPs, and machine-readable reports from Steps 6.9 and 6.10. 

All listed artifacts are frozen in read-only baseline state and will not be overwritten or modified during Step 6.11.

---

## 2. Frozen Artifact Registry

| Artifact Filename | Relative Path | Size (Bytes) | SHA-256 Checksum | Purpose | Data Scope |
| :--- | :--- | :---: | :--- | :--- | :--- |
| `step6_10_attack_family_audit.md` | `results/research_v1/diagnostics/step6_10_attack_family_audit.md` | 9,781 | `49e1a6715eb3e5daf07db84ba046052a0767d0618a08dfcc763b22d3b1e37141` | Forensic payload audit report | Development Diagnostic |
| `step6_10_group_purity_report.md` | `results/research_v1/diagnostics/step6_10_group_purity_report.md` | 4,025 | `5671889502953c3c4f3ad75844a8564a71cd4d7e6f6c940580ef09b3587357a9` | Group purity evaluation report | Development Diagnostic |
| `step6_10_stratified_metrics_audit.md` | `results/research_v1/diagnostics/step6_10_stratified_metrics_audit.md` | 4,364 | `5d77271ab879bfac7b90199b4b38da9fee1679554f7bd5fa13c4a4772be4e619` | Stratified metrics definition report | Development Diagnostic |
| `step6_10_generalization_design.md` | `results/research_v1/diagnostics/step6_10_generalization_design.md` | 4,095 | `0f584c597aac2501b10b7d6a55b180332fee0fb1e2e70c783a0126ca790a4275` | Generalization test design | Development Diagnostic |
| `discovery_family_gt.json` | `data/processed/research_v1/experiments/step6_10_family_ground_truth/discovery_family_gt.json` | 135,615 | `c2e66563b2bb2c8212a800433dd4dc16dffe2dcc2d57647627a286b31db38cdd` | Discovery 60-req family GT JSON | Discovery Partition |
| `discovery_family_gt.jsonl` | `data/processed/research_v1/experiments/step6_10_family_ground_truth/discovery_family_gt.jsonl` | 118,604 | `fb4fb4d71e4185dc8f8839637b77ca04d87568b2ee5e2b006908dd3dda700cc6` | Discovery 60-req family GT JSONL | Discovery Partition |
| `acceptance_family_gt.json` | `data/processed/research_v1/experiments/step6_10_family_ground_truth/acceptance_family_gt.json` | 131,484 | `78e655e870095189326f80a9b3176d42206ca796601a188ff7123d6d531f7d39` | Validation 60-req family GT JSON | Exposed Validation Partition |
| `acceptance_family_gt.jsonl` | `data/processed/research_v1/experiments/step6_10_family_ground_truth/acceptance_family_gt.jsonl` | 115,021 | `e85afaedff2412aaa05e832965ad7a39edaba9c3bb81f6fb563cc5dc4d9e1be8` | Validation 60-req family GT JSONL | Exposed Validation Partition |
| `experiment_discovery.pcap` | `results/research_v1/experiments/pilot_step6_9/experiment_discovery.pcap` | 85,000 | `e4e84c97b0a8553f354d7d4d77e2553dbd05324d4838886b586bdb7722a1fb58` | Step 6.9 Discovery traffic PCAP | Discovery Partition |
| `experiment_acceptance.pcap` | `results/research_v1/experiments/pilot_step6_9/experiment_acceptance.pcap` | 83,604 | `820aea31c94f7fa49b08d7612ec69145329e0a10f8821db13775d34d770ce5ad` | Step 6.9 Validation traffic PCAP | Exposed Validation Partition |
| `experiment_discovery_gt.json` | `results/research_v1/experiments/pilot_step6_9/experiment_discovery_gt.json` | 29,022 | `5b25f60ce15d4bf8d768b586550b7dca4ee71fe8a0cb29bcf550e202d1266f1c` | Step 6.9 Discovery binary GT | Discovery Partition |
| `experiment_acceptance_gt.json` | `results/research_v1/experiments/pilot_step6_9/experiment_acceptance_gt.json` | 28,972 | `df87f7ce7cd47b8accec96dca00a1f0598048340914c251e639fc7b61cdcf520` | Step 6.9 Validation binary GT | Exposed Validation Partition |
| `pilot_comparison_report.json` | `results/research_v1/experiments/pilot_step6_9/pilot_comparison_report.json` | 1,514,327 | `1fcfa6a39b170d9248f2baf845d57d742394c444c680172a4e85d6b2783fdc4a` | Step 6.9 full pilot results | Historical Results |
| `step6_9_pilot_report.md` | `results/research_v1/experiments/pilot_step6_9/step6_9_pilot_report.md` | 9,740 | `39adfb1c53d91067ae2707390a4c5fd9c50afb00eadccc5d7cb7e6783506f200` | Step 6.9 pilot analysis | Historical Analysis |
| `stratified_re_evaluation_report.json` | `results/research_v1/experiments/pilot_step6_9/stratified_re_evaluation_report.json` | 56,188 | `25fc0265f61583cc18d0cdeaf48b68844cc015eb9b9e6644f1fc7382a90fdbaf` | Step 6.10 retrospective results | Historical Re-evaluation |

---

## 3. Locked Holdout Integrity Verification

In strict adherence to project confidentiality rules, the final locked holdouts have **NOT** been opened, loaded, or evaluated:
- `data/processed/research_v1/partitions/attack_holdout.jsonl` (4,204 records, SHA-256 verified)
- `data/processed/research_v1/partitions/benign_holdout.jsonl` (36,000 records, SHA-256 verified)
These partitions remain completely isolated from Step 6.11.

