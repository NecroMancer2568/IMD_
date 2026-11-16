# STEP 6.12 — Protocol Freeze & Repository Preflight Report

## 1. Executive Summary

This report formalizes Phase 0 of Step 6.12.
All experimental parameters, model configurations, Suricata 8.0.7 evaluation flags, acceptance gating thresholds, and E0–E5 condition definitions are permanently frozen prior to initiating any LLM calls.

The machine-readable protocol definition is persisted at [`results/research_v1/experiments/pilot_step6_12/protocol/frozen_config.json`](file:///d:/IMDAI/results/research_v1/experiments/pilot_step6_12/protocol/frozen_config.json).

---

## 2. Model & Inference Configuration Freeze

- **Provider**: `openai_compatible` (Local Ollama daemon)
- **Endpoint**: `http://localhost:11434/v1`
- **Model Identifier**: `qwen2.5:3b`
- **Model Size**: 1.9 GB (Installed: `qwen2.5:3b` 357c53fb659c)
- **Temperature**: `0.1` (Deterministic low-temperature decoding)
- **Max Generation Tokens**: `512`
- **System Prompt**: `v1_suricata_8.0.3_http` (Canonical sticky-buffer instructions for Suricata 8)
- **Maximum Refinement Iterations**: `5` (with bounded retries for semantic/syntax errors)

---

## 3. Suricata Evaluation Configuration Freeze

- **Version**: Suricata 8.0.7 RELEASE (Windows x64)
- **YAML Configuration**: [`test_suricata_eve.yaml`](file:///d:/IMDAI/test_suricata_eve.yaml)
- **Variables**:
  - `HOME_NET`: `[127.0.0.1]`
  - `EXTERNAL_NET`: `any`
  - `HTTP_SERVERS`: `$HOME_NET`
  - `HTTP_PORTS`: `80,8080`
- **Logging**: EVE JSON (`eve.json`) logging enabled for alerts, HTTP metadata, flow, and engine stats.

---

## 4. Acceptance Gating & Metric Safeguards Freeze

- **Target Attack Family**: `sql_injection`
- **Gate 0 (Semantic Linting)**: Rule must pass AST-level semantic check ([`rule_linter.py`](file:///d:/IMDAI/src/ids_agent/rule_linter.py)).
- **Gate 1 (Syntax Validation)**: `suricata -T -c test_suricata_eve.yaml` must return exit code 0.
- **Gate 2 (Complete Evaluation)**: 100% of cohort traffic evaluated without engine aborts.
- **Gate 3 (Non-Vacuous Detection)**:
  - `target_tp >= 1` (Necessary smoke-test condition; single TP is not treated as proof of general competence).
  - `benign_fpr <= 0.05` on benign traffic ($FP_{\text{benign}} / (FP_{\text{benign}} + TN_{\text{benign}})$).
- **Gate 3b (Target Precision Safeguard)**:
  - $\text{Precision}_{\text{target}} \ge 0.50$ (Ensures candidate does not trigger excessive non-target alerts like XSS or SSI).
- **Gate 4 (Regression Prevention)**: `max_regression_rate <= 0.05` on protected SQLi detections.
- **Gate 5 (Improvement)**: Pareto or delta improvement over parent incumbent.

---

## 5. Historical E0–E5 Condition Definitions

All six conditions use the exact same seed (`attack_seed_72167`), discovery dataset, and evaluation configuration:
1. **E0 (Zero-Shot)**: Initial generation only; no empirical discovery feedback or refinement iterations.
2. **E1 (Baseline Scalar Feedback)**: Iterative refinement guided by scalar metric summaries (recall, FPR, F1) without discrete counterexample payloads.
3. **E2 (Attack Counterexamples)**: Iterative refinement guided by confirmed SQL injection false negatives.
4. **E3 (Benign Counterexamples)**: Iterative refinement guided by benign false alarm counterexamples.
5. **E4 (Dual-Sided Counterexamples)**: Iterative refinement guided by both SQLi FNs and benign FPs.
6. **E5 (Regression-Safe Dual-Sided)**: Dual-sided refinement with active `ProtectedPositiveSuite` and incumbent rollback on regression.

**Blind Validation Constraint:** Zero registration traffic or unexposed validation records are accessible to the runner or prompts during Phase 0–3.

