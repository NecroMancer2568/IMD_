# Step 3 Implementation Report: Suricata Configuration Propagation Fix

## 1. Executive Summary & Root Cause Addressed

### Root Cause
During Step 2B diagnostic experiments, we confirmed that Suricata detection rules utilizing the `$HOME_NET` address group failed to trigger alerts when evaluated without an explicit Suricata configuration file (`-c <config>`), producing `TP=0, FP=0, Alerts=0` on replayed traffic (`127.0.0.1:8080`).

Suricata's built-in default configuration restricts `$HOME_NET` to standard RFC 1918 private subnets (`192.168.0.0/16`, `10.0.0.0/8`, `172.16.0.0/12`), excluding local loopback addresses (`127.0.0.1`). In contrast, the project's canonical configuration (`test_suricata_eve.yaml`) explicitly defines:
```yaml
vars:
  address-groups:
    HOME_NET: "[127.0.0.1]"
```
While `ids_agent.evaluator.evaluate_rule` and `ids_agent.validator.validate_rule` accepted an optional `config` parameter, the parameter was not exposed or propagated by upstream orchestrators (`RefinementEngine`, `AcceptancePolicy`, `scripts/evaluate_candidate.py`, `scripts/run_refinement.py`, `scripts/run_refinement_experiments.py`, `scripts/discover_counterexamples.py`, `scripts/accept_candidate.py`). Consequently, Suricata silently reverted to its global system configuration, ignoring the loopback traffic.

### Solution Implemented
1. Established `test_suricata_eve.yaml` as the repository's canonical default evaluation configuration, resolved relative to repository root (`Path(__file__).resolve().parent.parent`).
2. Added strict configuration path validation to `evaluate_rule()` and `validate_rule()` (`FileNotFoundError` raised if a specified configuration path is invalid).
3. Threaded `suricata_config` consistently through `RefinementEngine` and `AcceptancePolicy` so that all initial rule evaluations, discovery evaluations, candidate evaluations, and syntax validation checks share the identical configuration.
4. Added `--suricata-config` CLI arguments to all experimental entry scripts with explicit path logging at experiment start.

---

## 2. Files Changed

| Component | File Path | Nature of Change |
|---|---|---|
| **Evaluator** | `src/ids_agent/evaluator.py` | Added configuration file existence validation; stringified path passed to Suricata `-c`. |
| **Validator** | `src/ids_agent/validator.py` | Added configuration file existence validation; stringified path passed to Suricata `-c`. |
| **Acceptance Policy** | `src/ids_agent/acceptance/policy.py` | Added `suricata_config` parameter to `__init__`; propagated to `validate_rule()`. |
| **Refinement Engine** | `src/ids_agent/refinement/engine.py` | Added `suricata_config` parameter to `__init__`; propagated to all 5 `evaluate_rule()` and `validate_rule()` calls and child `AcceptancePolicy`. |
| **CLI Script** | `scripts/evaluate_candidate.py` | Added `--suricata-config` CLI option; resolved canonical default; validated and passed config to `evaluate_rule()`. |
| **CLI Script** | `scripts/run_refinement.py` | Added `--suricata-config` CLI option; resolved canonical default; passed to `AcceptancePolicy` and `RefinementEngine`. |
| **CLI Script** | `scripts/run_refinement_experiments.py` | Added `--suricata-config` CLI option; resolved canonical default; passed to `AcceptancePolicy` and `RefinementEngine`. |
| **CLI Script** | `scripts/discover_counterexamples.py` | Added `--suricata-config` CLI option; resolved canonical default; passed to `evaluate_rule()`. |
| **CLI Script** | `scripts/accept_candidate.py` | Added `--suricata-config` and `--suricata` CLI options; passed to `AcceptancePolicy`. |
| **Test Suite** | `test/test_suricata_config_propagation.py` | New comprehensive unit and integration test suite covering configuration propagation, missing config errors, CLI options, and actual probe evaluation. |

---

## 3. Description of Configuration Propagation Architecture

```text
CLI Arguments (--suricata-config <path>, default: repo_root/test_suricata_eve.yaml)
                        │
                        ▼
            Path Existence Validation (Raises FileNotFoundError if missing)
                        │
       ┌────────────────┴────────────────┐
       ▼                                 ▼
RefinementEngine(suricata_config=...)   AcceptancePolicy(suricata_config=...)
       │                                 │
       ├─► validate_rule(config=...) ────┼─► validate_rule(config=...)
       │                                 │
       ├─► evaluate_rule(config=...)     │
       │                                 │
       ▼                                 ▼
Suricata Execution Subprocess:
suricata -r <pcap> -l <dir> -S <rules> -k none -c <path_to_test_suricata_eve.yaml>
```

1. **Robust Canonical Default:** All experimental scripts resolve `DEFAULT_SURICATA_CONFIG = str(Path(__file__).resolve().parent.parent / "test_suricata_eve.yaml")`, ensuring execution behaves identically regardless of the user's current working directory.
2. **Explicit User Overrides:** Users can provide `--suricata-config /custom/path.yaml` to substitute any custom configuration.
3. **No Silent Fallback:** If an explicit configuration path is specified but does not exist on disk, `FileNotFoundError` is raised immediately, halting execution rather than silently dropping `-c`.
4. **Preserved Library Default:** In `evaluate_rule()` and `validate_rule()`, `config=None` is maintained as the default signature for callers who specifically desire unconfigured or global Suricata runs.

---

## 4. CLI Changes & Example Invocations

### Added Parameter
All relevant scripts now support:
```text
--suricata-config PATH    Path to Suricata YAML configuration file (default: test_suricata_eve.yaml)
```

### Example Commands

1. **Evaluate Candidate Rule:**
   ```powershell
   python scripts/evaluate_candidate.py \
     --rule 'alert http $HOME_NET any -> $HOME_NET 8080 (msg:"Test"; http.uri; content:"/tienda1/"; sid:9900001; rev:1;)' \
     --pcap results/research_v1/experiments/experiment_acceptance.pcap \
     --requests results/research_v1/experiments/experiment_acceptance_gt.jsonl \
     --suricata-config test_suricata_eve.yaml
   ```

2. **Run Refinement Experiment (E5 Mode):**
   ```powershell
   python scripts/run_refinement.py --mode E5 --seed-index 0 --max-iterations 3 --suricata-config test_suricata_eve.yaml
   ```

3. **Run Comparative Refinement Experiments (E0–E5):**
   ```powershell
   python scripts/run_refinement_experiments.py --seeds-limit 5 --max-iterations 3 --suricata-config test_suricata_eve.yaml
   ```

---

## 5. Regression Tests Executed & Actual Outcomes

A dedicated test suite was created in `test/test_suricata_config_propagation.py` and executed:

```powershell
pytest test/test_suricata_config_propagation.py -v
```

### Actual Test Results
```text
test/test_suricata_config_propagation.py::test_evaluate_rule_passes_config_to_suricata PASSED          [ 14%]
test/test_suricata_config_propagation.py::test_validate_rule_passes_config_to_suricata PASSED          [ 28%]
test/test_suricata_config_propagation.py::test_missing_config_raises_file_not_found PASSED            [ 42%]
test/test_suricata_config_propagation.py::test_acceptance_policy_propagates_config PASSED            [ 57%]
test/test_suricata_config_propagation.py::test_refinement_engine_propagates_config_to_all_calls PASSED [ 71%]
test/test_suricata_config_propagation.py::test_scripts_cli_arguments_suricata_config PASSED           [ 85%]
test/test_suricata_config_propagation.py::test_diagnostic_probe_with_configured_suricata PASSED       [100%]

============================= 7 passed in 12.19s ==============================
```

Existing core test suites were also executed to guarantee zero regressions:
```powershell
pytest test/test_evaluator.py test/test_candidate_acceptance.py test/test_refinement_integration.py test/test_suricata_integration.py -v
```
**Outcome:** All 20 tests passed (`20 passed in 5.44s`). Total: **27 passed, 0 failed**.

---

## 6. Diagnostic Probe Results After Implementation

The diagnostic rule was evaluated through `evaluate_rule()` with `config="test_suricata_eve.yaml"` against `experiment_discovery.pcap` and `experiment_discovery_gt.jsonl`:

- **Rule Evaluated:**
  ```text
  alert http $HOME_NET any -> $HOME_NET 8080 (msg:"IMD HOME_NET probe"; flow:to_server; http.uri; content:"/"; sid:9901000; rev:1;)
  ```
- **Execution Output:**
  - **True Positives (TP):** 30
  - **False Positives (FP):** 30
  - **True Negatives (TN):** 0
  - **False Negatives (FN):** 0
  - **Total Evaluated:** 60
  - **Recall / TPR:** 1.0000
  - **FPR:** 1.0000
  - **Precision:** 0.5000
  - **F1 Score:** 0.6667
  - **Total Raw Alerts:** 60
  - **Alerts Attributed to SID 9901000:** 60 (`{"9901000": 60}`)
  - **Suricata Execution Error:** None (Exit code 0)

The empirical outcome exactly matches the expected regression criteria.

---

## 7. Replay Analysis & HOME_NET Compatibility Considerations

### Analysis of `src/ids_agent/replay.py`
In `src/ids_agent/replay.py`:
- Unique 5-tuples are assigned via `allocate_flow_tuple(index, base_sport=10000, max_sport=60000, base_ip="127.0.0.1")`.
- `ports_per_ip = 60000 - 10000 + 1 = 50001`.
- For any evaluation slice with $\le 50,001$ requests, `ip_offset == 0` and the source IP is guaranteed to remain `127.0.0.1`.
- If an experiment replays $> 50,001$ flows in a single PCAP, `ip_offset > 0` and the replay logic dynamically advances source IPs into the `127.x.y.z` range (e.g., `127.0.1.1`).
- The destination IP is always fixed to `127.0.0.1`.

### Decision on YAML Configuration
- Under the current experimental protocol slices (discovery and acceptance traffic slices use $\le 500$ flows), all source and destination IPs are strictly `127.0.0.1`.
- Therefore, the existing definition `HOME_NET: "[127.0.0.1]"` is completely sufficient and fully verified for all discovery, feedback, and refinement experiments.
- For full-dataset evaluation exceeding 50,000 flows, `HOME_NET` should be expanded to `"[127.0.0.0/8]"`. Per the explicit restrictions in Section 6, no YAML files were modified.

---

## 8. Confirmations & Constraints Adherence

1. **Holdout Isolation Guarantee:** The locked final holdout partitions (`attack_holdout.jsonl`, `benign_holdout.jsonl`, and locked mutation holdouts) were not accessed, opened, or evaluated.
2. **Data Integrity:** No datasets, ground truth mappings, or PCAP captures were modified or regenerated.
3. **No Metric Fabrication:** All metrics recorded herein reflect real execution output from live Suricata 8.0.7 runs.
4. **Methodology Invariance:** No LLM models, prompts, generation strategies, or acceptance thresholds were altered.

---

## 9. Conclusion

`CONFIG_PROPAGATION_FIXED`

