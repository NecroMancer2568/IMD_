# IMDAI — Step 6.5 Acceptance Policy Hardening Audit Report

## 1. Executive Summary

This report audits the hardening of the IMDAI candidate acceptance policy (`AcceptancePolicy`) in `src/ids_agent/acceptance/policy.py` and refinement loop orchestration (`RefinementEngine`) in `src/ids_agent/refinement/engine.py`.

The audit specifically targeted the flaw identified in Step 6.4 where candidate rules with zero true positives (`TP = 0`) were accepted as incumbents solely because their false-positive rate met the budget (`FPR <= 0.05`).

```text
ACCEPTANCE_POLICY_HARDENED
```

---

## 2. Policy Flaw and Resolution

### 2.1 The Previous Defect (Vacuous Acceptance)
In the Step 6.4 pilot:
- An initial candidate rule achieving `TP = 0, FP = 1` was evaluated. When refined in E1 and E3 to a candidate achieving `TP = 0, FP = 0`, the policy accepted Candidate v2 as the winning incumbent!
- An IDS detection rule that detects **zero attacks** (`TP = 0, Recall = 0.0`) is functionally useless as an intrusion detection rule, regardless of its low FPR. Treating a zero-TP rule as an accepted incumbent violated experimental validity.

### 2.2 Gate 3 Hardening: Non-Vacuous Detection Gate
`AcceptancePolicy` was updated with an explicit parameter:
```python
min_true_positives: int = 1
```
And an explicit non-vacuous detection gate inside Gate 3:
```python
cand_tp = candidate_metrics.get("tp", 0)
cand_alerts = candidate_metrics.get("alerts", 0)
cand_fpr = candidate_metrics.get("fpr", 0.0)

# Non-vacuous detection requirement: Must detect at least min_true_positives malicious requests
if cand_tp < self.min_true_positives:
    gate_results["gate3_non_vacuous_detection"] = False
    reasons.append(
        f"Candidate achieves {cand_tp} true positives (alerts={cand_alerts}), "
        f"failing minimum detection threshold ({self.min_true_positives})."
    )
    return AcceptanceDecision(
        accepted=False,
        status="REJECTED",
        candidate_version=candidate_version,
        candidate_sid=candidate_metrics.get("target_sid"),
        parent_version=parent_version,
        reasons=reasons,
        gate_results=gate_results,
        regression_report=regression_report,
    )
gate_results["gate3_non_vacuous_detection"] = True
```

### 2.3 Initial Incumbent Gatekeeper in `RefinementEngine`
In `src/ids_agent/refinement/engine.py`:
- The initial candidate (v1) is evaluated against the acceptance partition using `self.acceptance_policy.evaluate_candidate(...)`.
- If Candidate v1 fails Gate 3 due to `cand_tp < min_true_positives` (or exceeds FPR), `RefinementEngine` sets `init_cand.accepted = False`, records the rejection reason, and terminates with:
  ```json
  {
    "accepted_rule": null,
    "status": "no_valid_incumbent",
    "iterations_completed": 0
  }
  ```
- No candidate with zero detections can ever become an accepted incumbent rule.

---

## 3. Verification Across All Experimental Conditions (E0–E5)

In Step 6.5 rerun under `attack_seed_72001`:
- All 6 modes (E0, E1, E2, E3, E4, E5) evaluated Candidate v1 on the acceptance traffic partition.
- Each generated rule produced `TP = 0, FP = 1`.
- **Gate 3 non-vacuous detection tripped immediately across all 6 modes:**
  `"Candidate achieves 0 true positives (alerts=1), failing minimum detection threshold (1)."`
- All 6 conditions terminated with `status = "no_valid_incumbent"` and `rules_accepted = 0`.
- Vacuous acceptance of 0-TP rules has been completely eradicated.

