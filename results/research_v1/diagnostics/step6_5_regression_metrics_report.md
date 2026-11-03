# IMDAI — Step 6.5 Regression-Aware Metrics and Accounting Report

## 1. Executive Summary

This report audits the implementation and verification of comprehensive regression metrics in `src/ids_agent/acceptance/regression.py`, `src/ids_agent/acceptance/policy.py`, and `src/ids_agent/refinement/engine.py`.

In previous iterations, machine-readable candidate records stored `regression_metrics: null` or only partial counts. Following Step 6.5 enhancements, regression metrics are rigorously calculated and preserved for every evaluated candidate, capturing all paired detection transitions and budget satisfactions.

```text
REGRESSION_METRICS_VERIFIED
```

---

## 2. Regression Metric Specification and Dataclass Schema

The `RegressionReport` dataclass in `src/ids_agent/acceptance/regression.py` was extended to include full paired accounting:

```python
@dataclass
class RegressionReport:
    regression_count: int
    regression_rate: float
    lost_positive_ids: List[str]
    gained_positive_ids: List[str]
    net_positive_gain: int
    newly_introduced_fp_ids: List[str]
    fp_regression_count: int
    total_protected_positives: int
    
    # Complete paired transition metrics
    tp_gained: int
    tp_lost: int
    fp_gained: int
    fp_removed: int
    tn_gained: int
    tn_lost: int
    fn_gained: int
    fn_lost: int
    recall_delta: float
    fpr_delta: float
    precision_delta: float
    f1_delta: float
    budget_satisfied: bool
```

### 2.1 Transition Computation Logic
For any evaluated candidate paired against its parent (or against an initial zero baseline for candidate v1):
- **`tp_gained`**: Malicious requests that candidate alerted on but parent missed.
- **`tp_lost`**: Malicious requests that parent alerted on but candidate missed (positive regression).
- **`fp_gained`**: Benign requests that candidate alerted on but parent did not (false positive regression).
- **`fp_removed`**: Benign requests that parent alerted on but candidate successfully suppressed.
- **`tn_gained` / `tn_lost`**: Transition of benign non-alerts.
- **`fn_gained` / `fn_lost`**: Transition of malicious misses.
- **Deltas**: Exact differences in Recall ($\Delta\text{Recall}$), FPR ($\Delta\text{FPR}$), Precision ($\Delta\text{Precision}$), and F1 score ($\Delta\text{F1}$).
- **`budget_satisfied`**: Boolean confirming whether the candidate's regression rate is $\le \text{max\_regression\_rate}$.

---

## 3. Empirical Verification in Step 6.5 Pilot Rerun

The Step 6.5 pilot rerun was executed with `attack_seed_72001`. The candidate record for each condition (E0–E5) now contains full, non-null regression metrics:

```json
{
  "regression_count": 0,
  "regression_rate": 0.0,
  "lost_positive_ids": [],
  "gained_positive_ids": [],
  "net_positive_gain": 0,
  "newly_introduced_fp_ids": [
    "benign_dev_18002"
  ],
  "fp_regression_count": 1,
  "total_protected_positives": 0,
  "tp_gained": 0,
  "tp_lost": 0,
  "fp_gained": 1,
  "fp_removed": 0,
  "tn_gained": 0,
  "tn_lost": 1,
  "fn_gained": 0,
  "fn_lost": 0,
  "recall_delta": 0.0,
  "fpr_delta": 0.03333333333333333,
  "precision_delta": 0.0,
  "f1_delta": 0.0,
  "budget_satisfied": true
}
```

### Verification Findings:
1. **Zero Null Metrics:** No evaluated candidate in `pilot_comparison_report.json` contains `regression_metrics = null`.
2. **Accurate Tracking of Initial False Alarm:** Candidate v1 introduced a false positive on `benign_dev_18002`, which is accurately captured in `fp_gained = 1`, `newly_introduced_fp_ids = ["benign_dev_18002"]`, and `fpr_delta = +0.0333`.
3. **Protected Suite Alignment:** Zero protected positives existed at initialization, so `tp_lost = 0` and `regression_rate = 0.0`.

