# Step 6.9 Diagnostic: Candidate Promotion, Incumbent Integrity, and Regression Accounting Audit

## 1. Executive Summary

This diagnostic audits the lifecycle changes made to Candidate Promotion, Incumbent Integrity, and Regression Accounting in Step 6.9. These architectural corrections resolve the discrepancies identified in Step 6.8:
1. Vacuous zero regression reports for unparented candidates.
2. Incumbent overwrite by semantically identical no-op mutations.
3. Ambiguity in post-refinement generalization evaluation reporting.

---

## 2. Part A Audit: Candidate Promotion and Incumbent Integrity

### 2.1 Explicit Promotion State Semantics
Each candidate now carries explicit, structured metadata tracking its relationship to the active incumbent:

- `incumbent_candidate_id`: ID of the active incumbent after evaluation of this candidate.
- `candidate_promoted`: Boolean indicating whether this candidate was promoted to incumbent.
- `incumbent_retained`: Boolean indicating whether the previous incumbent was retained.
- `promotion_status`: Categorical descriptor of the transition:
  - `"promoted_initial_incumbent"`: Candidate v1 met all acceptance criteria on discovery traffic.
  - `"rejected_on_discovery"`: Candidate v1 failed acceptance criteria; no incumbent established.
  - `"promoted_bootstrap_incumbent"`: Subsequent candidate in bootstrap mode became the first incumbent.
  - `"promoted_new_incumbent"`: Subsequent candidate improved over the incumbent and replaced it.
  - `"rejected_retained_incumbent"`: Subsequent candidate failed acceptance or did not improve; incumbent retained.
  - `"no_op_retained_incumbent"`: Subsequent candidate was a semantic no-op duplicate; incumbent retained.

### 2.2 Protection Against No-Op Incumbent Displacement
In Step 6.8, a candidate that duplicated the incumbent's semantic fingerprint was occasionally re-recorded as accepted, resetting incumbent history.
In Step 6.9:
```python
if is_noop:
    new_cand.accepted = False
    new_cand.candidate_promoted = False
    new_cand.incumbent_retained = True
    new_cand.promotion_status = "no_op_retained_incumbent"
    new_cand.incumbent_candidate_id = current_accepted_rule.candidate_id
    new_cand.rejection_reason = f"No-op mutation repeating incumbent {current_accepted_rule.candidate_id}; incumbent retained."
```
This guarantees that `current_accepted_rule` is never modified by a no-op candidate, ensuring incumbent stability across refinement iterations.

---

## 3. Part E Audit: Regression Accounting for Unparented Candidates

### 3.1 Prior Defect
In Step 6.8, unparented candidates (such as Candidate v1 or bootstrap candidates generated without an active incumbent) were assigned either empty or vacuous zero regression values, causing misleading claims of "0% regression".

### 3.2 Corrected Specification
For any candidate evaluated without an established parent/incumbent:
```python
new_cand.regression_metrics = {
    "comparison_status": "not_applicable_no_parent",
    "compared_to_candidate_id": None,
    "tp_gained": None,
    "tp_lost": None,
    "fp_gained": None,
    "fp_removed": None,
    "regression_rate": None,
    "budget_satisfied": None,
}
```
When evaluated against an existing incumbent parent:
```python
rep_dict["comparison_status"] = "paired_comparison_with_parent"
rep_dict["compared_to_candidate_id"] = current_accepted_rule.candidate_id
new_cand.regression_metrics = rep_dict
```

---

## 4. Evaluation Accounting Reconciliation

Post-refinement validation labels are now strictly partitioned:
1. `generalization_validation_of_accepted_incumbent`: Applied only when a valid incumbent was accepted and frozen for generalization validation.
2. `diagnostic_validation_of_terminal_candidate`: Applied when no incumbent was accepted, and the terminal candidate was evaluated solely for diagnostic characterization.
3. `not_evaluated_no_candidate`: Applied when no evaluable candidate exists.

All changes have been verified by unit tests in `test/test_bootstrap_refinement.py` with 100% pass rate.

