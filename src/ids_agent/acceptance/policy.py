"""
Acceptance policy and multi-stage evaluation gating module.
"""

from typing import Any, Dict, List, Optional, Tuple

from ..rule_linter import lint_rule
from ..validator import validate_rule
from .comparison import CandidateComparator, ComparisonDeltas
from .decision import AcceptanceDecision
from .protected_suite import ProtectedPositiveSuite
from .regression import RegressionAnalyzer, RegressionReport


class AcceptancePolicy:
    """
    Multi-stage regression-aware acceptance gate for IDS candidates.
    """

    def __init__(
        self,
        max_fpr: float = 0.05,
        max_regression_rate: float = 0.05,
        min_detection_improvement: float = 0.0,
        min_true_positives: int = 1,
        require_suricata_validation: bool = True,
        require_semantic_lint: bool = True,
        require_complete_evaluation: bool = True,
        preserve_incumbent_on_failure: bool = True,
        suricata_bin: str = "suricata",
        suricata_config: Optional[str] = None,
        target_family: Optional[str] = "sql_injection",
        min_target_precision: Optional[float] = None,
    ):
        self.target_family = target_family
        self.min_target_precision = float(min_target_precision) if min_target_precision is not None else None
        self.max_fpr = float(max_fpr)
        self.max_regression_rate = float(max_regression_rate)
        self.min_detection_improvement = float(min_detection_improvement)
        self.min_true_positives = int(min_true_positives)
        self.require_suricata_validation = require_suricata_validation
        self.require_semantic_lint = require_semantic_lint
        self.require_complete_evaluation = require_complete_evaluation
        self.preserve_incumbent_on_failure = preserve_incumbent_on_failure
        self.suricata_bin = suricata_bin
        self.suricata_config = suricata_config

        self.comparator = CandidateComparator()
        self.regression_analyzer = RegressionAnalyzer()

    def evaluate_candidate(
        self,
        candidate_rule: str,
        candidate_version: int,
        candidate_metrics: Dict[str, Any],
        parent_rule: Optional[str] = None,
        parent_version: Optional[int] = None,
        parent_metrics: Optional[Dict[str, Any]] = None,
        protected_suite: Optional[ProtectedPositiveSuite] = None,
        expected_request_count: Optional[int] = None,
        evidence: Optional[Dict[str, Any]] = None,
    ) -> AcceptanceDecision:
        """
        Run multi-stage acceptance gates to decide whether to ACCEPT or REJECT candidate.
        """
        gate_results = {}
        reasons = []

        # ====================================================
        # Gate 0: Semantic Rule Linting (Pre-suricata semantic verification)
        # ====================================================
        if self.require_semantic_lint and candidate_rule:
            lint_res = lint_rule(candidate_rule, evidence=evidence)
            if not lint_res.get("valid", True):
                gate_results["gate0_semantic_lint"] = False
                err_msgs = [f"{e['code']}: {e['explanation']}" for e in lint_res.get("errors", [])]
                reasons.append(f"Semantic linting failed: {'; '.join(err_msgs)}")
                return AcceptanceDecision(
                    accepted=False,
                    status="REJECTED",
                    candidate_version=candidate_version,
                    candidate_sid=candidate_metrics.get("target_sid"),
                    parent_version=parent_version,
                    reasons=reasons,
                    gate_results=gate_results,
                )
            gate_results["gate0_semantic_lint"] = True

        # ====================================================
        # Gate 1: Structural Validity
        # ====================================================
        valid_syntax = True
        syntax_err = ""
        if self.require_suricata_validation and candidate_rule:
            val_res = validate_rule(candidate_rule, suricata=self.suricata_bin, config=self.suricata_config)
            valid_syntax = val_res.get("valid", False)
            syntax_err = val_res.get("stderr", "") or val_res.get("error_type", "")

        if not candidate_rule or not valid_syntax:
            gate_results["gate1_structural_validity"] = False
            reasons.append(f"Structural validation failed: {syntax_err or 'Rule text empty or invalid'}")
            return AcceptanceDecision(
                accepted=False,
                status="REJECTED",
                candidate_version=candidate_version,
                candidate_sid=candidate_metrics.get("target_sid"),
                parent_version=parent_version,
                reasons=reasons,
                gate_results=gate_results,
            )
        gate_results["gate1_structural_validity"] = True

        # ====================================================
        # Gate 2: Evaluation Validity
        # ====================================================
        total_eval = candidate_metrics.get("total", 0)
        eval_failed = candidate_metrics.get("evaluation_failed", False)

        if eval_failed or total_eval == 0:
            gate_results["gate2_evaluation_validity"] = False
            reasons.append("Evaluation infrastructure failure or 0 requests evaluated.")
            return AcceptanceDecision(
                accepted=False,
                status="UNEVALUABLE",
                candidate_version=candidate_version,
                candidate_sid=candidate_metrics.get("target_sid"),
                parent_version=parent_version,
                reasons=reasons,
                gate_results=gate_results,
            )

        if expected_request_count and total_eval != expected_request_count:
            gate_results["gate2_evaluation_validity"] = False
            reasons.append(
                f"Evaluated request count ({total_eval}) does not match expected count ({expected_request_count})."
            )
            return AcceptanceDecision(
                accepted=False,
                status="UNEVALUABLE",
                candidate_version=candidate_version,
                candidate_sid=candidate_metrics.get("target_sid"),
                parent_version=parent_version,
                reasons=reasons,
                gate_results=gate_results,
            )
        gate_results["gate2_evaluation_validity"] = True

        # ====================================================
        # Gate 4: Positive Preservation (Regression Check) - Compute Always
        # ====================================================
        cand_decisions = candidate_metrics.get("decisions", [])
        parent_decisions = parent_metrics.get("decisions", []) if parent_metrics else []

        regression_report = self.regression_analyzer.analyze(
            candidate_decisions=cand_decisions,
            parent_decisions=parent_decisions,
            protected_suite=protected_suite,
        )

        # ====================================================
        # Gate 3: False-Positive Constraint & Non-Vacuity (Stratified Target-Family Aware)
        # ====================================================
        # If target_family is specified and stratified metrics exist, check target_tp
        if self.target_family and "target_tp" in candidate_metrics:
            effective_tp = candidate_metrics.get("target_tp", 0)
            tp_desc = f"target ({self.target_family}) true positives"
        else:
            effective_tp = candidate_metrics.get("tp", 0)
            tp_desc = "true positives"

        cand_alerts = candidate_metrics.get("alerts", 0)
        # Use benign_fpr if stratified, otherwise broad fpr
        if self.target_family and "benign_fpr" in candidate_metrics:
            effective_fpr = candidate_metrics.get("benign_fpr", 0.0)
        else:
            effective_fpr = candidate_metrics.get("fpr", 0.0)

        # Non-vacuous detection requirement: Must detect at least min_true_positives target requests
        if effective_tp < self.min_true_positives:
            gate_results["gate3_non_vacuous_detection"] = False
            reasons.append(
                f"Candidate achieves {effective_tp} {tp_desc} (alerts={cand_alerts}), "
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

        if effective_fpr > self.max_fpr:
            gate_results["gate3_false_positive_constraint"] = False
            reasons.append(f"False-positive rate {effective_fpr:.4f} exceeds budget {self.max_fpr:.4f}.")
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
        gate_results["gate3_false_positive_constraint"] = True

        # Gate 3b: Target Precision Constraint (safeguard against excessive non-target alerts)
        cand_target_precision = candidate_metrics.get("target_precision")
        if self.min_target_precision is not None and cand_target_precision is not None:
            if cand_target_precision < self.min_target_precision:
                gate_results["gate3b_target_precision_constraint"] = False
                reasons.append(
                    f"Target precision {cand_target_precision:.4f} fails minimum threshold "
                    f"({self.min_target_precision:.4f}) due to non-target or benign false alerts."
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
        gate_results["gate3b_target_precision_constraint"] = True

        if regression_report.regression_rate > self.max_regression_rate:
            gate_results["gate4_positive_preservation"] = False
            reasons.append(
                f"Regression rate {regression_report.regression_rate:.4f} "
                f"({regression_report.regression_count} lost detections) "
                f"exceeds allowance {self.max_regression_rate:.4f}."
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
        gate_results["gate4_positive_preservation"] = True

        # ====================================================
        # Gate 5: Generalization Improvement Check
        # ====================================================
        comparison = self.comparator.compare(candidate_metrics, parent_metrics)

        if parent_metrics:
            cand_tpr = candidate_metrics.get("tpr", 0.0)
            parent_tpr = parent_metrics.get("tpr", 0.0)
            cand_f1 = candidate_metrics.get("f1", 0.0)
            parent_f1 = parent_metrics.get("f1", 0.0)

            # Check if strictly worse
            if comparison.is_strictly_worse:
                gate_results["gate5_generalization_improvement"] = False
                reasons.append(
                    f"Candidate is strictly worse (TPR delta: {comparison.delta_tpr:.4f}, FPR delta: {comparison.delta_fpr:.4f})."
                )
                return AcceptanceDecision(
                    accepted=False,
                    status="REJECTED",
                    candidate_version=candidate_version,
                    candidate_sid=candidate_metrics.get("target_sid"),
                    parent_version=parent_version,
                    reasons=reasons,
                    gate_results=gate_results,
                    comparison_deltas=comparison,
                    regression_report=regression_report,
                )

            # Check for improvement over parent
            has_improvement = (
                comparison.delta_tpr >= self.min_detection_improvement
                and (comparison.delta_tpr > 0.0 or comparison.delta_fpr < 0.0 or comparison.delta_f1 > 0.0)
            )

            if not has_improvement:
                # Check for equal performance / tie
                tie_choice = self.comparator.break_tie(
                    cand_regression_count=regression_report.regression_count,
                    cand_fpr=effective_fpr,
                    cand_tpr=cand_tpr,
                    parent_regression_count=0,
                    parent_fpr=parent_metrics.get("fpr", 0.0),
                    parent_tpr=parent_tpr,
                )
                if tie_choice == "parent":
                    gate_results["gate5_generalization_improvement"] = False
                    reasons.append("No measurable improvement over parent; incumbent retained.")
                    return AcceptanceDecision(
                        accepted=False,
                        status="TIED",
                        candidate_version=candidate_version,
                        candidate_sid=candidate_metrics.get("target_sid"),
                        parent_version=parent_version,
                        reasons=reasons,
                        gate_results=gate_results,
                        comparison_deltas=comparison,
                        regression_report=regression_report,
                    )
        gate_results["gate5_generalization_improvement"] = True

        # ====================================================
        # Gate 6: Candidate Accepted
        # ====================================================
        gate_results["gate6_acceptance_approved"] = True
        reasons.append("All regression-aware acceptance criteria satisfied.")

        # Update protected suite if accepted (protect only target_family positives if stratified)
        if protected_suite:
            positives = [
                d for d in cand_decisions
                if d.get("label") == "malicious" and d.get("alerted", False)
                and (not self.target_family or d.get("attack_family") == self.target_family)
            ]
            protected_suite.add_detections(
                positives,
                rule_version=candidate_version,
                sid=candidate_metrics.get("target_sid"),
            )

        return AcceptanceDecision(
            accepted=True,
            status="ACCEPTED",
            candidate_version=candidate_version,
            candidate_sid=candidate_metrics.get("target_sid"),
            parent_version=parent_version,
            reasons=reasons,
            gate_results=gate_results,
            comparison_deltas=comparison,
            regression_report=regression_report,
        )
