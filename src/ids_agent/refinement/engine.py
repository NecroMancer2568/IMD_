"""
Refinement engine orchestrator.

Executes closed-loop counterexample-guided rule refinement with regression-aware acceptance.
"""

import copy
import re
from typing import Any, Dict, List, Optional, Tuple

from ..acceptance.policy import AcceptancePolicy
from ..acceptance.protected_suite import ProtectedPositiveSuite
from ..counterexamples.diagnosis import CounterexampleDiagnoser
from ..counterexamples.extraction import CounterexampleExtractor
from ..counterexamples.schemas import Counterexample
from ..counterexamples.selection import CounterexampleSelector
from ..evaluator import evaluate_rule, extract_sid_from_rule
from ..llm import SYSTEM
from ..rule_linter import lint_rule
from ..validator import normalize_sid, validate_rule
from .feedback import FeedbackFormatter
from .history import CandidateHistoryTracker
from .schemas import CandidateRule, RefinementMode


def compute_rule_semantic_fingerprint(rule_text: str) -> str:
    """
    Computes a canonical semantic fingerprint of a Suricata rule by stripping
    non-semantic metadata (sid, rev, msg) and normalizing whitespace and clause order.
    """
    if not rule_text or "(" not in rule_text or ")" not in rule_text:
        return ""
    m = re.search(r"\((.*)\)", rule_text, flags=re.DOTALL)
    if not m:
        return ""
    body = m.group(1)
    clauses = [c.strip() for c in body.split(";") if c.strip()]
    filtered = []
    for c in clauses:
        low = c.lower()
        if low.startswith("sid:") or low.startswith("rev:") or low.startswith("msg:"):
            continue
        filtered.append(re.sub(r"\s+", " ", c).strip())
    filtered.sort()
    header_m = re.match(r"^\s*([^(]+)", rule_text)
    header = re.sub(r"\s+", " ", header_m.group(1)).strip().lower() if header_m else ""
    return f"{header} | " + "; ".join(filtered)


class RefinementEngine:
    """
    Closed-loop refinement engine implementing Phase 4 and Phase 5.
    """

    def __init__(
        self,
        llm,
        rag,
        suricata: str = "suricata",
        suricata_config: Optional[str] = None,
        acceptance_policy: Optional[AcceptancePolicy] = None,
        history_tracker: Optional[CandidateHistoryTracker] = None,
        max_attack_examples: int = 5,
        max_benign_examples: int = 5,
        max_anchors: int = 3,
        max_prompt_tokens: int = 4000,
        max_initial_lint_retries: int = 2,
        sid_start: int = 9900000,
        target_family: Optional[str] = None,
    ):
        self.llm = llm
        self.rag = rag
        self.suricata = suricata
        self.suricata_config = suricata_config
        self.max_initial_lint_retries = max_initial_lint_retries
        self.target_family = target_family
        if acceptance_policy is not None:
            self.acceptance_policy = acceptance_policy
            if getattr(self.acceptance_policy, "suricata_config", None) is None and suricata_config is not None:
                self.acceptance_policy.suricata_config = suricata_config
        else:
            self.acceptance_policy = AcceptancePolicy(
                suricata_bin=suricata,
                suricata_config=suricata_config,
                target_family=target_family,
            )
        self.history_tracker = history_tracker or CandidateHistoryTracker()
        self.sid_counter = sid_start

        self.extractor = CounterexampleExtractor(strict_holdout_guard=True)
        self.diagnoser = CounterexampleDiagnoser()
        self.selector = CounterexampleSelector(
            max_attack_examples=max_attack_examples,
            max_benign_examples=max_benign_examples,
            max_successful_anchors=max_anchors,
            max_prompt_tokens=max_prompt_tokens,
            deduplicate=True,
        )
        self.protected_suite = ProtectedPositiveSuite()

    def _next_sid(self) -> int:
        self.sid_counter += 1
        return self.sid_counter

    def run_refinement(
        self,
        seed_request: Dict[str, Any],
        discovery_requests: List[Dict[str, Any]],
        discovery_pcap: str,
        acceptance_requests: List[Dict[str, Any]],
        acceptance_pcap: str,
        mode: RefinementMode = RefinementMode.E5_DUAL_SIDED_REGRESSION_SAFE,
        max_iterations: int = 5,
    ) -> Dict[str, Any]:
        """
        Run closed-loop refinement for a seed attack request across max_iterations.
        """
        from ..prompts import (
            generation_prompt,
            initial_lint_correction_prompt,
            initial_syntax_correction_prompt,
        )

        sid = self._next_sid()
        query = " ".join([
            seed_request.get("method", ""),
            seed_request.get("path", ""),
            seed_request.get("query", ""),
            seed_request.get("body", ""),
        ])
        retrieved = self.rag.retrieve(query) if self.rag else []

        # Track latest lint result across iterations to feed back to LLM
        latest_lint_result: Optional[Dict[str, Any]] = None

        # ====================================================
        # Iteration 0: Initial Rule Generation with Bounded Lint/Syntax Recovery
        # ====================================================
        gen_prompt = generation_prompt(seed_request, retrieved, sid)
        curr_prompt = gen_prompt
        raw_response = self.llm.chat(SYSTEM, curr_prompt)
        initial_rule = self.llm.extract_rule(raw_response)

        init_cand_accepted = False
        rejection_reason = None
        syntax_valid = None
        syntax_status = "not_run"
        eval_status = "not_run_lint_blocked"
        lint_report: Optional[Dict[str, Any]] = None
        accepted_initial_cand: Optional[CandidateRule] = None

        current_cand_version = 1
        parent_cand_id = None

        for retry in range(self.max_initial_lint_retries + 1):
            cand_id = f"cand_v{current_cand_version}_{sid}"

            if not initial_rule:
                lint_report = {"valid": False, "errors": [{"code": "EMPTY_RULE", "explanation": "Empty rule extracted."}]}
                syntax_valid = None
                syntax_status = "not_run"
                eval_status = "not_run_lint_blocked"
                rejection_reason = "Empty rule extracted"
                lint_valid = False
            else:
                initial_rule = normalize_sid(initial_rule, sid)
                # Gate 0: Semantic Rule Linter
                lint_report = lint_rule(initial_rule, evidence=seed_request)
                latest_lint_result = lint_report
                lint_valid = lint_report.get("valid", False)

                if not lint_valid:
                    syntax_valid = None
                    syntax_status = "not_run"
                    eval_status = "not_run_lint_blocked"
                    err_msgs = [f"{e['code']}: {e['explanation']}" for e in lint_report.get("errors", [])]
                    rejection_reason = f"Semantic linting failed: {'; '.join(err_msgs)}"
                else:
                    # Gate 1: Suricata Syntax Validation
                    val_res = validate_rule(initial_rule, suricata=self.suricata, config=self.suricata_config)
                    syntax_ok = val_res.get("valid", False)
                    syntax_err = val_res.get("stderr", "")
                    if syntax_ok:
                        syntax_valid = True
                        syntax_status = "completed"
                        eval_status = "completed"
                        init_cand_accepted = True
                        rejection_reason = None
                    else:
                        syntax_valid = False
                        syntax_status = "failed"
                        eval_status = "syntax_failed"
                        rejection_reason = f"Initial syntax invalid: {syntax_err}"

            cand = CandidateRule(
                candidate_id=cand_id,
                parent_candidate_id=parent_cand_id,
                candidate_version=current_cand_version,
                sid=sid,
                rule_text=initial_rule or "",
                syntax_valid=syntax_valid,
                syntax_validation_status=syntax_status,
                evaluation_status=eval_status,
                accepted=init_cand_accepted,
                rejection_reason=rejection_reason,
                iteration=0,
                refinement_mode=mode.value if hasattr(mode, "value") else str(mode),
                raw_llm_response=raw_response,
                prompt_used=curr_prompt,
                lint_report=lint_report,
                retry_attempt=retry,
                is_bootstrap=False,
                candidate_semantic_fingerprint=compute_rule_semantic_fingerprint(initial_rule or ""),
                is_no_op_mutation=False,
                evaluation_partition="acceptance" if init_cand_accepted else None,
                feedback_source_partition=None,
            )

            if init_cand_accepted:
                accepted_initial_cand = cand
                break
            else:
                # Record failed attempt into candidate history
                self.history_tracker.record_candidate(cand)

                # If retries remain within the shared budget, invoke corrective recovery
                if retry < self.max_initial_lint_retries:
                    if not lint_valid:
                        # Gate 0 Failure: Semantic lint recovery
                        curr_prompt = initial_lint_correction_prompt(
                            request=seed_request,
                            candidate_rule=initial_rule or "",
                            lint_report=lint_report or {},
                            sid=sid,
                            retry_idx=retry + 1,
                        )
                    else:
                        # Gate 1 Failure: Suricata syntax recovery
                        curr_prompt = initial_syntax_correction_prompt(
                            request=seed_request,
                            candidate_rule=initial_rule or "",
                            syntax_error=syntax_err or "",
                            sid=sid,
                            retry_idx=retry + 1,
                        )

                    parent_cand_id = cand_id
                    current_cand_version += 1
                    raw_response = self.llm.chat(SYSTEM, curr_prompt)
                    initial_rule = self.llm.extract_rule(raw_response)
                else:
                    # Retries exhausted
                    break

        if not init_cand_accepted or accepted_initial_cand is None:
            return {
                "accepted_rule": None,
                "history": self.history_tracker.get_history(),
                "status": "initial_semantic_failed" if not lint_valid else "initial_syntax_failed",
                "iterations_completed": 0,
            }

        init_cand = accepted_initial_cand

        # 1. Evaluate initial rule on discovery partition for baseline empirical discovery metrics
        init_disc_metrics = evaluate_rule(
            rule=init_cand.rule_text,
            pcap=discovery_pcap,
            ground_truth=discovery_requests,
            suricata=self.suricata,
            config=self.suricata_config,
            target_sid=sid,
        )
        init_cand.discovery_metrics = init_disc_metrics
        init_cand.discovery_evaluation_status = "completed"
        init_cand.feedback_source_partition = "discovery"
        init_cand.discovery_request_ids = [
            r.get("dataset_id") or r.get("request_id") for r in discovery_requests
        ]
        init_cand.discovery_false_positive_ids = [
            d.get("dataset_id") or d.get("request_id") for d in init_disc_metrics.get("decisions", [])
            if d.get("decision") == "FP"
        ]
        init_cand.discovery_false_negative_ids = [
            d.get("dataset_id") or d.get("request_id") for d in init_disc_metrics.get("decisions", [])
            if d.get("decision") == "FN"
        ]

        # Use discovery metrics for candidate metrics during development refinement
        init_cand.metrics = init_disc_metrics
        init_cand.evaluation_partition = "discovery"

        # Non-vacuity & acceptance validation for initial incumbent on discovery data
        init_decision = self.acceptance_policy.evaluate_candidate(
            candidate_rule=init_cand.rule_text,
            candidate_version=init_cand.candidate_version,
            candidate_metrics=init_disc_metrics,
            parent_rule=None,
            parent_version=None,
            parent_metrics=None,
            protected_suite=None,
            expected_request_count=len(discovery_requests),
            evidence=seed_request,
        )

        current_accepted_rule: Optional[CandidateRule] = None
        current_version: int = init_cand.candidate_version

        if not init_decision.accepted:
            init_cand.accepted = False
            init_cand.candidate_promoted = False
            init_cand.incumbent_retained = False
            init_cand.promotion_status = "rejected_on_discovery"
            init_cand.incumbent_candidate_id = None
            init_cand.rejection_reason = f"Initial candidate rejected on discovery data: {'; '.join(init_decision.reasons)}"
            init_cand.regression_metrics = {
                "comparison_status": "not_applicable_no_parent",
                "compared_to_candidate_id": None,
                "tp_gained": None,
                "tp_lost": None,
                "fp_gained": None,
                "fp_removed": None,
                "regression_rate": None,
                "budget_satisfied": None,
            }
            self.history_tracker.record_candidate(init_cand)

            # If mode is E0 (Zero-Shot), terminate immediately without refinement
            if mode == RefinementMode.E0_ZERO_SHOT or max_iterations <= 0:
                return {
                    "accepted_rule": None,
                    "history": [c.to_dict() for c in self.history_tracker.get_history()],
                    "status": "no_valid_incumbent",
                    "iterations_completed": 0,
                }
            # For E1-E5, do NOT terminate; proceed into bootstrap refinement
        else:
            init_cand.accepted = True
            init_cand.candidate_promoted = True
            init_cand.incumbent_retained = False
            init_cand.promotion_status = "promoted_initial_incumbent"
            init_cand.incumbent_candidate_id = init_cand.candidate_id
            init_cand.regression_metrics = {
                "comparison_status": "not_applicable_no_parent",
                "compared_to_candidate_id": None,
                "tp_gained": None,
                "tp_lost": None,
                "fp_gained": None,
                "fp_removed": None,
                "regression_rate": None,
                "budget_satisfied": None,
            }
            self.history_tracker.record_candidate(init_cand)

            # Register initial successful detections into protected suite
            init_positives = [
                d for d in init_disc_metrics.get("decisions", [])
                if d.get("label") == "malicious" and d.get("alerted", False)
            ]
            self.protected_suite.add_detections(init_positives, rule_version=init_cand.candidate_version, sid=sid)

            current_accepted_rule = init_cand
            current_version = init_cand.candidate_version

            # If mode is E0, terminate successfully with accepted rule
            if mode == RefinementMode.E0_ZERO_SHOT or max_iterations <= 0:
                return {
                    "accepted_rule": current_accepted_rule.to_dict(),
                    "history": [c.to_dict() for c in self.history_tracker.get_history()],
                    "status": "completed",
                    "iterations_completed": 0,
                }

        # Reference candidate for refinement prompts (either incumbent or last evaluated candidate)
        last_evaluated_rule = init_cand
        iterations_executed = 0
        latest_syntax_error: Optional[str] = None
        latest_was_noop: bool = False
        consecutive_noop_count: int = 0
        final_termination_status: Optional[str] = None

        # ====================================================
        # Iterations 1..N: Closed-Loop Refinement (E1 - E5)
        # ====================================================
        for it in range(1, max_iterations + 1):
            iterations_executed = it
            is_bootstrap = (current_accepted_rule is None)
            reference_cand = current_accepted_rule if current_accepted_rule is not None else last_evaluated_rule
            active_rule_text = reference_cand.rule_text

            # 1. Evaluate reference rule on discovery partition for empirical feedback
            disc_metrics = evaluate_rule(
                rule=active_rule_text,
                pcap=discovery_pcap,
                ground_truth=discovery_requests,
                suricata=self.suricata,
                config=self.suricata_config,
                target_sid=sid,
            )

            # 2. Extract counterexamples (stratified by target_family if configured)
            extracted = self.extractor.extract(
                evaluated_requests=discovery_requests,
                eval_metrics=disc_metrics,
                candidate_rule=active_rule_text,
                candidate_version=reference_cand.candidate_version,
                target_family=self.target_family,
            )

            # 3. Diagnose counterexamples
            self.diagnoser.diagnose_all(extracted, active_rule_text)

            # 4. Select bounded diverse counterexamples
            selection_result = self.selector.select(extracted)

            # Check stopping condition only if valid incumbent already exists
            if not is_bootstrap and not selection_result["missed_attacks"] and not selection_result["benign_false_positives"]:
                break

            # 5. Format prompt according to experimental mode
            ref_prompt = FeedbackFormatter.format_prompt(
                mode=mode,
                request=seed_request,
                current_rule=active_rule_text,
                retrieved_rules=retrieved,
                sid=sid,
                iteration=it,
                eval_metrics=disc_metrics,
                counterexamples=selection_result,
                lint_result=latest_lint_result if (latest_lint_result and not latest_lint_result.get("valid")) else None,
                rejection_reason=reference_cand.rejection_reason if is_bootstrap else None,
                syntax_error=latest_syntax_error,
                no_op_mutation=latest_was_noop,
                is_bootstrap=is_bootstrap,
            )

            # Reset transient prompt feedback flags
            latest_syntax_error = None
            latest_was_noop = False

            # 6. Query LLM
            raw_cand_resp = self.llm.chat(SYSTEM, ref_prompt)
            new_rule = self.llm.extract_rule(raw_cand_resp)

            candidate_version = current_version + 1
            cand_lint_report: Optional[Dict[str, Any]] = None
            cand_lint_valid = False
            syntax_val: Optional[bool] = None
            syntax_status = "not_run"
            eval_stat = "not_run_lint_blocked"
            err_msg = ""
            cand_fingerprint = ""
            is_noop = False

            if new_rule:
                new_rule = normalize_sid(new_rule, sid)
                cand_fingerprint = compute_rule_semantic_fingerprint(new_rule)
                ref_fingerprint = reference_cand.candidate_semantic_fingerprint or compute_rule_semantic_fingerprint(reference_cand.rule_text)
                if cand_fingerprint and ref_fingerprint and cand_fingerprint == ref_fingerprint:
                    is_noop = True
                    latest_was_noop = True
                    consecutive_noop_count += 1
                else:
                    consecutive_noop_count = 0

                # Gate 0: Semantic Linting Gate
                cand_lint_report = lint_rule(new_rule, evidence=seed_request)
                cand_lint_valid = cand_lint_report.get("valid", False)
                latest_lint_result = cand_lint_report

                if not cand_lint_valid:
                    err_msgs = [f"{e['code']}: {e['explanation']}" for e in cand_lint_report.get("errors", [])]
                    err_msg = f"Semantic linting failed: {'; '.join(err_msgs)}"
                    syntax_val = None
                    syntax_status = "not_run"
                    eval_stat = "not_run_lint_blocked"
                else:
                    # Gate 1: Suricata Syntax Validation
                    val_res = validate_rule(new_rule, suricata=self.suricata, config=self.suricata_config)
                    syntax_ok = val_res.get("valid", False)
                    syntax_err = val_res.get("stderr", "")
                    if syntax_ok:
                        syntax_val = True
                        syntax_status = "completed"
                        eval_stat = "completed"
                    else:
                        syntax_val = False
                        syntax_status = "failed"
                        eval_stat = "syntax_failed"
                        err_msg = f"Syntax validation failed: {syntax_err}"
                        latest_syntax_error = syntax_err
            else:
                syntax_val = None
                syntax_status = "not_run"
                eval_stat = "not_run_lint_blocked"
                err_msg = "Empty rule"

            new_cand = CandidateRule(
                candidate_id=f"cand_v{candidate_version}_{sid}",
                parent_candidate_id=reference_cand.candidate_id,
                candidate_version=candidate_version,
                sid=sid,
                rule_text=new_rule or "",
                syntax_valid=syntax_val,
                syntax_validation_status=syntax_status,
                evaluation_status=eval_stat,
                accepted=False,
                rejection_reason=err_msg if not (syntax_val and cand_lint_valid) else None,
                iteration=it,
                refinement_mode=mode.value if hasattr(mode, "value") else str(mode),
                raw_llm_response=raw_cand_resp,
                prompt_used=ref_prompt,
                lint_report=cand_lint_report,
                is_bootstrap=is_bootstrap,
                candidate_semantic_fingerprint=cand_fingerprint,
                is_no_op_mutation=is_noop,
                consecutive_no_op_count=consecutive_noop_count,
                feedback_source_partition="discovery",
            )

            current_version = candidate_version

            if not (syntax_val and cand_lint_valid):
                self.history_tracker.record_candidate(new_cand)
                last_evaluated_rule = new_cand
                if consecutive_noop_count >= 2:
                    final_termination_status = "refinement_stalled_noop"
                    break
                continue

            # 7. Evaluate candidate on discovery partition for candidate iteration and acceptance
            cand_disc_metrics = evaluate_rule(
                rule=new_rule,
                pcap=discovery_pcap,
                ground_truth=discovery_requests,
                suricata=self.suricata,
                config=self.suricata_config,
                target_sid=sid,
            )
            new_cand.discovery_metrics = cand_disc_metrics
            new_cand.discovery_evaluation_status = "completed"
            new_cand.discovery_request_ids = [
                r.get("dataset_id") or r.get("request_id") for r in discovery_requests
            ]
            new_cand.discovery_false_positive_ids = [
                d.get("dataset_id") or d.get("request_id") for d in cand_disc_metrics.get("decisions", [])
                if d.get("decision") == "FP"
            ]
            new_cand.discovery_false_negative_ids = [
                d.get("dataset_id") or d.get("request_id") for d in cand_disc_metrics.get("decisions", [])
                if d.get("decision") == "FN"
            ]
            new_cand.metrics = cand_disc_metrics
            new_cand.evaluation_partition = "discovery"

            # 8. Decision Gate on Discovery Data
            if is_bootstrap:
                # Bootstrap evaluation: evaluate against null parent on discovery data
                decision = self.acceptance_policy.evaluate_candidate(
                    candidate_rule=new_rule,
                    candidate_version=candidate_version,
                    candidate_metrics=cand_disc_metrics,
                    parent_rule=None,
                    parent_version=None,
                    parent_metrics=None,
                    protected_suite=None,
                    expected_request_count=len(discovery_requests),
                    evidence=seed_request,
                )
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
                new_cand.accepted = decision.accepted
                if not decision.accepted:
                    new_cand.candidate_promoted = False
                    new_cand.incumbent_retained = False
                    new_cand.promotion_status = "rejected_on_discovery"
                    new_cand.incumbent_candidate_id = None
                    new_cand.rejection_reason = f"Bootstrap candidate rejected on discovery data: {'; '.join(decision.reasons)}"
                else:
                    new_cand.candidate_promoted = True
                    new_cand.incumbent_retained = False
                    new_cand.promotion_status = "promoted_bootstrap_incumbent"
                    new_cand.incumbent_candidate_id = new_cand.candidate_id
                    new_cand.rejection_reason = None
            else:
                # Normal refinement: evaluate against established discovery incumbent
                decision = self.acceptance_policy.evaluate_candidate(
                    candidate_rule=new_rule,
                    candidate_version=candidate_version,
                    candidate_metrics=cand_disc_metrics,
                    parent_rule=current_accepted_rule.rule_text,
                    parent_version=current_accepted_rule.candidate_version,
                    parent_metrics=current_accepted_rule.metrics,
                    protected_suite=self.protected_suite if mode == RefinementMode.E5_DUAL_SIDED_REGRESSION_SAFE else None,
                    expected_request_count=len(discovery_requests),
                    evidence=seed_request,
                )
                if decision.regression_report:
                    rep_dict = decision.regression_report.to_dict()
                    rep_dict["comparison_status"] = "paired_comparison_with_parent"
                    rep_dict["compared_to_candidate_id"] = current_accepted_rule.candidate_id
                    new_cand.regression_metrics = rep_dict

                # Check if this candidate is a no-op of the incumbent
                if is_noop:
                    new_cand.accepted = False
                    new_cand.candidate_promoted = False
                    new_cand.incumbent_retained = True
                    new_cand.promotion_status = "no_op_retained_incumbent"
                    new_cand.incumbent_candidate_id = current_accepted_rule.candidate_id
                    new_cand.rejection_reason = f"No-op mutation repeating incumbent {current_accepted_rule.candidate_id}; incumbent retained."
                else:
                    if mode == RefinementMode.E5_DUAL_SIDED_REGRESSION_SAFE:
                        new_cand.accepted = decision.accepted
                        if not decision.accepted:
                            new_cand.candidate_promoted = False
                            new_cand.incumbent_retained = True
                            new_cand.promotion_status = "rejected_retained_incumbent"
                            new_cand.incumbent_candidate_id = current_accepted_rule.candidate_id
                            new_cand.rejection_reason = "; ".join(decision.reasons)
                        else:
                            new_cand.candidate_promoted = True
                            new_cand.incumbent_retained = False
                            new_cand.promotion_status = "promoted_new_incumbent"
                            new_cand.incumbent_candidate_id = new_cand.candidate_id
                            new_cand.rejection_reason = None
                    else:
                        # Modes E1 - E4: standard metric improvement acceptance on discovery data
                        if not decision.gate_results.get("gate0_semantic_lint", True) or \
                           not decision.gate_results.get("gate1_structural_validity", True) or \
                           not decision.gate_results.get("gate2_evaluation_validity", True) or \
                           not decision.gate_results.get("gate3_non_vacuous_detection", True) or \
                           not decision.gate_results.get("gate3_false_positive_constraint", True):
                            new_cand.accepted = False
                            new_cand.candidate_promoted = False
                            new_cand.incumbent_retained = True
                            new_cand.promotion_status = "rejected_retained_incumbent"
                            new_cand.incumbent_candidate_id = current_accepted_rule.candidate_id
                            new_cand.rejection_reason = "; ".join(decision.reasons)
                        else:
                            cand_f1 = cand_disc_metrics.get("f1", 0.0)
                            parent_f1 = current_accepted_rule.metrics.get("f1", 0.0) if current_accepted_rule.metrics else 0.0
                            cand_tp = cand_disc_metrics.get("tp", 0)
                            parent_tp = current_accepted_rule.metrics.get("tp", 0) if current_accepted_rule.metrics else 0
                            if cand_tp < parent_tp:
                                new_cand.accepted = False
                                new_cand.candidate_promoted = False
                                new_cand.incumbent_retained = True
                                new_cand.promotion_status = "rejected_retained_incumbent"
                                new_cand.incumbent_candidate_id = current_accepted_rule.candidate_id
                                new_cand.rejection_reason = f"Detection count decreased from {parent_tp} to {cand_tp}"
                            elif cand_f1 >= parent_f1 and (cand_f1 > parent_f1 or cand_disc_metrics.get("fpr", 0.0) <= current_accepted_rule.metrics.get("fpr", 1.0)):
                                new_cand.accepted = True
                                new_cand.candidate_promoted = True
                                new_cand.incumbent_retained = False
                                new_cand.promotion_status = "promoted_new_incumbent"
                                new_cand.incumbent_candidate_id = new_cand.candidate_id
                                new_cand.rejection_reason = None
                            else:
                                new_cand.accepted = False
                                new_cand.candidate_promoted = False
                                new_cand.incumbent_retained = True
                                new_cand.promotion_status = "rejected_retained_incumbent"
                                new_cand.incumbent_candidate_id = current_accepted_rule.candidate_id
                                new_cand.rejection_reason = f"No F1 or FPR improvement (parent F1={parent_f1:.4f}, cand F1={cand_f1:.4f})"

            self.history_tracker.record_candidate(new_cand)
            last_evaluated_rule = new_cand

            if new_cand.accepted and new_cand.candidate_promoted:
                # Install new candidate as discovery incumbent
                current_accepted_rule = new_cand
                # Register detections in protected positive suite
                new_positives = [
                    d for d in cand_disc_metrics.get("decisions", [])
                    if d.get("label") == "malicious" and d.get("alerted", False)
                ]
                self.protected_suite.add_detections(new_positives, rule_version=new_cand.candidate_version, sid=sid)

            if consecutive_noop_count >= 2:
                final_termination_status = "refinement_stalled_noop"
                break

        # ====================================================
        # Post-Refinement: Independent Generalization-Validation Evaluation
        # One-time evaluation of the frozen final candidate/incumbent
        # ====================================================
        frozen_rule_cand = current_accepted_rule if current_accepted_rule is not None else last_evaluated_rule
        if frozen_rule_cand and frozen_rule_cand.rule_text and acceptance_pcap and acceptance_requests:
            gen_val_metrics = evaluate_rule(
                rule=frozen_rule_cand.rule_text,
                pcap=acceptance_pcap,
                ground_truth=acceptance_requests,
                suricata=self.suricata,
                config=self.suricata_config,
                target_sid=sid,
            )
            frozen_rule_cand.generalization_validation_metrics = gen_val_metrics
            if current_accepted_rule is not None:
                frozen_rule_cand.generalization_validation_status = "generalization_validation_of_accepted_incumbent"
            else:
                frozen_rule_cand.generalization_validation_status = "diagnostic_validation_of_terminal_candidate"
            frozen_rule_cand.acceptance_metrics = gen_val_metrics

        if final_termination_status is None:
            final_termination_status = "completed" if current_accepted_rule is not None else "no_valid_incumbent"

        return {
            "accepted_rule": current_accepted_rule.to_dict() if current_accepted_rule else None,
            "history": [c.to_dict() for c in self.history_tracker.get_history()],
            "status": final_termination_status,
            "iterations_completed": iterations_executed,
        }
