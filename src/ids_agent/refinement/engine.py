"""
Refinement engine orchestrator.

Executes closed-loop counterexample-guided rule refinement with regression-aware acceptance.
"""

import copy
from typing import Any, Dict, List, Optional, Tuple

from ..acceptance.policy import AcceptancePolicy
from ..acceptance.protected_suite import ProtectedPositiveSuite
from ..counterexamples.diagnosis import CounterexampleDiagnoser
from ..counterexamples.extraction import CounterexampleExtractor
from ..counterexamples.schemas import Counterexample
from ..counterexamples.selection import CounterexampleSelector
from ..evaluator import evaluate_rule, extract_sid_from_rule
from ..llm import SYSTEM
from ..validator import normalize_sid, validate_rule
from .feedback import FeedbackFormatter
from .history import CandidateHistoryTracker
from .schemas import CandidateRule, RefinementMode


class RefinementEngine:
    """
    Closed-loop refinement engine implementing Phase 4 and Phase 5.
    """

    def __init__(
        self,
        llm,
        rag,
        suricata: str = "suricata",
        acceptance_policy: Optional[AcceptancePolicy] = None,
        history_tracker: Optional[CandidateHistoryTracker] = None,
        max_attack_examples: int = 5,
        max_benign_examples: int = 5,
        max_anchors: int = 3,
        max_prompt_tokens: int = 4000,
        sid_start: int = 9900000,
    ):
        self.llm = llm
        self.rag = rag
        self.suricata = suricata
        self.acceptance_policy = acceptance_policy or AcceptancePolicy(suricata_bin=suricata)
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
        max_iterations: int = 3,
    ) -> Dict[str, Any]:
        """
        Run closed-loop refinement for a seed attack request across max_iterations.
        """
        from ..prompts import generation_prompt

        sid = self._next_sid()
        query = " ".join([
            seed_request.get("method", ""),
            seed_request.get("path", ""),
            seed_request.get("query", ""),
            seed_request.get("body", ""),
        ])
        retrieved = self.rag.retrieve(query) if self.rag else []

        # ====================================================
        # Iteration 0: Initial Rule Generation
        # ====================================================
        gen_prompt = generation_prompt(seed_request, retrieved, sid)
        raw_response = self.llm.chat(SYSTEM, gen_prompt)
        initial_rule = self.llm.extract_rule(raw_response)

        if initial_rule:
            initial_rule = normalize_sid(initial_rule, sid)
            val_res = validate_rule(initial_rule, suricata=self.suricata)
            syntax_valid = val_res.get("valid", False)
            syntax_err = val_res.get("stderr", "")
        else:
            syntax_valid = False
            syntax_err = "Empty rule"

        init_cand = CandidateRule(
            candidate_id=f"cand_v1_{sid}",
            parent_candidate_id=None,
            candidate_version=1,
            sid=sid,
            rule_text=initial_rule or "",
            syntax_valid=syntax_valid,
            evaluation_status="completed" if syntax_valid else "syntax_failed",
            accepted=syntax_valid,
            rejection_reason=None if syntax_valid else f"Initial syntax invalid: {syntax_err}",
            iteration=0,
            refinement_mode=mode.value if hasattr(mode, "value") else str(mode),
            raw_llm_response=raw_response,
            prompt_used=gen_prompt,
        )

        if not syntax_valid:
            self.history_tracker.record_candidate(init_cand)
            return {
                "accepted_rule": None,
                "history": self.history_tracker.get_history(),
                "status": "initial_syntax_failed",
                "iterations_completed": 0,
            }

        # Evaluate initial rule on acceptance partition to establish baseline metrics
        init_acc_metrics = evaluate_rule(
            rule=initial_rule,
            pcap=acceptance_pcap,
            ground_truth=acceptance_requests,
            suricata=self.suricata,
            target_sid=sid,
        )
        init_cand.metrics = init_acc_metrics
        self.history_tracker.record_candidate(init_cand)

        # Register initial successful detections into protected suite
        init_positives = [
            d for d in init_acc_metrics.get("decisions", [])
            if d.get("label") == "malicious" and d.get("alerted", False)
        ]
        self.protected_suite.add_detections(init_positives, rule_version=1, sid=sid)

        current_accepted_rule = init_cand
        current_version = 1

        # If mode is E0 (Zero-Shot), terminate immediately after initial generation
        if mode == RefinementMode.E0_ZERO_SHOT or max_iterations <= 0:
            return {
                "accepted_rule": current_accepted_rule.to_dict(),
                "history": [c.to_dict() for c in self.history_tracker.get_history()],
                "status": "completed",
                "iterations_completed": 0,
            }

        # ====================================================
        # Iterations 1..N: Closed-Loop Refinement
        # ====================================================
        for it in range(1, max_iterations + 1):
            active_rule_text = current_accepted_rule.rule_text

            # 1. Evaluate current accepted rule on discovery partition
            disc_metrics = evaluate_rule(
                rule=active_rule_text,
                pcap=discovery_pcap,
                ground_truth=discovery_requests,
                suricata=self.suricata,
                target_sid=sid,
            )

            # 2. Extract counterexamples
            extracted = self.extractor.extract(
                evaluated_requests=discovery_requests,
                eval_metrics=disc_metrics,
                candidate_rule=active_rule_text,
                candidate_version=current_version,
            )

            # 3. Diagnose counterexamples
            self.diagnoser.diagnose_all(extracted, active_rule_text)

            # 4. Select bounded diverse counterexamples
            selection_result = self.selector.select(extracted)

            # Check stopping condition: perfect detection & 0 FPs
            if not selection_result["missed_attacks"] and not selection_result["benign_false_positives"]:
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
            )

            # 6. Query Qwen 4B
            raw_cand_resp = self.llm.chat(SYSTEM, ref_prompt)
            new_rule = self.llm.extract_rule(raw_cand_resp)

            candidate_version = current_version + 1
            if new_rule:
                new_rule = normalize_sid(new_rule, sid)
                val_res = validate_rule(new_rule, suricata=self.suricata)
                syntax_ok = val_res.get("valid", False)
                err_msg = val_res.get("stderr", "")
            else:
                syntax_ok = False
                err_msg = "Empty rule"

            new_cand = CandidateRule(
                candidate_id=f"cand_v{candidate_version}_{sid}",
                parent_candidate_id=current_accepted_rule.candidate_id,
                candidate_version=candidate_version,
                sid=sid,
                rule_text=new_rule or "",
                syntax_valid=syntax_ok,
                evaluation_status="completed" if syntax_ok else "syntax_failed",
                accepted=False,
                iteration=it,
                refinement_mode=mode.value if hasattr(mode, "value") else str(mode),
                raw_llm_response=raw_cand_resp,
                prompt_used=ref_prompt,
            )

            if not syntax_ok:
                new_cand.rejection_reason = f"Syntax validation failed: {err_msg}"
                self.history_tracker.record_candidate(new_cand)
                # Retain previous accepted rule (incumbent preserved)
                continue

            # 7. Evaluate new candidate on acceptance partition
            cand_acc_metrics = evaluate_rule(
                rule=new_rule,
                pcap=acceptance_pcap,
                ground_truth=acceptance_requests,
                suricata=self.suricata,
                target_sid=sid,
            )
            new_cand.metrics = cand_acc_metrics

            # 8. Decision Gate
            if mode == RefinementMode.E5_DUAL_SIDED_REGRESSION_SAFE:
                decision = self.acceptance_policy.evaluate_candidate(
                    candidate_rule=new_rule,
                    candidate_version=candidate_version,
                    candidate_metrics=cand_acc_metrics,
                    parent_rule=current_accepted_rule.rule_text,
                    parent_version=current_accepted_rule.candidate_version,
                    parent_metrics=current_accepted_rule.metrics,
                    protected_suite=self.protected_suite,
                    expected_request_count=len(acceptance_requests),
                )
                new_cand.accepted = decision.accepted
                new_cand.rejection_reason = "; ".join(decision.reasons) if not decision.accepted else None
                if decision.regression_report:
                    new_cand.regression_metrics = decision.regression_report.to_dict()
            else:
                # Modes E1 - E4: standard metric improvement acceptance without regression gating
                cand_f1 = cand_acc_metrics.get("f1", 0.0)
                parent_f1 = current_accepted_rule.metrics.get("f1", 0.0)
                if cand_f1 >= parent_f1:
                    new_cand.accepted = True
                else:
                    new_cand.accepted = False
                    new_cand.rejection_reason = f"F1 score decreased from {parent_f1:.4f} to {cand_f1:.4f}"

            self.history_tracker.record_candidate(new_cand)

            if new_cand.accepted:
                current_accepted_rule = new_cand
                current_version = candidate_version

        return {
            "accepted_rule": current_accepted_rule.to_dict(),
            "history": [c.to_dict() for c in self.history_tracker.get_history()],
            "status": "completed",
            "iterations_completed": it if 'it' in locals() else 0,
        }
