"""
Schemas and enums for rule refinement and candidate tracking.
"""

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional


class RefinementMode(str, Enum):
    E0_ZERO_SHOT = "E0"
    E1_BASELINE_FEEDBACK = "E1"
    E2_ATTACK_COUNTEREXAMPLES = "E2"
    E3_BENIGN_COUNTEREXAMPLES = "E3"
    E4_DUAL_SIDED_COUNTEREXAMPLES = "E4"
    E5_DUAL_SIDED_REGRESSION_SAFE = "E5"


@dataclass
class CandidateRule:
    candidate_id: str
    parent_candidate_id: Optional[str]
    candidate_version: int
    sid: int
    rule_text: str
    syntax_valid: Optional[bool]  # True if syntax validated, False if failed, None if lint blocked before syntax check
    evaluation_status: str  # "completed", "not_run_lint_blocked", "syntax_failed", "unevaluable"
    accepted: bool
    rejection_reason: Optional[str] = None
    syntax_validation_status: str = "completed"  # "completed", "failed", "not_run"
    metrics: Optional[Dict[str, Any]] = None
    discovery_metrics: Optional[Dict[str, Any]] = None
    discovery_evaluation_status: str = "not_run"
    discovery_request_ids: Optional[List[str]] = None
    discovery_false_positive_ids: Optional[List[str]] = None
    discovery_false_negative_ids: Optional[List[str]] = None
    acceptance_metrics: Optional[Dict[str, Any]] = None
    generalization_validation_metrics: Optional[Dict[str, Any]] = None
    generalization_validation_status: str = "not_run"
    evaluation_partition: Optional[str] = None
    feedback_source_partition: Optional[str] = None
    candidate_semantic_fingerprint: str = ""
    is_no_op_mutation: bool = False
    consecutive_no_op_count: int = 0
    incumbent_candidate_id: Optional[str] = None
    candidate_promoted: bool = False
    incumbent_retained: bool = False
    promotion_status: Optional[str] = None
    regression_metrics: Optional[Dict[str, Any]] = None
    iteration: int = 0
    refinement_mode: str = RefinementMode.E5_DUAL_SIDED_REGRESSION_SAFE.value
    raw_llm_response: str = ""
    prompt_used: str = ""
    lint_report: Optional[Dict[str, Any]] = None
    retry_attempt: int = 0
    is_bootstrap: bool = False
    llm_prompt_tokens: Optional[int] = None
    llm_completion_tokens: Optional[int] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "candidate_id": self.candidate_id,
            "parent_candidate_id": self.parent_candidate_id,
            "candidate_parent_id": self.parent_candidate_id,
            "candidate_version": self.candidate_version,
            "sid": self.sid,
            "rule_text": self.rule_text,
            "syntax_valid": self.syntax_valid,
            "syntax_validation_status": self.syntax_validation_status,
            "evaluation_status": self.evaluation_status,
            "accepted": self.accepted,
            "rejection_reason": self.rejection_reason,
            "metrics": self.metrics,
            "discovery_metrics": self.discovery_metrics,
            "discovery_evaluation_status": self.discovery_evaluation_status,
            "discovery_request_ids": self.discovery_request_ids,
            "discovery_false_positive_ids": self.discovery_false_positive_ids,
            "discovery_false_negative_ids": self.discovery_false_negative_ids,
            "acceptance_metrics": self.acceptance_metrics,
            "generalization_validation_metrics": self.generalization_validation_metrics,
            "generalization_validation_status": self.generalization_validation_status,
            "evaluation_partition": self.evaluation_partition,
            "feedback_source_partition": self.feedback_source_partition,
            "candidate_semantic_fingerprint": self.candidate_semantic_fingerprint,
            "is_no_op_mutation": self.is_no_op_mutation,
            "consecutive_no_op_count": self.consecutive_no_op_count,
            "incumbent_candidate_id": self.incumbent_candidate_id,
            "candidate_promoted": self.candidate_promoted,
            "incumbent_retained": self.incumbent_retained,
            "promotion_status": self.promotion_status,
            "regression_metrics": self.regression_metrics,
            "iteration": self.iteration,
            "refinement_mode": self.refinement_mode,
            "lint_report": self.lint_report,
            "raw_llm_response": self.raw_llm_response,
            "prompt_used": self.prompt_used,
            "retry_attempt": self.retry_attempt,
            "is_bootstrap": self.is_bootstrap,
            "llm_prompt_tokens": self.llm_prompt_tokens,
            "llm_completion_tokens": self.llm_completion_tokens,
        }
