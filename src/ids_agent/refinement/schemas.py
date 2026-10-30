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
    syntax_valid: bool
    evaluation_status: str  # "completed", "failed", "unevaluable"
    accepted: bool
    rejection_reason: Optional[str] = None
    metrics: Dict[str, Any] = field(default_factory=dict)
    regression_metrics: Optional[Dict[str, Any]] = None
    iteration: int = 0
    refinement_mode: str = RefinementMode.E5_DUAL_SIDED_REGRESSION_SAFE.value
    raw_llm_response: str = ""
    prompt_used: str = ""
    llm_prompt_tokens: Optional[int] = None
    llm_completion_tokens: Optional[int] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "candidate_id": self.candidate_id,
            "parent_candidate_id": self.parent_candidate_id,
            "candidate_version": self.candidate_version,
            "sid": self.sid,
            "rule_text": self.rule_text,
            "syntax_valid": self.syntax_valid,
            "evaluation_status": self.evaluation_status,
            "accepted": self.accepted,
            "rejection_reason": self.rejection_reason,
            "metrics": self.metrics,
            "regression_metrics": self.regression_metrics,
            "iteration": self.iteration,
            "refinement_mode": self.refinement_mode,
            "llm_prompt_tokens": self.llm_prompt_tokens,
            "llm_completion_tokens": self.llm_completion_tokens,
        }
