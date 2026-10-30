"""
Acceptance decision record schema.
"""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from .comparison import ComparisonDeltas
from .regression import RegressionReport


@dataclass
class AcceptanceDecision:
    accepted: bool
    status: str  # "ACCEPTED", "REJECTED", "TIED", "UNEVALUABLE"
    candidate_version: int
    candidate_sid: Optional[int]
    parent_version: Optional[int]
    reasons: List[str]
    gate_results: Dict[str, bool] = field(default_factory=dict)
    comparison_deltas: Optional[ComparisonDeltas] = None
    regression_report: Optional[RegressionReport] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "accepted": self.accepted,
            "status": self.status,
            "candidate_version": self.candidate_version,
            "candidate_sid": self.candidate_sid,
            "parent_version": self.parent_version,
            "reasons": self.reasons,
            "gate_results": self.gate_results,
            "comparison_deltas": self.comparison_deltas.to_dict() if self.comparison_deltas else None,
            "regression_report": self.regression_report.to_dict() if self.regression_report else None,
        }
