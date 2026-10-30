"""
Regression analysis module.

Measures regression against protected positive detections and detects newly introduced false positives.
"""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set

from .protected_suite import ProtectedPositiveSuite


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

    def to_dict(self) -> Dict[str, Any]:
        return {
            "regression_count": self.regression_count,
            "regression_rate": float(self.regression_rate),
            "lost_positive_ids": self.lost_positive_ids,
            "gained_positive_ids": self.gained_positive_ids,
            "net_positive_gain": self.net_positive_gain,
            "newly_introduced_fp_ids": self.newly_introduced_fp_ids,
            "fp_regression_count": self.fp_regression_count,
            "total_protected_positives": self.total_protected_positives,
        }


class RegressionAnalyzer:
    """
    Evaluates detection regressions and false-positive additions.
    """

    def analyze(
        self,
        candidate_decisions: List[Dict[str, Any]],
        parent_decisions: Optional[List[Dict[str, Any]]] = None,
        protected_suite: Optional[ProtectedPositiveSuite] = None,
    ) -> RegressionReport:
        """
        Analyze regressions introduced by the candidate relative to parent and protected suite.
        """
        cand_map = {d["request_id"]: d for d in candidate_decisions}
        parent_map = {d["request_id"]: d for d in (parent_decisions or [])}

        # 1. Determine protected positive set
        protected_ids: Set[str] = set()
        if protected_suite:
            protected_ids.update(protected_suite.protected_ids)

        # Include parent TPs in protected positives
        for req_id, d in parent_map.items():
            if d.get("label") == "malicious" and d.get("alerted", False):
                protected_ids.add(req_id)

        # 2. Check lost positives (regressions)
        lost_positives: List[str] = []
        for req_id in protected_ids:
            cand_dec = cand_map.get(req_id)
            if cand_dec and not cand_dec.get("alerted", False):
                lost_positives.append(req_id)

        # 3. Check gained positives
        gained_positives: List[str] = []
        for req_id, cand_dec in cand_map.items():
            if cand_dec.get("label") == "malicious" and cand_dec.get("alerted", False):
                parent_dec = parent_map.get(req_id)
                if not parent_dec or not parent_dec.get("alerted", False):
                    gained_positives.append(req_id)

        # 4. Check newly introduced false positives
        new_fps: List[str] = []
        for req_id, cand_dec in cand_map.items():
            if cand_dec.get("label") == "benign" and cand_dec.get("alerted", False):
                parent_dec = parent_map.get(req_id)
                if not parent_dec or not parent_dec.get("alerted", False):
                    new_fps.append(req_id)

        tot_protected = max(1, len(protected_ids)) if protected_ids else 1
        regression_rate = len(lost_positives) / tot_protected if protected_ids else 0.0

        return RegressionReport(
            regression_count=len(lost_positives),
            regression_rate=regression_rate,
            lost_positive_ids=lost_positives,
            gained_positive_ids=gained_positives,
            net_positive_gain=len(gained_positives) - len(lost_positives),
            newly_introduced_fp_ids=new_fps,
            fp_regression_count=len(new_fps),
            total_protected_positives=len(protected_ids),
        )
