"""
Candidate comparison and Pareto evaluation module.
"""

from dataclasses import dataclass
from typing import Any, Dict, Optional, Tuple


@dataclass
class ComparisonDeltas:
    delta_tp: int
    delta_fp: int
    delta_tn: int
    delta_fn: int
    delta_tpr: float
    delta_fpr: float
    delta_precision: float
    delta_f1: float
    is_pareto_dominant: bool
    is_strictly_worse: bool

    def to_dict(self) -> Dict[str, Any]:
        return {
            "delta_tp": self.delta_tp,
            "delta_fp": self.delta_fp,
            "delta_tn": self.delta_tn,
            "delta_fn": self.delta_fn,
            "delta_tpr": float(self.delta_tpr),
            "delta_fpr": float(self.delta_fpr),
            "delta_precision": float(self.delta_precision),
            "delta_f1": float(self.delta_f1),
            "is_pareto_dominant": self.is_pareto_dominant,
            "is_strictly_worse": self.is_strictly_worse,
        }


class CandidateComparator:
    """
    Compares candidate metrics against parent incumbent metrics.
    """

    def compare(
        self,
        candidate_metrics: Dict[str, Any],
        parent_metrics: Optional[Dict[str, Any]] = None,
    ) -> ComparisonDeltas:
        if not parent_metrics:
            return ComparisonDeltas(
                delta_tp=candidate_metrics.get("tp", 0),
                delta_fp=candidate_metrics.get("fp", 0),
                delta_tn=candidate_metrics.get("tn", 0),
                delta_fn=candidate_metrics.get("fn", 0),
                delta_tpr=candidate_metrics.get("tpr", 0.0),
                delta_fpr=candidate_metrics.get("fpr", 0.0),
                delta_precision=candidate_metrics.get("precision", 0.0),
                delta_f1=candidate_metrics.get("f1", 0.0),
                is_pareto_dominant=True,
                is_strictly_worse=False,
            )

        c_tp = candidate_metrics.get("tp", 0)
        p_tp = parent_metrics.get("tp", 0)

        c_fp = candidate_metrics.get("fp", 0)
        p_fp = parent_metrics.get("fp", 0)

        c_tn = candidate_metrics.get("tn", 0)
        p_tn = parent_metrics.get("tn", 0)

        c_fn = candidate_metrics.get("fn", 0)
        p_fn = parent_metrics.get("fn", 0)

        c_tpr = candidate_metrics.get("tpr", 0.0)
        p_tpr = parent_metrics.get("tpr", 0.0)

        c_fpr = candidate_metrics.get("fpr", 0.0)
        p_fpr = parent_metrics.get("fpr", 0.0)

        c_prec = candidate_metrics.get("precision", 0.0)
        p_prec = parent_metrics.get("precision", 0.0)

        c_f1 = candidate_metrics.get("f1", 0.0)
        p_f1 = parent_metrics.get("f1", 0.0)

        delta_tp = c_tp - p_tp
        delta_fp = c_fp - p_fp
        delta_tn = c_tn - p_tn
        delta_fn = c_fn - p_fn

        delta_tpr = c_tpr - p_tpr
        delta_fpr = c_fpr - p_fpr
        delta_prec = c_prec - p_prec
        delta_f1 = c_f1 - p_f1

        # Pareto Dominance: higher or equal TPR, lower or equal FPR, at least one strict improvement
        is_pareto = (
            (delta_tpr >= 0.0 and delta_fpr <= 0.0)
            and (delta_tpr > 0.0 or delta_fpr < 0.0)
        )

        # Strictly worse: lower TPR and higher FPR
        is_strictly_worse = (delta_tpr < 0.0 and delta_fpr > 0.0)

        return ComparisonDeltas(
            delta_tp=delta_tp,
            delta_fp=delta_fp,
            delta_tn=delta_tn,
            delta_fn=delta_fn,
            delta_tpr=delta_tpr,
            delta_fpr=delta_fpr,
            delta_precision=delta_prec,
            delta_f1=delta_f1,
            is_pareto_dominant=is_pareto,
            is_strictly_worse=is_strictly_worse,
        )

    def break_tie(
        self,
        cand_regression_count: int,
        cand_fpr: float,
        cand_tpr: float,
        parent_regression_count: int,
        parent_fpr: float,
        parent_tpr: float,
    ) -> str:
        """
        Deterministic tie-breaking rule:
        1. Lower regression count.
        2. Lower FPR.
        3. Higher TPR.
        4. Prefer incumbent parent if identical.
        
        Returns:
            "candidate" or "parent"
        """
        if cand_regression_count < parent_regression_count:
            return "candidate"
        if cand_regression_count > parent_regression_count:
            return "parent"

        if cand_fpr < parent_fpr - 1e-6:
            return "candidate"
        if cand_fpr > parent_fpr + 1e-6:
            return "parent"

        if cand_tpr > parent_tpr + 1e-6:
            return "candidate"
        if cand_tpr < parent_tpr - 1e-6:
            return "parent"

        return "parent"
