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
    tp_gained: int = 0
    tp_lost: int = 0
    fp_gained: int = 0
    fp_removed: int = 0
    tn_gained: int = 0
    tn_lost: int = 0
    fn_gained: int = 0
    fn_lost: int = 0
    recall_delta: float = 0.0
    fpr_delta: float = 0.0
    precision_delta: float = 0.0
    f1_delta: float = 0.0
    budget_satisfied: bool = True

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
            "tp_gained": self.tp_gained,
            "tp_lost": self.tp_lost,
            "fp_gained": self.fp_gained,
            "fp_removed": self.fp_removed,
            "tn_gained": self.tn_gained,
            "tn_lost": self.tn_lost,
            "fn_gained": self.fn_gained,
            "fn_lost": self.fn_lost,
            "recall_delta": float(self.recall_delta),
            "fpr_delta": float(self.fpr_delta),
            "precision_delta": float(self.precision_delta),
            "f1_delta": float(self.f1_delta),
            "budget_satisfied": self.budget_satisfied,
        }


class RegressionAnalyzer:
    """
    Evaluates detection regressions and false-positive additions.
    """

    def __init__(self, target_family: Optional[str] = "sql_injection"):
        self.target_family = target_family

    def analyze(
        self,
        candidate_decisions: List[Dict[str, Any]],
        parent_decisions: Optional[List[Dict[str, Any]]] = None,
        protected_suite: Optional[ProtectedPositiveSuite] = None,
        target_family: Optional[str] = None,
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

        effective_family = target_family if target_family is not None else self.target_family

        # Include parent TPs in protected positives (filtered by target_family if stratified)
        for req_id, d in parent_map.items():
            if d.get("label") == "malicious" and d.get("alerted", False):
                if effective_family and d.get("attack_family") and d.get("attack_family") != effective_family:
                    continue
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

        # Detailed confusion matrix transitions and delta calculations
        tp_gained = len(gained_positives)
        tp_lost = len(lost_positives)
        fp_gained = len(new_fps)
        
        # Check removed false positives
        fp_removed_list: List[str] = []
        for req_id, parent_dec in parent_map.items():
            if parent_dec.get("label") == "benign" and parent_dec.get("alerted", False):
                cand_dec = cand_map.get(req_id)
                if not cand_dec or not cand_dec.get("alerted", False):
                    fp_removed_list.append(req_id)
        fp_removed = len(fp_removed_list)

        # TN gained/lost and FN gained/lost
        # TN gained: was FP in parent, now not alerted in candidate
        tn_gained = fp_removed
        # TN lost: was TN in parent (not alerted), now alerted in candidate (new FP)
        tn_lost = fp_gained
        # FN gained: was TP in parent, now not alerted in candidate
        fn_gained = tp_lost
        # FN lost: was FN in parent, now alerted in candidate
        fn_lost = tp_gained

        # Calculate metrics deltas if total counts available
        cand_tps = sum(1 for d in candidate_decisions if d.get("label") == "malicious" and d.get("alerted", False))
        cand_fps = sum(1 for d in candidate_decisions if d.get("label") == "benign" and d.get("alerted", False))
        cand_tns = sum(1 for d in candidate_decisions if d.get("label") == "benign" and not d.get("alerted", False))
        cand_fns = sum(1 for d in candidate_decisions if d.get("label") == "malicious" and not d.get("alerted", False))

        parent_tps = sum(1 for d in (parent_decisions or []) if d.get("label") == "malicious" and d.get("alerted", False))
        parent_fps = sum(1 for d in (parent_decisions or []) if d.get("label") == "benign" and d.get("alerted", False))
        parent_tns = sum(1 for d in (parent_decisions or []) if d.get("label") == "benign" and not d.get("alerted", False))
        parent_fns = sum(1 for d in (parent_decisions or []) if d.get("label") == "malicious" and not d.get("alerted", False))

        cand_rec = (cand_tps / (cand_tps + cand_fns)) if (cand_tps + cand_fns) > 0 else 0.0
        parent_rec = (parent_tps / (parent_tps + parent_fns)) if (parent_tps + parent_fns) > 0 else 0.0
        recall_delta = cand_rec - parent_rec

        cand_fpr_val = (cand_fps / (cand_fps + cand_tns)) if (cand_fps + cand_tns) > 0 else 0.0
        parent_fpr_val = (parent_fps / (parent_fps + parent_tns)) if (parent_fps + parent_tns) > 0 else 0.0
        fpr_delta = cand_fpr_val - parent_fpr_val

        cand_prec = (cand_tps / (cand_tps + cand_fps)) if (cand_tps + cand_fps) > 0 else 0.0
        parent_prec = (parent_tps / (parent_tps + parent_fps)) if (parent_tps + parent_fps) > 0 else 0.0
        precision_delta = cand_prec - parent_prec

        cand_f1 = (2 * cand_prec * cand_rec / (cand_prec + cand_rec)) if (cand_prec + cand_rec) > 0 else 0.0
        parent_f1 = (2 * parent_prec * parent_rec / (parent_prec + parent_rec)) if (parent_prec + parent_rec) > 0 else 0.0
        f1_delta = cand_f1 - parent_f1

        return RegressionReport(
            regression_count=len(lost_positives),
            regression_rate=regression_rate,
            lost_positive_ids=lost_positives,
            gained_positive_ids=gained_positives,
            net_positive_gain=len(gained_positives) - len(lost_positives),
            newly_introduced_fp_ids=new_fps,
            fp_regression_count=len(new_fps),
            total_protected_positives=len(protected_ids),
            tp_gained=tp_gained,
            tp_lost=tp_lost,
            fp_gained=fp_gained,
            fp_removed=fp_removed,
            tn_gained=tn_gained,
            tn_lost=tn_lost,
            fn_gained=fn_gained,
            fn_lost=fn_lost,
            recall_delta=recall_delta,
            fpr_delta=fpr_delta,
            precision_delta=precision_delta,
            f1_delta=f1_delta,
            budget_satisfied=(regression_rate <= 0.05),
        )
