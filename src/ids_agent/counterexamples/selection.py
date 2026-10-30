"""
Counterexample selection and ranking module.

Selects a diverse, bounded set of informative counterexamples within token budgets.
"""

from collections import defaultdict
from typing import Any, Dict, List, Optional, Set, Tuple

from .schemas import Counterexample, CounterexampleType, DiagnosticCategory


class CounterexampleSelector:
    """
    Ranks, deduplicates, and bounds counterexamples for structured LLM prompt feedback.
    """

    def __init__(
        self,
        max_attack_examples: int = 5,
        max_benign_examples: int = 5,
        max_successful_anchors: int = 3,
        max_prompt_tokens: int = 4000,
        deduplicate: bool = True,
    ):
        self.max_attack_examples = max_attack_examples
        self.max_benign_examples = max_benign_examples
        self.max_successful_anchors = max_successful_anchors
        self.max_prompt_tokens = max_prompt_tokens
        self.deduplicate = deduplicate

    def select(
        self,
        extracted: Dict[str, List[Counterexample]],
    ) -> Dict[str, List[Counterexample]]:
        """
        Select bounded, diverse subsets of missed attacks, benign FPs, and anchors.
        """
        missed = extracted.get("missed_attacks", [])
        benign_fps = extracted.get("benign_false_positives", [])
        anchors = extracted.get("successful_anchors", [])

        selected_attacks = self._select_diverse(
            missed,
            limit=self.max_attack_examples,
            priority_fn=self._attack_priority,
        )

        selected_benign = self._select_diverse(
            benign_fps,
            limit=self.max_benign_examples,
            priority_fn=self._benign_priority,
        )

        selected_anchors = self._select_diverse(
            anchors,
            limit=self.max_successful_anchors,
            priority_fn=self._anchor_priority,
        )

        # Enforce approximate prompt token budget (~4 chars per token)
        selected_attacks, selected_benign, selected_anchors = self._enforce_token_budget(
            selected_attacks, selected_benign, selected_anchors
        )

        return {
            "missed_attacks": selected_attacks,
            "benign_false_positives": selected_benign,
            "successful_anchors": selected_anchors,
            "selection_statistics": {
                "available_missed_attacks": len(missed),
                "selected_missed_attacks": len(selected_attacks),
                "available_benign_fps": len(benign_fps),
                "selected_benign_fps": len(selected_benign),
                "available_anchors": len(anchors),
                "selected_anchors": len(selected_anchors),
            },
        }

    def _select_diverse(
        self,
        items: List[Counterexample],
        limit: int,
        priority_fn,
    ) -> List[Counterexample]:
        if not items or limit <= 0:
            return []

        # Sort items deterministically by priority and request_id
        sorted_items = sorted(items, key=lambda x: (priority_fn(x), str(x.request_id)))

        if not self.deduplicate:
            return sorted_items[:limit]

        # Diversity key: (mutation_operator, diagnosis, target_http_buffer)
        seen_keys: Set[Tuple[str, str, str]] = set()
        diverse_selection: List[Counterexample] = []
        remaining: List[Counterexample] = []

        for item in sorted_items:
            div_key = (
                str(item.mutation_operator),
                str(item.diagnosis),
                str(item.target_http_buffer),
            )
            if div_key not in seen_keys:
                seen_keys.add(div_key)
                diverse_selection.append(item)
                if len(diverse_selection) == limit:
                    break
            else:
                remaining.append(item)

        # If diversity selection didn't fill budget, append remaining items
        while len(diverse_selection) < limit and remaining:
            diverse_selection.append(remaining.pop(0))

        return diverse_selection

    @staticmethod
    def _attack_priority(ce: Counterexample) -> Tuple[int, int]:
        # Rank: 0 = verified_equivalent, 1 = conditionally_verified
        status_rank = 0 if ce.semantic_validation_status == "verified_equivalent" else 1
        # Diagnosis rank: concrete diagnoses prioritized over UNKNOWN
        diag_rank = 1 if ce.diagnosis == DiagnosticCategory.UNKNOWN else 0
        return (status_rank, diag_rank)

    @staticmethod
    def _benign_priority(ce: Counterexample) -> Tuple[int, int]:
        status_rank = 0 if ce.semantic_validation_status in {"verified_equivalent", "original_labeled_sample"} else 1
        diag_rank = 1 if ce.diagnosis == DiagnosticCategory.UNKNOWN else 0
        return (status_rank, diag_rank)

    @staticmethod
    def _anchor_priority(ce: Counterexample) -> int:
        return 0 if ce.semantic_validation_status == "verified_equivalent" else 1

    def _enforce_token_budget(
        self,
        attacks: List[Counterexample],
        benign: List[Counterexample],
        anchors: List[Counterexample],
    ) -> Tuple[List[Counterexample], List[Counterexample], List[Counterexample]]:
        max_chars = self.max_prompt_tokens * 4

        def estimate_size(ce_list):
            return sum(len(ce.raw_request) + len(ce.diagnostic_evidence) + 200 for ce in ce_list)

        cur_chars = estimate_size(attacks) + estimate_size(benign) + estimate_size(anchors)
        if cur_chars <= max_chars:
            return attacks, benign, anchors

        # Truncate lowest-priority items until fitting budget
        res_attacks = list(attacks)
        res_benign = list(benign)
        res_anchors = list(anchors)

        while cur_chars > max_chars:
            if len(res_anchors) > 1:
                res_anchors.pop()
            elif len(res_benign) > 1:
                res_benign.pop()
            elif len(res_attacks) > 1:
                res_attacks.pop()
            else:
                break
            cur_chars = estimate_size(res_attacks) + estimate_size(res_benign) + estimate_size(res_anchors)

        return res_attacks, res_benign, res_anchors
