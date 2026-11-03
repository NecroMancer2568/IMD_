"""
Counterexample extraction module.

Extracts missed attack variants (FNs), benign false positives (FPs),
and successful detection anchors (TPs) from request-level Suricata evaluation results.
"""

import hashlib
from typing import Any, Dict, List, Optional, Set, Tuple

from ..evaluator import extract_sid_from_rule
from .schemas import Counterexample, CounterexampleType, DiagnosticCategory


DISALLOWED_HOLDOUT_PARTITIONS = {
    "attack_holdout",
    "benign_holdout",
    "locked_holdout",
    "locked_mutation_holdout",
}

DISALLOWED_HOLDOUT_OPERATORS = {
    "url_double_encoding",
    "comment_line_sql",
    "whitespace_null_byte",
    "combined_unseen_depth2",
}

UNVERIFIED_STATUSES = {
    "requires_manual_review",
    "invalid_transformation",
    "unknown",
}


def make_counterexample_id(candidate_sid: Optional[int], candidate_version: int, req_id: str, ce_type: str) -> str:
    seed = f"{candidate_sid}:{candidate_version}:{req_id}:{ce_type}"
    digest = hashlib.sha256(seed.encode("utf-8")).hexdigest()[:12]
    return f"ce_{digest}"


class CounterexampleExtractor:
    """
    Extracts structured counterexamples from evaluated requests with per-SID attribution.
    """

    def __init__(self, strict_holdout_guard: bool = True):
        self.strict_holdout_guard = strict_holdout_guard

    def extract(
        self,
        evaluated_requests: List[Dict[str, Any]],
        eval_metrics: Dict[str, Any],
        candidate_rule: str,
        candidate_version: int = 1,
        target_family: Optional[str] = None,
    ) -> Dict[str, List[Counterexample]]:
        """
        Extract counterexamples from evaluation decisions.
        
        Args:
            evaluated_requests: list of request dictionaries containing ground truth and metadata.
            eval_metrics: result dict returned by evaluator.metrics() or evaluate_rule().
            candidate_rule: the Suricata rule string evaluated.
            candidate_version: version integer of the candidate rule.
            
        Returns:
            dict containing:
              - "missed_attacks": list of Counterexample (FN)
              - "benign_false_positives": list of Counterexample (FP)
              - "successful_anchors": list of Counterexample (TP)
        """
        sid = extract_sid_from_rule(candidate_rule)
        decisions = eval_metrics.get("decisions", [])

        # Index decisions by request_id
        decision_by_req = {d["request_id"]: d for d in decisions}

        missed_attacks: List[Counterexample] = []
        benign_fps: List[Counterexample] = []
        successful_anchors: List[Counterexample] = []

        for req in evaluated_requests:
            req_id = str(req.get("dataset_id") or req.get("request_id") or req.get("mutation_id"))
            
            # 1. Enforce strict holdout isolation
            partition = str(req.get("research_partition", ""))
            operator = str(req.get("mutation_operator", ""))
            op_split = str(req.get("operator_split", ""))

            if self.strict_holdout_guard:
                if partition in DISALLOWED_HOLDOUT_PARTITIONS or op_split == "locked_holdout":
                    raise AssertionError(
                        f"HOLDOUT LEAKAGE DETECTED: Request {req_id} belongs to locked holdout "
                        f"partition '{partition}' or split '{op_split}'."
                    )
                if operator in DISALLOWED_HOLDOUT_OPERATORS:
                    raise AssertionError(
                        f"HOLDOUT OPERATOR LEAKAGE: Request {req_id} uses locked holdout "
                        f"operator '{operator}'."
                    )

            # 2. Filter unverified transformations
            sem_status = str(req.get("semantic_validation_status", "verified_equivalent")).lower()
            if sem_status in UNVERIFIED_STATUSES:
                # Do not promote unverified synthetic samples into scored counterexamples
                continue

            # 3. Obtain evaluation decision
            decision_info = decision_by_req.get(req_id)
            if not decision_info:
                # Could be matched by flow_key or alternate ID
                flow_key = str(req.get("flow_key", ""))
                decision_info = next(
                    (d for d in decisions if str(d.get("flow_key")) == flow_key or str(d.get("request_id")) == req_id),
                    None
                )

            if not decision_info:
                continue

            alerted = decision_info.get("alerted", False)
            decision = decision_info.get("decision", "")
            expected_label = req.get("label") or req.get("expected_label") or "unknown"
            req_family = decision_info.get("attack_family") or req.get("attack_family")

            # Stratified target-family filter: non-target attacks are excluded from target FNs and TPs
            if target_family:
                if decision == "FN" and req_family != target_family:
                    continue
                if decision == "TP" and req_family != target_family:
                    continue

            parent_id = req.get("parent_id") or req.get("original_request_id")
            parent_group_id = req.get("parent_group_id") or req.get("group_id")
            target_buffer = req.get("target_http_buffer", "http.uri")
            raw_req = req.get("raw") or req.get("mutated_request") or ""
            method = req.get("method", "GET")
            path = req.get("path") or req.get("uri") or "/"
            query = req.get("query", "")
            body = req.get("body", "")
            headers = req.get("headers", {})

            # Reconstruct URI if query exists
            full_uri = path
            if query and "?" not in full_uri:
                full_uri = f"{path}?{query}"

            # 4. Classify counterexample type
            if decision == "FN":
                # Missed attack variant
                ce_id = make_counterexample_id(sid, candidate_version, req_id, "FN")
                ce = Counterexample(
                    counterexample_id=ce_id,
                    candidate_rule_sid=sid,
                    candidate_version=candidate_version,
                    counterexample_type=CounterexampleType.MISSED_ATTACK,
                    request_id=req_id,
                    parent_id=parent_id,
                    parent_group_id=parent_group_id,
                    mutation_operator=operator or None,
                    operator_split=op_split or None,
                    expected_label="malicious",
                    observed_alert=False,
                    target_http_buffer=target_buffer,
                    failure_reason="missed_detection",
                    semantic_validation_status=sem_status,
                    research_partition=partition,
                    raw_request=raw_req,
                    method=method,
                    uri=full_uri,
                    body=body,
                    headers=headers,
                    flow_key=decision_info.get("flow_key"),
                    mutation_parameters=req.get("mutation_parameters", {}),
                    contributing_operators=req.get("contributing_operators", []),
                )
                missed_attacks.append(ce)

            elif decision == "FP":
                # Benign false positive
                ce_id = make_counterexample_id(sid, candidate_version, req_id, "FP")
                ce = Counterexample(
                    counterexample_id=ce_id,
                    candidate_rule_sid=sid,
                    candidate_version=candidate_version,
                    counterexample_type=CounterexampleType.BENIGN_FALSE_POSITIVE,
                    request_id=req_id,
                    parent_id=parent_id,
                    parent_group_id=parent_group_id,
                    mutation_operator=operator or None,
                    operator_split=op_split or None,
                    expected_label="benign",
                    observed_alert=True,
                    target_http_buffer=target_buffer,
                    failure_reason="false_alarm",
                    semantic_validation_status=sem_status,
                    research_partition=partition,
                    raw_request=raw_req,
                    method=method,
                    uri=full_uri,
                    body=body,
                    headers=headers,
                    flow_key=decision_info.get("flow_key"),
                    mutation_parameters=req.get("mutation_parameters", {}),
                    contributing_operators=req.get("contributing_operators", []),
                )
                benign_fps.append(ce)

            elif decision == "TP":
                # Successful detection anchor
                ce_id = make_counterexample_id(sid, candidate_version, req_id, "TP")
                ce = Counterexample(
                    counterexample_id=ce_id,
                    candidate_rule_sid=sid,
                    candidate_version=candidate_version,
                    counterexample_type=CounterexampleType.SUCCESSFUL_ANCHOR,
                    request_id=req_id,
                    parent_id=parent_id,
                    parent_group_id=parent_group_id,
                    mutation_operator=operator or None,
                    operator_split=op_split or None,
                    expected_label="malicious",
                    observed_alert=True,
                    target_http_buffer=target_buffer,
                    failure_reason="none_detected_successfully",
                    semantic_validation_status=sem_status,
                    research_partition=partition,
                    raw_request=raw_req,
                    method=method,
                    uri=full_uri,
                    body=body,
                    headers=headers,
                    flow_key=decision_info.get("flow_key"),
                    mutation_parameters=req.get("mutation_parameters", {}),
                    contributing_operators=req.get("contributing_operators", []),
                )
                successful_anchors.append(ce)

        return {
            "missed_attacks": missed_attacks,
            "benign_false_positives": benign_fps,
            "successful_anchors": successful_anchors,
        }
