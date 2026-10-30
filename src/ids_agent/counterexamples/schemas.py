"""
Data schemas and enums for counterexample-guided refinement.
"""

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional


class CounterexampleType(str, Enum):
    MISSED_ATTACK = "missed_attack"  # False Negative (FN)
    BENIGN_FALSE_POSITIVE = "benign_false_positive"  # False Positive (FP)
    SUCCESSFUL_ANCHOR = "successful_anchor"  # True Positive (TP anchor)


class DiagnosticCategory(str, Enum):
    BUFFER_MISMATCH = "buffer_mismatch"
    NORMALIZATION_MISMATCH = "normalization_mismatch"
    ENCODING_REPRESENTATION_MISMATCH = "encoding_representation_mismatch"
    OVERLY_RESTRICTIVE_CONTENT = "overly_restrictive_content"
    OVERLY_BROAD_CONTENT = "overly_broad_content"
    WRONG_REQUEST_FIELD = "wrong_request_field"
    CASE_SENSITIVITY = "case_sensitivity"
    WHITESPACE_SENSITIVITY = "whitespace_sensitivity"
    PARAMETER_REPRESENTATION = "parameter_representation"
    INSUFFICIENT_SCOPE = "insufficient_scope"
    UNKNOWN = "unknown"


@dataclass
class DiagnosticReport:
    category: DiagnosticCategory
    confidence: float
    evidence: str
    suggested_action: str
    target_buffer: str = "http.uri"
    rule_content_involved: Optional[str] = None
    request_feature_involved: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "category": self.category.value if isinstance(self.category, Enum) else self.category,
            "confidence": float(self.confidence),
            "evidence": self.evidence,
            "suggested_action": self.suggested_action,
            "target_buffer": self.target_buffer,
            "rule_content_involved": self.rule_content_involved,
            "request_feature_involved": self.request_feature_involved,
        }


@dataclass
class Counterexample:
    counterexample_id: str
    candidate_rule_sid: Optional[int]
    candidate_version: int
    counterexample_type: CounterexampleType
    request_id: str
    parent_id: Optional[str] = None
    parent_group_id: Optional[str] = None
    mutation_operator: Optional[str] = None
    operator_split: Optional[str] = None
    expected_label: str = "malicious"
    observed_alert: bool = False
    target_http_buffer: str = "http.uri"
    failure_reason: str = "missed_detection"
    semantic_validation_status: str = "verified_equivalent"
    research_partition: str = "feedback"
    diagnosis: DiagnosticCategory = DiagnosticCategory.UNKNOWN
    diagnostic_evidence: str = ""
    suggested_action: str = ""
    raw_request: str = ""
    method: str = "GET"
    uri: str = "/"
    body: str = ""
    headers: Dict[str, str] = field(default_factory=dict)
    flow_key: Optional[str] = None
    mutation_parameters: Dict[str, Any] = field(default_factory=dict)
    contributing_operators: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "counterexample_id": self.counterexample_id,
            "candidate_rule_sid": self.candidate_rule_sid,
            "candidate_version": self.candidate_version,
            "counterexample_type": self.counterexample_type.value if isinstance(self.counterexample_type, Enum) else self.counterexample_type,
            "request_id": self.request_id,
            "parent_id": self.parent_id,
            "parent_group_id": self.parent_group_id,
            "mutation_operator": self.mutation_operator,
            "operator_split": self.operator_split,
            "expected_label": self.expected_label,
            "observed_alert": self.observed_alert,
            "target_http_buffer": self.target_http_buffer,
            "failure_reason": self.failure_reason,
            "semantic_validation_status": self.semantic_validation_status,
            "research_partition": self.research_partition,
            "diagnosis": self.diagnosis.value if isinstance(self.diagnosis, Enum) else self.diagnosis,
            "diagnostic_evidence": self.diagnostic_evidence,
            "suggested_action": self.suggested_action,
            "raw_request": self.raw_request,
            "method": self.method,
            "uri": self.uri,
            "body": self.body,
            "headers": self.headers,
            "flow_key": self.flow_key,
            "mutation_parameters": self.mutation_parameters,
            "contributing_operators": self.contributing_operators,
        }
