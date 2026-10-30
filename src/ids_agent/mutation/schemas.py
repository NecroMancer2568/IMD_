"""
Data schemas and enums for the mutation engine.
"""

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple


class SemanticStatus(str, Enum):
    VERIFIED_EQUIVALENT = "verified_equivalent"
    CONDITIONALLY_VERIFIED = "conditionally_verified"
    REQUIRES_MANUAL_REVIEW = "requires_manual_review"
    INVALID_TRANSFORMATION = "invalid_transformation"
    UNKNOWN = "unknown"


class OperatorSplit(str, Enum):
    DEVELOPMENT = "development"
    FEEDBACK = "feedback"
    LOCKED_HOLDOUT = "locked_holdout"


class HTTPBuffer(str, Enum):
    HTTP_URI = "http.uri"
    HTTP_URI_RAW = "http.uri.raw"
    HTTP_REQUEST_BODY = "http.request_body"
    HTTP_HEADER = "http.header"
    HTTP_METHOD = "http.method"


@dataclass
class MutationRecord:
    mutation_id: str
    parent_id: str
    parent_group_id: str
    candidate_rule_sid: Optional[int]
    mutation_operator: str
    mutation_operator_version: str
    operator_split: str
    mutation_parameters: Dict[str, Any]
    original_value_hash: str
    mutated_value_hash: str
    original_request_id: str
    mutated_request: str
    raw: str
    method: str
    path: str
    query: str
    body: str
    headers: Dict[str, str]
    expected_label: str
    label_source: str
    semantic_validation_status: str
    semantic_validation_evidence: str
    rule_conditioned: bool
    target_http_buffer: str
    research_partition: str
    composition_depth: int = 1
    contributing_operators: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "mutation_id": self.mutation_id,
            "parent_id": self.parent_id,
            "parent_group_id": self.parent_group_id,
            "candidate_rule_sid": self.candidate_rule_sid,
            "mutation_operator": self.mutation_operator,
            "mutation_operator_version": self.mutation_operator_version,
            "operator_split": self.operator_split,
            "mutation_parameters": self.mutation_parameters,
            "original_value_hash": self.original_value_hash,
            "mutated_value_hash": self.mutated_value_hash,
            "original_request_id": self.original_request_id,
            "mutated_request": self.mutated_request,
            "raw": self.raw,
            "method": self.method,
            "path": self.path,
            "query": self.query,
            "body": self.body,
            "headers": self.headers,
            "expected_label": self.expected_label,
            "label": self.expected_label,
            "label_source": self.label_source,
            "semantic_validation_status": self.semantic_validation_status,
            "semantic_validation_evidence": self.semantic_validation_evidence,
            "rule_conditioned": self.rule_conditioned,
            "target_http_buffer": self.target_http_buffer,
            "research_partition": self.research_partition,
            "composition_depth": self.composition_depth,
            "contributing_operators": self.contributing_operators,
        }
