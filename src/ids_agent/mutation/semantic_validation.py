"""
Semantic validation and label preservation component.

Validates that attack mutations preserve attack intent and that benign near-misses
remain strictly legitimate non-exploit requests.
"""

import re
from typing import Any, Dict, Tuple
from urllib.parse import unquote
from .schemas import SemanticStatus


class SemanticValidator:
    """
    Validates transformation semantics against strict security and grammatical invariants.
    """

    SQL_TAUTOLOGY = re.compile(r"\b(or|and)\s+['\"]?1['\"]?\s*=\s*['\"]?1['\"]?", re.IGNORECASE)
    SQL_UNION = re.compile(r"\bunion\s+(all\s+)?select\b", re.IGNORECASE)
    PATH_TRAVERSAL = re.compile(r"(\.\./|\.\.%2f|%2e%2e%2f|/etc/passwd)", re.IGNORECASE)
    XSS_TAG = re.compile(r"(<script|javascript:|onerror\s*=|onload\s*=)", re.IGNORECASE)

    def validate_attack_mutation(
        self,
        original_request: Dict[str, Any],
        mutated_request: Dict[str, Any],
        operator_id: str,
        initial_status: SemanticStatus,
        initial_evidence: str,
    ) -> Tuple[SemanticStatus, str]:
        """
        Validate that mutated attack request preserves its parent attack semantic.
        """
        orig_family = original_request.get("inferred_family", "other_anomalous")
        orig_query = original_request.get("query", "") + " " + original_request.get("body", "")
        mut_query = mutated_request.get("query", "") + " " + mutated_request.get("body", "")

        # 1. Reject empty or destroyed payloads
        if len(mut_query.strip()) == 0 and len(orig_query.strip()) > 0:
            return SemanticStatus.INVALID_TRANSFORMATION, "Transformation emptied the request payload."

        # 2. Check family-specific invariant preservation
        if orig_family == "sql_injection":
            if self.SQL_TAUTOLOGY.search(orig_query) and not self.SQL_TAUTOLOGY.search(mut_query):
                # Check if tautology was broken or merely disguised by comment/encoding
                if "1=1" not in mut_query.replace("/**/", " ").replace("+", " "):
                    return SemanticStatus.REQUIRES_MANUAL_REVIEW, "SQL tautology pattern altered."

        elif orig_family == "path_traversal":
            dec_mut = unquote(unquote(mut_query))
            if "../" not in dec_mut and "/etc/passwd" not in dec_mut:
                return SemanticStatus.REQUIRES_MANUAL_REVIEW, "Path traversal sequence lost after transformation."

        elif orig_family == "xss":
            dec_mut = unquote(mut_query).lower()
            if "<script" in orig_query.lower() and "<script" not in dec_mut:
                return SemanticStatus.REQUIRES_MANUAL_REVIEW, "XSS script tag destroyed by transformation."

        # Retain initial operator status and evidence if invariants hold
        return initial_status, initial_evidence

    def validate_benign_nearmiss(
        self,
        original_request: Dict[str, Any],
        mutated_request: Dict[str, Any],
        initial_status: SemanticStatus,
        initial_evidence: str,
    ) -> Tuple[SemanticStatus, str]:
        """
        Validate that benign near-miss retains strictly non-exploit semantics.
        """
        if original_request.get("label") != "benign":
            return SemanticStatus.INVALID_TRANSFORMATION, "Near-miss must originate from a benign request."

        # Check that we did NOT inadvertently inject an actual live exploit
        mut_text = (mutated_request.get("query", "") + " " + mutated_request.get("body", "")).lower()

        # Reject if actual functional exploit syntax exists (e.g. executable script tags or quotes)
        if "<script>" in mut_text or "javascript:" in mut_text or "'; drop" in mut_text:
            return SemanticStatus.INVALID_TRANSFORMATION, "Synthetic benign near-miss contains active exploit syntax."

        return initial_status, initial_evidence
