"""
Counterexample diagnosis module.

Diagnoses why candidate Suricata rules failed on specific traffic samples
based on Suricata buffer semantics, normalization rules, and pattern matching.
"""

import re
from typing import Any, Dict, List, Optional, Tuple

from ..mutation.rule_conditioning import RuleConditioningInspector
from .schemas import Counterexample, CounterexampleType, DiagnosticCategory, DiagnosticReport


class CounterexampleDiagnoser:
    """
    Diagnoses failure modes of Suricata candidate rules on concrete counterexamples.
    """

    def __init__(self):
        pass

    def diagnose(
        self,
        ce: Counterexample,
        candidate_rule: str,
    ) -> DiagnosticReport:
        """
        Diagnose the failure mode of candidate_rule on counterexample ce.
        """
        inspector = RuleConditioningInspector()
        info = inspector.inspect_rule(candidate_rule)
        rule_buffers = [b.value if hasattr(b, "value") else str(b) for b in info.get("buffers", [])]
        rule_contents = info.get("contents", [])
        has_nocase = info.get("nocase", False)

        method = ce.method.upper()
        uri = ce.uri
        body = ce.body or ""
        headers = ce.headers or {}
        raw = ce.raw_request or ""

        # Case 1: Missed Attack (False Negative)
        if ce.counterexample_type == CounterexampleType.MISSED_ATTACK:
            return self._diagnose_missed_attack(
                ce, inspector, rule_buffers, rule_contents, has_nocase, method, uri, body, headers, raw
            )

        # Case 2: Benign False Positive
        elif ce.counterexample_type == CounterexampleType.BENIGN_FALSE_POSITIVE:
            return self._diagnose_benign_false_positive(
                ce, inspector, rule_buffers, rule_contents, method, uri, body, headers, raw
            )

        # Case 3: Successful Anchor
        else:
            return DiagnosticReport(
                category=DiagnosticCategory.UNKNOWN,
                confidence=1.0,
                evidence="Rule successfully detected this malicious request.",
                suggested_action="Preserve detection condition for this attack signature.",
                target_buffer=rule_buffers[0] if rule_buffers else "http.uri",
            )

    def _diagnose_missed_attack(
        self,
        ce: Counterexample,
        inspector: RuleConditioningInspector,
        rule_buffers: List[str],
        rule_contents: List[str],
        has_nocase: bool,
        method: str,
        uri: str,
        body: str,
        headers: Dict[str, str],
        raw: str,
    ) -> DiagnosticReport:
        # Check Buffer Mismatch (Payload in body vs rule checking URI)
        payload_in_body = bool(body and len(body.strip()) > 0)
        payload_in_uri = bool("?" in uri or "/" in uri)

        if "http.uri" in rule_buffers and not "http.request_body" in rule_buffers and method == "POST" and payload_in_body:
            # Check if rule content exists in body but not in uri
            for c in rule_contents:
                if c.lower() in body.lower() and c.lower() not in uri.lower():
                    return DiagnosticReport(
                        category=DiagnosticCategory.BUFFER_MISMATCH,
                        confidence=0.95,
                        evidence=f"Candidate rule targets http.uri, but attack payload is in POST request body ('{c}' found in body).",
                        suggested_action="Change buffer selector to http.request_body; or inspect body payload.",
                        target_buffer="http.request_body",
                        rule_content_involved=c,
                        request_feature_involved="POST body",
                    )

        if "http.request_body" in rule_buffers and method == "GET":
            return DiagnosticReport(
                category=DiagnosticCategory.BUFFER_MISMATCH,
                confidence=0.95,
                evidence="Candidate rule targets http.request_body, but the request uses GET with no body.",
                suggested_action="Change buffer selector to http.uri; for GET requests.",
                target_buffer="http.uri",
                request_feature_involved="HTTP GET URI",
            )

        # Check URI Normalization Mismatch
        if "http.uri" in rule_buffers:
            for c in rule_contents:
                if "%20" in c or "%2f" in c.lower():
                    return DiagnosticReport(
                        category=DiagnosticCategory.NORMALIZATION_MISMATCH,
                        confidence=0.90,
                        evidence=(
                            f"Rule searches http.uri for raw percent encoding ('{c}'). "
                            "Suricata normalizes http.uri by URL-decoding (%20 -> space, %2F -> /). "
                            "Content search on http.uri will miss normalized traffic."
                        ),
                        suggested_action="Use decoded characters in http.uri (e.g. space or /) or use http.uri.raw; to match wire encodings.",
                        target_buffer="http.uri",
                        rule_content_involved=c,
                    )

        # Check Case Sensitivity (Missing nocase modifier)
        if not has_nocase and rule_contents:
            for c in rule_contents:
                # If c in request in different casing
                req_text = f"{uri} {body}"
                if c.lower() in req_text.lower() and c not in req_text:
                    return DiagnosticReport(
                        category=DiagnosticCategory.CASE_SENSITIVITY,
                        confidence=0.88,
                        evidence=(
                            f"Rule content '{c}' is case-sensitive (missing nocase; modifier). "
                            "The request contains this content in different casing."
                        ),
                        suggested_action=f"Add nocase; modifier after content:\"{c}\"; to match case variations.",
                        target_buffer=rule_buffers[0] if rule_buffers else "http.uri",
                        rule_content_involved=c,
                    )

        # Check Whitespace / Comment Evasion
        if ce.mutation_operator in {"comment_inline_sql", "whitespace_tab_newline"}:
            return DiagnosticReport(
                category=DiagnosticCategory.WHITESPACE_SENSITIVITY,
                confidence=0.85,
                evidence=(
                    f"Attack request applied mutation '{ce.mutation_operator}'. "
                    "Rule failed because it likely expects contiguous whitespace or specific comment delimiters."
                ),
                suggested_action="Match core keywords independently or avoid strict multi-word whitespace matching.",
                target_buffer=rule_buffers[0] if rule_buffers else "http.uri",
                rule_content_involved=rule_contents[0] if rule_contents else None,
            )

        # Check Overly Restrictive Endpoint Path
        for c in rule_contents:
            if c.startswith("/") and len(c) > 3 and not any(kw in c.lower() for kw in ["union", "select", "script", "../"]):
                if c not in uri:
                    return DiagnosticReport(
                        category=DiagnosticCategory.OVERLY_RESTRICTIVE_CONTENT,
                        confidence=0.80,
                        evidence=(
                            f"Rule is overfitted to a specific URL path ('{c}'). "
                            f"The attack occurred on a different route: '{uri.split('?')[0]}'."
                        ),
                        suggested_action="Remove endpoint-specific path constraints; focus on the attack payload itself.",
                        target_buffer="http.uri",
                        rule_content_involved=c,
                    )

        # Check Encoding Representation Mismatch
        if ce.mutation_operator in {"url_encoding_unreserved", "url_encoding_hex_case"}:
            return DiagnosticReport(
                category=DiagnosticCategory.ENCODING_REPRESENTATION_MISMATCH,
                confidence=0.80,
                evidence=(
                    f"Request applied URL encoding mutation '{ce.mutation_operator}'. "
                    "Rule failed to match due to encoded representations."
                ),
                suggested_action="Verify whether target buffer is http.uri (normalized) or http.uri.raw (wire bytes).",
                target_buffer=rule_buffers[0] if rule_buffers else "http.uri",
            )

        # Generic / Unknown failure
        return DiagnosticReport(
            category=DiagnosticCategory.INSUFFICIENT_SCOPE,
            confidence=0.50,
            evidence="Rule content conditions were not satisfied by the mutated attack request.",
            suggested_action="Generalize content match to detect the core vulnerability vector.",
            target_buffer=rule_buffers[0] if rule_buffers else "http.uri",
        )

    def _diagnose_benign_false_positive(
        self,
        ce: Counterexample,
        inspector: RuleConditioningInspector,
        rule_buffers: List[str],
        rule_contents: List[str],
        method: str,
        uri: str,
        body: str,
        headers: Dict[str, str],
        raw: str,
    ) -> DiagnosticReport:
        # Check Overly Broad Content Matching
        for c in rule_contents:
            clean_c = c.strip()
            # Generic short keywords that frequently appear in benign traffic
            if clean_c in ["'", '"', "id", "user", "admin", "login", "select", "1", "0", "modo"]:
                return DiagnosticReport(
                    category=DiagnosticCategory.OVERLY_BROAD_CONTENT,
                    confidence=0.92,
                    evidence=(
                        f"Rule content '{clean_c}' is overly broad and triggered on legitimate application parameter "
                        f"in benign request: '{uri[:80]}'."
                    ),
                    suggested_action=f"Replace short/generic token '{clean_c}' with a more specific attack sequence or compound pattern.",
                    target_buffer=rule_buffers[0] if rule_buffers else "http.uri",
                    rule_content_involved=clean_c,
                )

        # Check Benign Near-Miss Token Overlap
        if ce.mutation_operator == "benign_nearmiss_token_overlap":
            return DiagnosticReport(
                category=DiagnosticCategory.OVERLY_BROAD_CONTENT,
                confidence=0.90,
                evidence=(
                    "Rule fired on a benign near-miss request containing overlapping security terms in a harmless context "
                    f"(parameters: {ce.mutation_parameters})."
                ),
                suggested_action="Constrain the rule to match attack syntax rather than isolated keywords.",
                target_buffer=rule_buffers[0] if rule_buffers else "http.uri",
                rule_content_involved=rule_contents[0] if rule_contents else None,
            )

        # Default FP diagnosis
        matched_str = next((c for c in rule_contents if c.lower() in f"{uri} {body}".lower()), None)
        return DiagnosticReport(
            category=DiagnosticCategory.OVERLY_BROAD_CONTENT,
            confidence=0.70,
            evidence=f"Candidate rule triggered on benign traffic (matched substring: '{matched_str}').",
            suggested_action="Increase rule specificity to avoid alerting on normal traffic.",
            target_buffer=rule_buffers[0] if rule_buffers else "http.uri",
            rule_content_involved=matched_str,
        )

    def diagnose_all(
        self,
        counterexamples: Dict[str, List[Counterexample]],
        candidate_rule: str,
    ) -> Dict[str, List[Counterexample]]:
        """
        Diagnose all counterexamples in place and return updated dictionary.
        """
        for category, ce_list in counterexamples.items():
            for ce in ce_list:
                report = self.diagnose(ce, candidate_rule)
                ce.diagnosis = report.category
                ce.diagnostic_evidence = report.evidence
                ce.suggested_action = report.suggested_action
        return counterexamples
