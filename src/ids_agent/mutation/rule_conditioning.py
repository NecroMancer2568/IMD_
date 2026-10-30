"""
Rule conditioning module.

Inspects candidate Suricata rules, extracts target HTTP buffers and match
patterns, and maps them to relevant mutation operators.
"""

import re
from typing import Any, Dict, List, Optional, Set, Tuple

from ..rules import parse_rule
from .operators import BaseMutationOperator, OperatorRegistry
from .schemas import HTTPBuffer, OperatorSplit


class RuleConditioningInspector:
    def __init__(self, registry: Optional[OperatorRegistry] = None):
        self.registry = registry or OperatorRegistry()

    def inspect_rule(self, rule_str: str) -> Dict[str, Any]:
        """
        Parse rule and identify target buffers, matched patterns, and options.
        """
        parsed = parse_rule(rule_str)
        if not parsed or not parsed.get("options"):
            return {
                "valid_syntax": False,
                "error": "Could not parse rule options",
                "buffers": [],
                "contents": [],
                "sid": None,
            }

        opts = parsed["options"]
        sid = parsed.get("sid")

        # Detect buffers
        buffers = []
        if "http.uri" in opts:
            buffers.append(HTTPBuffer.HTTP_URI)
        if "http.uri.raw" in opts:
            buffers.append(HTTPBuffer.HTTP_URI_RAW)
        if "http.request_body" in opts:
            buffers.append(HTTPBuffer.HTTP_REQUEST_BODY)
        if "http.header" in opts:
            buffers.append(HTTPBuffer.HTTP_HEADER)
        if "http.method" in opts:
            buffers.append(HTTPBuffer.HTTP_METHOD)

        # Detect unsupported buffers
        unsupported = []
        for opt_key in opts:
            if opt_key.startswith("http.") and opt_key not in [
                "http.uri", "http.uri.raw", "http.request_body", "http.header", "http.method"
            ]:
                unsupported.append(opt_key)

        # Extract contents
        raw_contents = opts.get("content", [])
        contents = []
        for c in raw_contents:
            if isinstance(c, str):
                c_clean = c.strip('"')
                contents.append(c_clean)

        nocase = "nocase" in opts

        return {
            "valid_syntax": True,
            "sid": sid,
            "buffers": buffers,
            "unsupported_buffers": unsupported,
            "contents": contents,
            "nocase": nocase,
            "options": opts,
        }

    def select_operators_for_rule(
        self,
        rule_str: str,
        split: Optional[OperatorSplit] = None,
    ) -> Tuple[List[BaseMutationOperator], Dict[str, Any]]:
        """
        Select operators conditioned on the candidate rule's target buffers.
        """
        info = self.inspect_rule(rule_str)
        if not info["valid_syntax"]:
            return [], info

        target_buffers = set(info["buffers"])
        if not target_buffers:
            # Default to http.uri if no buffer specified explicitly
            target_buffers.add(HTTPBuffer.HTTP_URI)

        all_ops = self.registry.list_operators(split=split)
        selected_ops = []

        for op in all_ops:
            if op.target_buffer in target_buffers:
                selected_ops.append(op)

        return selected_ops, info
