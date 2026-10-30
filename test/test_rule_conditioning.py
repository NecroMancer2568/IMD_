"""
Automated unit tests for rule-conditioned operator selection.
"""

import pytest

from src.ids_agent.mutation.rule_conditioning import RuleConditioningInspector
from src.ids_agent.mutation.schemas import HTTPBuffer, OperatorSplit


def test_rule_inspection():
    inspector = RuleConditioningInspector()

    # Rule targeting http.uri
    rule_uri = 'alert http any any -> any any (msg:"Test URI"; http.uri; content:"/admin"; sid:9900001; rev:1;)'
    info = inspector.inspect_rule(rule_uri)
    assert info["valid_syntax"] is True
    assert info["sid"] == 9900001
    assert HTTPBuffer.HTTP_URI in info["buffers"]
    assert "/admin" in info["contents"]

    # Rule targeting http.request_body
    rule_body = 'alert http any any -> any any (msg:"Test Body"; http.request_body; content:"DROP TABLE"; sid:9900002; rev:1;)'
    info_body = inspector.inspect_rule(rule_body)
    assert info_body["valid_syntax"] is True
    assert HTTPBuffer.HTTP_REQUEST_BODY in info_body["buffers"]
    assert "DROP TABLE" in info_body["contents"]

    # Rule targeting http.header
    rule_hdr = 'alert http any any -> any any (msg:"Test Header"; http.header; content:"User-Agent"; sid:9900003; rev:1;)'
    info_hdr = inspector.inspect_rule(rule_hdr)
    assert HTTPBuffer.HTTP_HEADER in info_hdr["buffers"]

    # Rule with unsupported buffer
    rule_unsupported = 'alert http any any -> any any (msg:"Bad"; http.unknown_buffer; content:"x"; sid:9900004; rev:1;)'
    info_unsup = inspector.inspect_rule(rule_unsupported)
    assert "http.unknown_buffer" in info_unsup["unsupported_buffers"]


def test_operator_selection_for_rule():
    inspector = RuleConditioningInspector()

    rule_uri = 'alert http any any -> any any (msg:"Test URI"; http.uri; content:"/admin"; sid:9900001; rev:1;)'
    ops_uri, info = inspector.select_operators_for_rule(rule_uri, split=OperatorSplit.DEVELOPMENT)

    # Should select URI operators, NOT header operators
    op_ids = [o.operator_id for o in ops_uri]
    assert "case_variation_sql" in op_ids
    assert "url_encoding_unreserved" in op_ids
    assert "case_variation_header" not in op_ids

    # Rule targeting header
    rule_hdr = 'alert http any any -> any any (msg:"Test Header"; http.header; content:"User-Agent"; sid:9900003; rev:1;)'
    ops_hdr, info_h = inspector.select_operators_for_rule(rule_hdr, split=OperatorSplit.DEVELOPMENT)
    op_ids_hdr = [o.operator_id for o in ops_hdr]
    assert "case_variation_header" in op_ids_hdr
    assert "url_encoding_unreserved" not in op_ids_hdr
