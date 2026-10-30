"""
Automated unit tests for mutation operators and registry.
"""

import random
import pytest

from src.ids_agent.mutation.operators import (
    OperatorRegistry,
    CaseVariationSQL,
    CaseVariationHeader,
    URLEncodingUnreserved,
    URLEncodingHexCase,
    URLDoubleEncoding,
    WhitespaceInlineSpace,
    WhitespaceTabNewline,
    WhitespaceNullByte,
    CommentInlineSQL,
    CommentLineSQL,
    ParamReorderIndependent,
    BenignNearMissTokenOverlap,
)
from src.ids_agent.mutation.schemas import SemanticStatus, OperatorSplit
from src.ids_agent.mutation.deduplication import MutationDeduplicator


def test_registry_initialization():
    registry = OperatorRegistry()
    dev_ops = registry.list_operators(split=OperatorSplit.DEVELOPMENT)
    fb_ops = registry.list_operators(split=OperatorSplit.FEEDBACK)
    holdout_ops = registry.list_operators(split=OperatorSplit.LOCKED_HOLDOUT)

    assert len(dev_ops) >= 4
    assert len(fb_ops) >= 3
    assert len(holdout_ops) >= 2


def test_case_variation_sql():
    op = CaseVariationSQL()
    req = {
        "method": "GET",
        "path": "/search",
        "query": "id=1 union select password from users",
        "body": "",
        "headers": {},
        "raw": "GET /search?id=1 union select password from users HTTP/1.1\r\n\r\n",
    }
    assert op.can_apply(req) is True

    rng = random.Random(42)
    mutations = op.mutate(req, rng)
    assert len(mutations) >= 1
    mut_comp, params, status, evidence = mutations[0]

    assert status == SemanticStatus.VERIFIED_EQUIVALENT
    assert "union" in mut_comp["query"].lower()
    # Check casing changed
    assert mut_comp["query"] != req["query"]


def test_case_variation_header():
    op = CaseVariationHeader()
    req = {
        "method": "GET",
        "path": "/item",
        "query": "id=1",
        "body": "",
        "headers": {"User-Agent": "Mozilla/5.0"},
        "raw": "GET /item?id=1 HTTP/1.1\r\nUser-Agent: Mozilla/5.0\r\n\r\n",
    }
    assert op.can_apply(req) is True

    rng = random.Random(42)
    mutations = op.mutate(req, rng)
    assert len(mutations) == 1
    mut_comp, params, status, _ = mutations[0]
    assert status == SemanticStatus.VERIFIED_EQUIVALENT
    # Key changed casing
    assert "user-agent" in [k.lower() for k in mut_comp["headers"].keys()]


def test_url_encoding_unreserved():
    op = URLEncodingUnreserved()
    req = {
        "method": "GET",
        "path": "/test",
        "query": "name=admin",
        "body": "",
        "headers": {},
        "raw": "GET /test?name=admin HTTP/1.1\r\n\r\n",
    }
    assert op.can_apply(req) is True

    rng = random.Random(42)
    mutations = op.mutate(req, rng)
    assert len(mutations) >= 1
    mut_comp, params, status, _ = mutations[0]
    assert "%" in mut_comp["query"]
    assert status == SemanticStatus.VERIFIED_EQUIVALENT


def test_url_encoding_hex_case():
    op = URLEncodingHexCase()
    req = {
        "method": "GET",
        "path": "/test",
        "query": "id=2%2f",
        "body": "",
        "headers": {},
        "raw": "GET /test?id=2%2f HTTP/1.1\r\n\r\n",
    }
    assert op.can_apply(req) is True

    rng = random.Random(42)
    mutations = op.mutate(req, rng)
    assert len(mutations) >= 1
    mut_comp, params, status, _ = mutations[0]
    assert "%2F" in mut_comp["query"]
    assert status == SemanticStatus.VERIFIED_EQUIVALENT


def test_url_double_encoding_holdout():
    op = URLDoubleEncoding()
    assert op.operator_split == OperatorSplit.LOCKED_HOLDOUT

    req = {
        "method": "GET",
        "path": "/test",
        "query": "id=2%2F",
        "body": "",
        "headers": {},
        "raw": "GET /test?id=2%2F HTTP/1.1\r\n\r\n",
    }
    assert op.can_apply(req) is True

    rng = random.Random(42)
    mutations = op.mutate(req, rng)
    assert len(mutations) >= 1
    mut_comp, params, status, _ = mutations[0]
    assert "%252F" in mut_comp["query"]
    assert status == SemanticStatus.CONDITIONALLY_VERIFIED


def test_whitespace_inline_space():
    op = WhitespaceInlineSpace()
    req = {
        "method": "GET",
        "path": "/test",
        "query": "id=1%20or%201=1",
        "body": "",
        "headers": {},
        "raw": "GET /test?id=1%20or%201=1 HTTP/1.1\r\n\r\n",
    }
    assert op.can_apply(req) is True

    rng = random.Random(42)
    mutations = op.mutate(req, rng)
    assert len(mutations) >= 1
    mut_comp, params, status, _ = mutations[0]
    assert "%20%20" in mut_comp["query"]
    assert status == SemanticStatus.VERIFIED_EQUIVALENT


def test_whitespace_tab_newline():
    op = WhitespaceTabNewline()
    req = {
        "method": "GET",
        "path": "/test",
        "query": "id=1%20union%20select",
        "body": "",
        "headers": {},
        "raw": "GET /test?id=1%20union%20select HTTP/1.1\r\n\r\n",
    }
    assert op.can_apply(req) is True

    rng = random.Random(42)
    mutations = op.mutate(req, rng)
    assert len(mutations) >= 1
    mut_comp, params, status, _ = mutations[0]
    assert "%09" in mut_comp["query"]
    assert status == SemanticStatus.VERIFIED_EQUIVALENT


def test_comment_inline_sql():
    op = CommentInlineSQL()
    req = {
        "method": "GET",
        "path": "/test",
        "query": "id=1%20union%20select",
        "body": "",
        "headers": {},
        "raw": "GET /test?id=1%20union%20select HTTP/1.1\r\n\r\n",
    }
    assert op.can_apply(req) is True

    rng = random.Random(42)
    mutations = op.mutate(req, rng)
    assert len(mutations) >= 1
    mut_comp, params, status, _ = mutations[0]
    assert "/**/" in mut_comp["query"]
    assert status == SemanticStatus.VERIFIED_EQUIVALENT


def test_param_reorder_independent():
    op = ParamReorderIndependent()
    req = {
        "method": "GET",
        "path": "/shop",
        "query": "item=10&cat=books&page=2",
        "body": "",
        "headers": {},
        "raw": "GET /shop?item=10&cat=books&page=2 HTTP/1.1\r\n\r\n",
    }
    assert op.can_apply(req) is True

    rng = random.Random(42)
    mutations = op.mutate(req, rng)
    assert len(mutations) >= 1
    mut_comp, params, status, _ = mutations[0]
    assert mut_comp["query"] != req["query"]
    # Check all key-values are preserved
    assert "item=10" in mut_comp["query"]
    assert "cat=books" in mut_comp["query"]
    assert "page=2" in mut_comp["query"]
    assert status == SemanticStatus.VERIFIED_EQUIVALENT


def test_benign_nearmiss_token_overlap():
    op = BenignNearMissTokenOverlap()
    # Applied only to benign requests!
    mal_req = {"label": "malicious", "query": "q=test"}
    assert op.can_apply(mal_req) is False

    ben_req = {
        "label": "benign",
        "method": "GET",
        "path": "/search",
        "query": "q=news",
        "body": "",
        "headers": {},
        "raw": "GET /search?q=news HTTP/1.1\r\n\r\n",
    }
    assert op.can_apply(ben_req) is True

    rng = random.Random(42)
    mutations = op.mutate(ben_req, rng)
    assert len(mutations) >= 1
    mut_comp, params, status, _ = mutations[0]
    assert mut_comp["query"] != ben_req["query"]
    assert status == SemanticStatus.VERIFIED_EQUIVALENT


def test_deduplicator():
    dedup = MutationDeduplicator()
    from src.ids_agent.mutation.schemas import MutationRecord

    r1 = MutationRecord(
        mutation_id="m1", parent_id="p1", parent_group_id="g1", candidate_rule_sid=100,
        mutation_operator="op1", mutation_operator_version="1.0", operator_split="dev",
        mutation_parameters={}, original_value_hash="orig_h", mutated_value_hash="mut_h_same",
        original_request_id="1", mutated_request="GET /a HTTP/1.1", raw="GET /a HTTP/1.1",
        method="GET", path="/a", query="", body="", headers={}, expected_label="malicious",
        label_source="test", semantic_validation_status="verified_equivalent",
        semantic_validation_evidence="ok", rule_conditioned=False, target_http_buffer="http.uri",
        research_partition="attack_mutations",
    )
    r2 = MutationRecord(
        mutation_id="m2", parent_id="p1", parent_group_id="g1", candidate_rule_sid=100,
        mutation_operator="op2", mutation_operator_version="1.0", operator_split="dev",
        mutation_parameters={}, original_value_hash="orig_h", mutated_value_hash="mut_h_same",
        original_request_id="1", mutated_request="GET /a HTTP/1.1", raw="GET /a HTTP/1.1",
        method="GET", path="/a", query="", body="", headers={}, expected_label="malicious",
        label_source="test", semantic_validation_status="verified_equivalent",
        semantic_validation_evidence="ok", rule_conditioned=False, target_http_buffer="http.uri",
        research_partition="attack_mutations",
    )

    is_new1, rec1 = dedup.add_or_merge(r1)
    assert is_new1 is True

    is_new2, rec2 = dedup.add_or_merge(r2)
    assert is_new2 is False
    assert dedup.duplicates_suppressed == 1
    assert "op2" in rec2.contributing_operators
