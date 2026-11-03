"""
Unit and regression tests for Semantic Rule Linter (Step 5).
Uses real failure rules from Step 4 evaluations and verified positive/negative controls.
"""

import pytest
from unittest.mock import MagicMock, patch
from src.ids_agent.rule_linter import lint_rule, RuleLinter
from src.ids_agent.acceptance.policy import AcceptancePolicy
from src.ids_agent.refinement.feedback import FeedbackFormatter
from src.ids_agent.refinement.history import CandidateHistoryTracker
from src.ids_agent.refinement.engine import RefinementEngine
from src.ids_agent.refinement.schemas import CandidateRule, RefinementMode


# ============================================================
# NEGATIVE TEST FIXTURES (From actual Step 4 failures)
# ============================================================

def test_linter_negative_destructive_offset_on_method():
    """Negative 1: http.method; content:"POST"; offset:1; -> METHOD_FULL_TOKEN_OFFSET"""
    rule = (
        'alert http $HOME_NET any -> $HOME_NET any ('
        'msg:"Malicious POST"; sid:9900003; rev:1; '
        'http.method; content:"POST"; offset:1; '
        'http.uri; content:"/tienda1/publico/anadir.jsp";'
        ')'
    )
    res = lint_rule(rule)
    assert res["valid"] is False
    codes = [e["code"] for e in res["errors"]]
    assert "METHOD_FULL_TOKEN_OFFSET" in codes


def test_linter_negative_payload_in_method_buffer():
    """Negative 2: Form payload in http.method buffer -> METHOD_BUFFER_CONTENT_MISMATCH"""
    rule = (
        'alert http $HOME_NET any -> $HOME_NET any ('
        'msg:"HTTP POST request with malicious payload"; sid:9900005; rev:3; '
        'http.method; content:"modo=entrar&login=bob%40%3CSCRipt%3Ealert%28Paros%29%3C%2FscrIPT%3E.parosproxy.org&pwd=84m3ri156&remember=on&B1=Entrar"; '
        'offset:1; nocase;'
        ')'
    )
    res = lint_rule(rule)
    assert res["valid"] is False
    codes = [e["code"] for e in res["errors"]]
    assert "METHOD_BUFFER_CONTENT_MISMATCH" in codes


def test_linter_negative_body_payload_in_header_buffer():
    """Negative 3: Body-like payload placed in http.header -> BUFFER_PAYLOAD_MISMATCH"""
    rule = (
        'alert http $HOME_NET any -> $HOME_NET any ('
        'msg:"Malicious GET request"; sid:9900003; rev:4; '
        'http.method; content:"GET"; '
        'http.header; content:"id=2%2F&nombre=Jam%F3n+Ib%E9rico&precio=85&cantidad=49&B1=A%F1adir+al+carrito";'
        ')'
    )
    res = lint_rule(rule)
    assert res["valid"] is False
    codes = [e["code"] for e in res["errors"]]
    assert "BUFFER_PAYLOAD_MISMATCH" in codes


def test_linter_negative_get_request_uses_request_body_buffer():
    """Negative 4: GET request places query in http.request_body -> BODY_BUFFER_ON_GET_REQUEST"""
    rule = (
        'alert http $HOME_NET any -> $HOME_NET any ('
        'msg:"Malicious request"; sid:9900003; rev:1; '
        'http.method; content:"GET"; '
        'http.request_body; content:"id=2%2F";'
        ')'
    )
    evidence = {
        "method": "GET",
        "path": "/tienda1/publico/anadir.jsp",
        "query": "id=2%2F&nombre=Jamon",
        "body": ""
    }
    res = lint_rule(rule, evidence=evidence)
    assert res["valid"] is False
    codes = [e["code"] for e in res["errors"]]
    assert "BODY_BUFFER_ON_GET_REQUEST" in codes


def test_linter_negative_corrupted_hex_encoding():
    """Negative 5: Corrupted encoding (Jam%n instead of Jam%F3n) -> CORRUPTED_HEX_ENCODING"""
    rule = (
        'alert http $HOME_NET any -> $HOME_NET any ('
        'msg:"Corrupted encoding rule"; sid:9900001; rev:1; '
        'http.uri; content:"/tienda1/publico/anadir.jsp?nombre=Jam%n+Ib%nrico";'
        ')'
    )
    evidence = {
        "method": "GET",
        "path": "/tienda1/publico/anadir.jsp",
        "query": "nombre=Jam%F3n+Ib%E9rico",
        "body": ""
    }
    res = lint_rule(rule, evidence=evidence)
    assert res["valid"] is False
    codes = [e["code"] for e in res["errors"]]
    assert "CORRUPTED_HEX_ENCODING" in codes


# ============================================================
# POSITIVE TEST FIXTURES
# ============================================================

def test_linter_positive_clean_method_match():
    """Positive 1: Clean method match without illegal offset."""
    rule = 'alert http $HOME_NET any -> $HOME_NET any (msg:"Clean method"; http.method; content:"POST"; sid:9900001; rev:1;)'
    res = lint_rule(rule)
    assert res["valid"] is True
    assert len(res["errors"]) == 0


def test_linter_positive_uri_query_match():
    """Positive 2: Valid normalized URI match for GET query."""
    rule = 'alert http $HOME_NET any -> $HOME_NET any (msg:"URI query match"; http.uri; content:"/tienda1/publico/anadir.jsp?id=2"; sid:9900002; rev:1;)'
    res = lint_rule(rule)
    assert res["valid"] is True
    assert len(res["errors"]) == 0


def test_linter_positive_post_body_with_evidence():
    """Positive 3: POST body match with matching POST request evidence."""
    rule = (
        'alert http $HOME_NET any -> $HOME_NET any ('
        'msg:"POST body attack"; http.method; content:"POST"; '
        'http.request_body; content:"login=admin"; sid:9900003; rev:1;'
        ')'
    )
    evidence = {
        "method": "POST",
        "path": "/login.jsp",
        "query": "",
        "body": "login=admin&pwd=123"
    }
    res = lint_rule(rule, evidence=evidence)
    assert res["valid"] is True
    assert len(res["errors"]) == 0


def test_linter_positive_multi_buffer_transition():
    """Positive 4: Correct transitions between method, uri, and request_body."""
    rule = (
        'alert http $HOME_NET any -> $HOME_NET 8080 ('
        'msg:"Multi buffer valid rule"; '
        'http.method; content:"POST"; '
        'http.uri; content:"/tienda1/publico/anadir.jsp"; '
        'http.request_body; content:"DROP+TABLE"; nocase; '
        'sid:9900004; rev:1;'
        ')'
    )
    res = lint_rule(rule)
    assert res["valid"] is True
    assert len(res["errors"]) == 0


def test_linter_positive_legitimate_nonzero_offset_on_uri():
    """Positive 5: Legitimate non-zero offset on URI buffer (not contradictory)."""
    rule = (
        'alert http $HOME_NET any -> $HOME_NET 8080 ('
        'msg:"Legitimate offset on URI"; '
        'http.uri; content:"anadir.jsp"; offset:15; '
        'sid:9900005; rev:1;'
        ')'
    )
    res = lint_rule(rule)
    assert res["valid"] is True
    assert len(res["errors"]) == 0


# ============================================================
# INTEGRATION & POLICY TESTS
# ============================================================

def test_acceptance_policy_blocks_semantic_lint_failure():
    """Gate 0 in AcceptancePolicy blocks rules that fail semantic linting."""
    policy = AcceptancePolicy(require_suricata_validation=False, require_semantic_lint=True)
    rule_with_offset_on_method = (
        'alert http any any -> any any ('
        'msg:"Bad offset"; http.method; content:"POST"; offset:1; sid:9900010; rev:1;'
        ')'
    )
    cand_metrics = {
        "tp": 10, "fn": 0, "fp": 0, "tn": 10, "total": 20,
        "tpr": 1.0, "recall": 1.0, "fpr": 0.0, "f1": 1.0,
        "decisions": [],
        "target_sid": 9900010,
    }
    decision = policy.evaluate_candidate(
        candidate_rule=rule_with_offset_on_method,
        candidate_version=1,
        candidate_metrics=cand_metrics,
    )
    assert decision.accepted is False
    assert decision.status == "REJECTED"
    assert decision.gate_results["gate0_semantic_lint"] is False
    assert any("METHOD_FULL_TOKEN_OFFSET" in r for r in decision.reasons)


def test_feedback_formatter_includes_lint_diagnostics():
    """Lint diagnostics are forwarded into LLM refinement feedback."""
    lint_report = {
        "valid": False,
        "errors": [{
            "code": "METHOD_FULL_TOKEN_OFFSET",
            "explanation": "Exact method cannot match with offset.",
            "recommendation": "Remove offset from http.method."
        }],
        "warnings": [{
            "code": "OVERLY_SPECIFIC_BODY_LITERAL",
            "explanation": "Long body literal overfits.",
            "recommendation": "Match minimal distinctive token."
        }]
    }
    formatted = FeedbackFormatter.format_prompt(
        mode=RefinementMode.E1_BASELINE_FEEDBACK,
        request={"method": "POST", "path": "/test", "query": "", "body": "a=1"},
        current_rule='alert http any any -> any any (http.method; content:"POST"; offset:1; sid:1; rev:1;)',
        retrieved_rules=[],
        sid=9900020,
        lint_result=lint_report
    )
    assert "SEMANTIC RULE LINT DIAGNOSTICS" in formatted
    assert "METHOD_FULL_TOKEN_OFFSET" in formatted
    assert "OVERLY_SPECIFIC_BODY_LITERAL" in formatted


# ============================================================
# STEP 5.1 PRE-PILOT REGRESSION TESTS
# ============================================================

def test_linter_executes_before_suricata_syntax_and_blocks():
    """Test 1 & 2: Hard lint errors prevent Suricata validation and traffic evaluation."""
    policy = AcceptancePolicy(require_suricata_validation=True, require_semantic_lint=True)
    # A rule that Suricata syntax validation would accept (suricata -T returns 0),
    # but semantic linter correctly rejects as impossible match.
    bad_rule = 'alert http any any -> any any (msg:"Bad offset"; http.method; content:"POST"; offset:1; sid:9900030; rev:1;)'
    cand_metrics = {"total": 20, "tp": 10, "decisions": []}
    
    decision = policy.evaluate_candidate(
        candidate_rule=bad_rule,
        candidate_version=1,
        candidate_metrics=cand_metrics
    )
    assert decision.accepted is False
    assert decision.gate_results["gate0_semantic_lint"] is False
    # Structural validity gate (Gate 1) must not even be reached or executed
    assert "gate1_structural_validity" not in decision.gate_results


def test_valid_rule_reaches_suricata_validation():
    """Test 3: Valid rule passes semantic lint and reaches structural validation."""
    policy = AcceptancePolicy(require_suricata_validation=True, require_semantic_lint=True)
    clean_rule = 'alert http $HOME_NET any -> $HOME_NET 8080 (msg:"Clean rule"; http.uri; content:"/login"; sid:9900031; rev:1;)'
    cand_metrics = {
        "total": 20, "tp": 10, "fn": 0, "fp": 0, "tn": 10,
        "tpr": 1.0, "recall": 1.0, "fpr": 0.0, "f1": 1.0,
        "decisions": [], "target_sid": 9900031
    }
    decision = policy.evaluate_candidate(
        candidate_rule=clean_rule,
        candidate_version=1,
        candidate_metrics=cand_metrics
    )
    assert decision.gate_results.get("gate0_semantic_lint") is True
    assert decision.gate_results.get("gate1_structural_validity") is True


def test_get_request_verified_empty_body_produces_error():
    """Test 4: GET request with verified empty body produces hard error when request_body used."""
    rule = 'alert http any any -> any any (msg:"Test"; http.request_body; content:"id=1"; sid:9900032; rev:1;)'
    evidence = {"method": "GET", "body": "", "uri": "/search?id=1"}
    res = lint_rule(rule, evidence=evidence)
    assert res["valid"] is False
    assert any(e["code"] == "BODY_BUFFER_ON_GET_REQUEST" for e in res["errors"])


def test_get_request_verified_nonempty_body_not_rejected():
    """Test 5: GET request with verified nonempty body is not rejected merely because it's a GET."""
    rule = 'alert http any any -> any any (msg:"Test"; http.request_body; content:"search_query"; sid:9900033; rev:1;)'
    evidence = {"method": "GET", "body": "search_query=malicious_payload", "uri": "/search"}
    res = lint_rule(rule, evidence=evidence)
    assert res["valid"] is True
    assert not any(e["code"] == "BODY_BUFFER_ON_GET_REQUEST" for e in res["errors"])


def test_get_request_unknown_body_produces_warning_not_error():
    """Test 6: GET request with unknown/missing body produces warning, not a hard error."""
    rule = 'alert http any any -> any any (msg:"Test"; http.request_body; content:"id=1"; sid:9900034; rev:1;)'
    evidence = {"method": "GET", "uri": "/search?id=1"}  # 'body' key is omitted (unknown)
    res = lint_rule(rule, evidence=evidence)
    assert res["valid"] is True  # Warning does not block validity
    assert len(res["errors"]) == 0
    assert any(w["code"] == "BODY_BUFFER_UNCERTAIN_ON_GET" for w in res["warnings"])


def test_post_request_nonempty_body_correctly_handled():
    """Test 7: POST request with nonempty body matching literal succeeds."""
    rule = 'alert http any any -> any any (msg:"Test"; http.method; content:"POST"; http.request_body; content:"passwd=admin"; sid:9900035; rev:1;)'
    evidence = {"method": "POST", "body": "user=bob&passwd=admin", "uri": "/login"}
    res = lint_rule(rule, evidence=evidence)
    assert res["valid"] is True
    assert len(res["errors"]) == 0


def test_missing_evidence_does_not_fabricate_conclusions():
    """Test 8: Missing method/body evidence does not cause fabricated conclusions."""
    rule = 'alert http any any -> any any (msg:"Test"; http.method; content:"GET"; http.request_body; content:"param=val"; sid:9900036; rev:1;)'
    # Completely empty evidence
    res = lint_rule(rule, evidence={})
    assert res["valid"] is True
    assert len(res["errors"]) == 0


def test_original_llm_rule_preserved_after_rejection():
    """Test 9: Original LLM response and rule are preserved in candidate record upon lint rejection."""
    raw_llm = 'alert http any any -> any any (msg:"Bad"; http.method; content:"POST"; offset:1; sid:9900037; rev:1;)'
    rule_text = raw_llm.strip()
    lint_report = lint_rule(rule_text)
    
    cand = CandidateRule(
        candidate_id="cand_v1_9900037",
        parent_candidate_id=None,
        candidate_version=1,
        sid=9900037,
        rule_text=rule_text,
        syntax_valid=False,
        evaluation_status="syntax_failed",
        accepted=False,
        rejection_reason="Semantic linting failed",
        raw_llm_response=raw_llm,
        prompt_used="mock prompt",
        lint_report=lint_report
    )
    
    cand_dict = cand.to_dict()
    assert cand_dict["rule_text"] == raw_llm
    assert cand_dict["raw_llm_response"] == raw_llm
    assert cand_dict["lint_report"]["valid"] is False


# ============================================================
# STEP 6.1 OFFSET, DEPTH, AND INITIAL RECOVERY TESTS
# ============================================================

def test_linter_content_offset_excludes_evidence_uri():
    """Test 11: Emits CONTENT_OFFSET_EXCLUDES_EVIDENCE when offset excludes start of URI pattern."""
    rule = (
        'alert http any any -> any any ('
        'msg:"Bad URI offset"; '
        'http.uri; content:"/tienda1/publico/anadir.jsp"; offset:1; sid:9900040; rev:1;'
        ')'
    )
    evidence = {
        "uri": "http://localhost:8080/tienda1/publico/anadir.jsp",
        "method": "POST"
    }
    res = lint_rule(rule, evidence=evidence)
    assert res["valid"] is False
    codes = [e["code"] for e in res["errors"]]
    assert "CONTENT_OFFSET_EXCLUDES_EVIDENCE" in codes


def test_linter_content_offset_excludes_evidence_body():
    """Test 12: Emits CONTENT_OFFSET_EXCLUDES_EVIDENCE when offset excludes start of body pattern."""
    rule = (
        'alert http any any -> any any ('
        'msg:"Bad body offset"; '
        'http.request_body; content:"id=2"; offset:1; sid:9900041; rev:1;'
        ')'
    )
    evidence = {
        "body": "id=2&nombre=Jamon",
        "method": "POST"
    }
    res = lint_rule(rule, evidence=evidence)
    assert res["valid"] is False
    codes = [e["code"] for e in res["errors"]]
    assert "CONTENT_OFFSET_EXCLUDES_EVIDENCE" in codes


def test_linter_content_depth_too_shallow():
    """Test 13: Emits CONTENT_DEPTH_TOO_SHALLOW when depth window is smaller than content pattern length."""
    rule = (
        'alert http any any -> any any ('
        'msg:"Depth too shallow"; '
        'http.method; content:"POST"; depth:1; sid:9900042; rev:1;'
        ')'
    )
    res = lint_rule(rule)
    assert res["valid"] is False
    codes = [e["code"] for e in res["errors"]]
    assert "CONTENT_DEPTH_TOO_SHALLOW" in codes


def test_linter_valid_nonzero_offset_allowed_when_supported():
    """Test 14: Nonzero offset is allowed when pattern occurs at or after that offset."""
    rule = (
        'alert http any any -> any any ('
        'msg:"Valid offset"; '
        'http.uri; content:"anadir.jsp"; offset:5; sid:9900043; rev:1;'
        ')'
    )
    evidence = {
        "uri": "/tienda1/publico/anadir.jsp",
        "method": "GET"
    }
    res = lint_rule(rule, evidence=evidence)
    assert res["valid"] is True
    assert not any(e["code"] == "CONTENT_OFFSET_EXCLUDES_EVIDENCE" for e in res["errors"])


def test_initial_bounded_lint_recovery_succeeds():
    """Test 1 & 2 & 3: Initial invalid candidate triggers a lint-guided retry and succeeds."""
    from src.ids_agent.refinement.engine import RefinementEngine
    from src.ids_agent.acceptance.policy import AcceptancePolicy
    from src.ids_agent.refinement.history import CandidateHistoryTracker

    class MockRetryLLM:
        def __init__(self):
            self.calls = 0

        def chat(self, system, prompt):
            self.calls += 1
            if self.calls == 1:
                # First call: produces invalid offset on method
                return 'alert http 127.0.0.1 any -> 127.0.0.1 8080 (msg:"Bad Method"; http.method; content:"POST"; offset:1; sid:9900044; rev:1;)'
            else:
                # Retry call: corrects offset based on lint feedback
                assert "SEMANTIC LINT DIAGNOSTICS" in prompt
                assert "METHOD_FULL_TOKEN_OFFSET" in prompt
                return 'alert http 127.0.0.1 any -> 127.0.0.1 8080 (msg:"Clean Method"; http.method; content:"POST"; http.uri; content:"/login"; sid:9900044; rev:1;)'

        def extract_rule(self, text):
            return text.strip()

    llm = MockRetryLLM()
    tracker = CandidateHistoryTracker()
    policy = AcceptancePolicy(min_true_positives=0, require_suricata_validation=False)

    engine = RefinementEngine(
        llm=llm,
        rag=None,
        acceptance_policy=policy,
        history_tracker=tracker,
        max_initial_lint_retries=2
    )

    seed = {"method": "POST", "path": "/login", "raw": "POST /login HTTP/1.1\r\n\r\n", "body": ""}
    with patch("src.ids_agent.refinement.engine.validate_rule", return_value={"valid": True, "stderr": ""}), \
         patch("src.ids_agent.refinement.engine.evaluate_rule", return_value={"total": 10, "tp": 1, "fp": 0, "tn": 9, "fn": 0, "alerts": 1, "recall": 1.0, "fpr": 0.0, "f1": 1.0, "decisions": [{"request_id": "req1", "label": "malicious", "alerted": True}]}):
        res = engine.run_refinement(
            seed_request=seed,
            discovery_requests=[],
            discovery_pcap="",
            acceptance_requests=[],
            acceptance_pcap="",
            mode=RefinementMode.E0_ZERO_SHOT,
            max_iterations=0
        )

    assert res["status"] == "completed"
    assert res["accepted_rule"] is not None
    assert res["accepted_rule"]["rule_text"].startswith('alert http 127.0.0.1 any -> 127.0.0.1 8080')
    assert "offset:1" not in res["accepted_rule"]["rule_text"]
    # Check that Candidate v1 was preserved as failed and Candidate v2 succeeded
    hist = tracker.get_history()
    assert len(hist) == 2
    assert hist[0].candidate_version == 1
    assert hist[0].evaluation_status == "not_run_lint_blocked"
    assert hist[0].syntax_valid is None
    assert hist[1].candidate_version == 2
    assert hist[1].accepted is True


def test_initial_lint_recovery_exceeds_max_retries():
    """Test 4 & 5: Maximum retry count is enforced and all failed attempts are preserved."""
    from src.ids_agent.refinement.engine import RefinementEngine
    from src.ids_agent.acceptance.policy import AcceptancePolicy
    from src.ids_agent.refinement.history import CandidateHistoryTracker

    class StubbornLLM:
        def chat(self, system, prompt):
            # Always returns invalid method offset
            return 'alert http 127.0.0.1 any -> 127.0.0.1 8080 (msg:"Bad"; http.method; content:"POST"; offset:1; sid:9900045; rev:1;)'

        def extract_rule(self, text):
            return text.strip()

    llm = StubbornLLM()
    tracker = CandidateHistoryTracker()
    policy = AcceptancePolicy(min_true_positives=0, require_suricata_validation=False)

    engine = RefinementEngine(
        llm=llm,
        rag=None,
        acceptance_policy=policy,
        history_tracker=tracker,
        max_initial_lint_retries=2
    )

    seed = {"method": "POST", "path": "/login", "raw": "POST /login HTTP/1.1\r\n\r\n", "body": ""}
    with patch("src.ids_agent.refinement.engine.validate_rule", return_value={"valid": True, "stderr": ""}), \
         patch("src.ids_agent.refinement.engine.evaluate_rule", return_value={"total": 10, "tp": 1, "fp": 0, "tn": 9, "fn": 0, "alerts": 1, "recall": 1.0, "fpr": 0.0, "f1": 1.0, "decisions": [{"request_id": "req1", "label": "malicious", "alerted": True}]}):
        res = engine.run_refinement(
            seed_request=seed,
            discovery_requests=[],
            discovery_pcap="",
            acceptance_requests=[],
            acceptance_pcap="",
            mode=RefinementMode.E0_ZERO_SHOT,
            max_iterations=0
        )

    assert res["status"] == "initial_semantic_failed"
    assert res["accepted_rule"] is None
    hist = tracker.get_history()
    # 1 initial + 2 retries = 3 recorded candidates
    assert len(hist) == 3
    for i, c in enumerate(hist):
        assert c.candidate_version == i + 1
        assert c.evaluation_status == "not_run_lint_blocked"
        assert c.syntax_valid is None
        assert "METHOD_FULL_TOKEN_OFFSET" in c.rejection_reason


def test_prompt_construction_request_body_evidence_consistency():
    """Test 10: Prompts instruct evidence-first selection for http.request_body without POST-only restriction."""
    from src.ids_agent.prompts import generation_prompt, refinement_prompt, SURICATA_HTTP_CONTRACT
    from src.ids_agent.llm import SYSTEM
    from src.ids_agent.refinement.feedback import FeedbackFormatter

    # 1. System prompt check
    assert "select http.request_body when actual request evidence contains the body content, regardless of HTTP method" in SYSTEM
    assert "Never infer body presence solely from POST or body absence solely from GET" in SYSTEM

    # 2. Generation prompt check
    req = {"method": "GET", "path": "/test", "query": "a=1", "body": "some_body", "raw": "GET /test HTTP/1.1\r\n\r\n"}
    gen_p = generation_prompt(req, [], 9900099)
    assert "Use `http.request_body;` when the actual request evidence contains the relevant body content, regardless of HTTP method" in gen_p
    assert "Never infer body presence solely from POST or body absence solely from GET" in gen_p
    assert "match against `http.uri;` or `http.uri.raw;`, NOT `http.request_body;`" in gen_p

    # 3. Refinement prompt check
    ref_p = refinement_prompt(req, "alert http ...", "feedback", [], 9900099)
    assert "Use `http.request_body;` when the actual request evidence contains the relevant body content, regardless of HTTP method" in ref_p
    assert "When the attack payload is in the URI query string, place it in `http.uri;` or `http.uri.raw;`, not in `http.request_body;`" in ref_p

    # 4. Refinement feedback formatter check across E1-E5
    for mode in [RefinementMode.E1_BASELINE_FEEDBACK, RefinementMode.E2_ATTACK_COUNTEREXAMPLES, RefinementMode.E4_DUAL_SIDED_COUNTEREXAMPLES, RefinementMode.E5_DUAL_SIDED_REGRESSION_SAFE]:
        fmt_p = FeedbackFormatter.format_prompt(mode, req, "alert http ...", [], 9900099)
        assert "Select `http.request_body;` when the actual request evidence contains the relevant body content, regardless of HTTP method" in fmt_p
        assert "Never infer body presence solely from POST or body absence solely from GET" in fmt_p


# ==============================================================================
# Step 6.3 Regression Tests: Empty Sticky Buffer and Syntax-Guided Recovery
# ==============================================================================

def test_linter_empty_sticky_buffer_trailing_method():
    """1. Trailing empty http.method buffer."""
    rule = 'alert http any any -> any 8080 (msg:"trailing method"; flow:to_server; http.method; sid:90001; rev:1;)'
    res = lint_rule(rule)
    assert res["valid"] is False
    codes = [e["code"] for e in res["errors"]]
    assert "EMPTY_STICKY_BUFFER" in codes


def test_linter_empty_sticky_buffer_trailing_uri():
    """2. Trailing empty http.uri buffer."""
    rule = 'alert http any any -> any 8080 (msg:"trailing uri"; flow:to_server; http.uri; sid:90002; rev:1;)'
    res = lint_rule(rule)
    assert res["valid"] is False
    assert any(e["code"] == "EMPTY_STICKY_BUFFER" for e in res["errors"])


def test_linter_empty_sticky_buffer_trailing_header():
    """3. Trailing empty http.header buffer."""
    rule = 'alert http any any -> any 8080 (msg:"trailing header"; flow:to_server; http.uri; content:"/login"; http.header; sid:90003; rev:1;)'
    res = lint_rule(rule)
    assert res["valid"] is False
    assert any(e["code"] == "EMPTY_STICKY_BUFFER" for e in res["errors"])


def test_linter_empty_sticky_buffer_multiple_adjacent():
    """4. Multiple adjacent empty buffers."""
    rule = 'alert http any any -> any 8080 (msg:"adjacent empty"; flow:to_server; http.method; http.uri; http.header; sid:90004; rev:1;)'
    res = lint_rule(rule)
    assert res["valid"] is False
    empty_errs = [e for e in res["errors"] if e["code"] == "EMPTY_STICKY_BUFFER"]
    assert len(empty_errs) == 3


def test_linter_empty_buffer_followed_by_valid_buffer():
    """5. Empty buffer followed by a valid buffer."""
    rule = 'alert http any any -> any 8080 (msg:"empty followed by valid"; flow:to_server; http.method; http.uri; content:"/login"; sid:90005; rev:1;)'
    res = lint_rule(rule)
    assert res["valid"] is False
    empty_errs = [e for e in res["errors"] if e["code"] == "EMPTY_STICKY_BUFFER"]
    assert len(empty_errs) == 1
    assert empty_errs[0]["buffer"] == "http.method"


def test_linter_valid_content_following_every_declared_buffer():
    """6. Valid content following every declared buffer."""
    rule = 'alert http any any -> any 8080 (msg:"all valid"; flow:to_server; http.method; content:"POST"; http.uri; content:"/login"; sid:90006; rev:1;)'
    res = lint_rule(rule)
    assert res["valid"] is True
    assert not any(e["code"] == "EMPTY_STICKY_BUFFER" for e in res["errors"])


def test_linter_multiple_content_matches_in_one_buffer():
    """7. Multiple content matches in one buffer."""
    rule = 'alert http any any -> any 8080 (msg:"multi content"; flow:to_server; http.uri; content:"/login"; content:"admin"; sid:90007; rev:1;)'
    res = lint_rule(rule)
    assert res["valid"] is True
    assert not any(e["code"] == "EMPTY_STICKY_BUFFER" for e in res["errors"])


def test_linter_valid_pcre_following_sticky_buffer():
    """8. Valid PCRE following a sticky buffer."""
    rule = 'alert http any any -> any 8080 (msg:"pcre buffer"; flow:to_server; http.uri; pcre:"/admin[0-9]+/i"; sid:90008; rev:1;)'
    res = lint_rule(rule)
    assert res["valid"] is True
    assert not any(e["code"] == "EMPTY_STICKY_BUFFER" for e in res["errors"])


def test_linter_valid_other_payload_inspection_keyword():
    """9. Valid other payload inspection keyword (isdataat, byte_test, byte_jump) following sticky buffer."""
    rule_isdataat = 'alert http any any -> any 8080 (msg:"isdataat"; flow:to_server; http.uri; isdataat:10; sid:90009; rev:1;)'
    assert lint_rule(rule_isdataat)["valid"] is True

    rule_bytetest = 'alert http any any -> any 8080 (msg:"bytetest"; flow:to_server; http.uri; byte_test:1,=,0,0; sid:90010; rev:1;)'
    assert lint_rule(rule_bytetest)["valid"] is True


def test_linter_metadata_not_counting_as_payload_matcher():
    """10. Metadata (msg, sid, rev, classtype) not counting as a payload matcher."""
    rule = 'alert http any any -> any 8080 (http.uri; msg:"meta only"; sid:90011; rev:1; classtype:bad-unknown;)'
    res = lint_rule(rule)
    assert res["valid"] is False
    assert any(e["code"] == "EMPTY_STICKY_BUFFER" for e in res["errors"])


def test_linter_content_modifiers_not_counting_as_matcher():
    """11. Content modifiers (offset, depth, nocase, distance, within) not counting as a matcher by themselves."""
    rule = 'alert http any any -> any 8080 (msg:"mod only"; flow:to_server; http.uri; offset:0; depth:10; nocase; sid:90012; rev:1;)'
    res = lint_rule(rule)
    assert res["valid"] is False
    assert any(e["code"] == "EMPTY_STICKY_BUFFER" for e in res["errors"])


def test_linter_step6_2_malformed_candidate_rejected_at_gate0():
    """12. Step 6.2 actual malformed candidate rejected at Gate 0."""
    rule = (
        'alert http $HOME_NET any -> $HOME_NET 8080 ( '
        'msg:"Malicious POST request to /tienda1/publico/anadir.jsp"; sid:9900001; rev:1; '
        'content:"id=2&nombre=Jam%F3n+Ib%E9rico&precio=85&cantidad=%27%3B+DROP+TABLE+usuarios%3B+SELECT+*+FROM+datos+WHERE+nombre+LIKE+%27%25&B1=A%F1adir+al+carrito"; '
        'offset:0; http.method; http.uri; http.header; http.cookie; http.user_agent; http.host; )'
    )
    ev = {"body": "id=2&nombre=Jam%F3n+Ib%E9rico&precio=85&cantidad=%27%3B+DROP+TABLE+usuarios%3B+SELECT+*+FROM+datos+WHERE+nombre+LIKE+%27%25&B1=A%F1adir+al+carrito"}
    res = lint_rule(rule, evidence=ev)
    assert res["valid"] is False
    empty_errs = [e for e in res["errors"] if e["code"] == "EMPTY_STICKY_BUFFER"]
    assert len(empty_errs) == 6
    warn_codes = [w["code"] for w in res["warnings"]]
    assert "HTTP_CONTENT_BUFFER_UNSCOPED" in warn_codes


def test_candidate_empty_sticky_buffer_triggers_initial_correction():
    """13. A candidate with EMPTY_STICKY_BUFFER triggers initial correction."""
    mock_llm = MagicMock()
    # v1 has empty sticky buffer, v2 corrects it
    v1_rule = 'alert http $HOME_NET any -> $HOME_NET 8080 (msg:"v1"; http.method; sid:9900001; rev:1;)'
    v2_rule = 'alert http $HOME_NET any -> $HOME_NET 8080 (msg:"v2"; http.method; content:"POST"; sid:9900001; rev:1;)'
    mock_llm.extract_rule.side_effect = [v1_rule, v2_rule]
    mock_llm.chat.return_value = "raw response"

    tracker = CandidateHistoryTracker()
    engine = RefinementEngine(
        llm=mock_llm,
        rag=MagicMock(),
        suricata="suricata",
        history_tracker=tracker,
        max_initial_lint_retries=2,
    )

    seed = {"method": "POST", "path": "/test", "raw": "POST /test HTTP/1.1\r\n\r\n"}
    with patch("src.ids_agent.refinement.engine.validate_rule", return_value={"valid": True, "stderr": ""}), \
         patch("src.ids_agent.refinement.engine.evaluate_rule", return_value={"total": 10, "tp": 1, "fp": 0, "tn": 9, "fn": 0, "alerts": 1, "recall": 1.0, "fpr": 0.0, "f1": 1.0, "decisions": [{"request_id": "req1", "label": "malicious", "alerted": True}]}):
        res = engine.run_refinement(
            seed_request=seed,
            discovery_requests=[],
            discovery_pcap="",
            acceptance_requests=[],
            acceptance_pcap="",
            mode=RefinementMode.E0_ZERO_SHOT,
            max_iterations=0
        )

    assert res["status"] == "completed"
    assert res["accepted_rule"]["rule_text"] == v2_rule
    hist = tracker.get_history()
    assert len(hist) == 2
    assert hist[0].evaluation_status == "not_run_lint_blocked"
    assert hist[1].evaluation_status == "completed"


def test_candidate_syntax_error_triggers_syntax_guided_recovery():
    """15 & 16: Gate 1 failure receives Suricata error feedback and recovers within bounded budget."""
    mock_llm = MagicMock()
    # v1 is semantically valid according to linter, but fails Suricata syntax
    v1_rule = 'alert http $HOME_NET any -> $HOME_NET 8080 (msg:"v1"; content:"test"; sid:9900001; rev:1;)'
    # v2 is syntactically valid
    v2_rule = 'alert http $HOME_NET any -> $HOME_NET 8080 (msg:"v2"; http.uri; content:"/test"; sid:9900001; rev:1;)'
    mock_llm.extract_rule.side_effect = [v1_rule, v2_rule]
    mock_llm.chat.return_value = "raw response"

    tracker = CandidateHistoryTracker()
    engine = RefinementEngine(
        llm=mock_llm,
        rag=MagicMock(),
        suricata="suricata",
        history_tracker=tracker,
        max_initial_lint_retries=2,
    )

    seed = {"method": "POST", "path": "/test", "raw": "POST /test HTTP/1.1\r\n\r\n"}
    validate_side_effects = [
        {"valid": False, "stderr": "Error: detect: syntax error at line 1"},
        {"valid": True, "stderr": ""}
    ]
    with patch("src.ids_agent.refinement.engine.validate_rule", side_effect=validate_side_effects), \
         patch("src.ids_agent.refinement.engine.evaluate_rule", return_value={"total": 10, "tp": 1, "fp": 0, "tn": 9, "fn": 0, "alerts": 1, "recall": 1.0, "fpr": 0.0, "f1": 1.0, "decisions": [{"request_id": "req1", "label": "malicious", "alerted": True}]}):
        res = engine.run_refinement(
            seed_request=seed,
            discovery_requests=[],
            discovery_pcap="",
            acceptance_requests=[],
            acceptance_pcap="",
            mode=RefinementMode.E0_ZERO_SHOT,
            max_iterations=0
        )

    assert res["status"] == "completed"
    assert res["accepted_rule"]["rule_text"] == v2_rule
    hist = tracker.get_history()
    assert len(hist) == 2
    assert hist[0].evaluation_status == "syntax_failed"
    assert hist[0].syntax_validation_status == "failed"
    assert "Error: detect: syntax error" in hist[0].rejection_reason
    assert hist[1].evaluation_status == "completed"
    # Verify the syntax correction prompt was formatted
    assert mock_llm.chat.call_count == 2
    prompt_used = mock_llm.chat.call_args_list[1][0][1]
    assert "SURICATA 8.0.7 ENGINE ERROR OUTPUT:" in prompt_used


def test_shared_retry_budget_enforced_across_gate0_and_gate1():
    """17 & 18: Shared retry budget (max 2 retries) enforced across mixed semantic and syntax failures."""
    mock_llm = MagicMock()
    # v1 fails lint, v2 fails syntax, v3 fails syntax -> terminates with initial_syntax_failed
    v1 = 'alert http $HOME_NET any -> $HOME_NET 8080 (msg:"v1"; http.method; sid:9900001; rev:1;)'
    v2 = 'alert http $HOME_NET any -> $HOME_NET 8080 (msg:"v2"; content:"v2"; sid:9900001; rev:1;)'
    v3 = 'alert http $HOME_NET any -> $HOME_NET 8080 (msg:"v3"; content:"v3"; sid:9900001; rev:1;)'
    mock_llm.extract_rule.side_effect = [v1, v2, v3]
    mock_llm.chat.return_value = "raw"

    tracker = CandidateHistoryTracker()
    engine = RefinementEngine(
        llm=mock_llm,
        rag=MagicMock(),
        suricata="suricata",
        history_tracker=tracker,
        max_initial_lint_retries=2,
    )

    seed = {"method": "POST", "path": "/test", "raw": "POST /test HTTP/1.1\r\n\r\n"}
    with patch("src.ids_agent.refinement.engine.validate_rule", return_value={"valid": False, "stderr": "Syntax error"}):
        res = engine.run_refinement(
            seed_request=seed,
            discovery_requests=[],
            discovery_pcap="",
            acceptance_requests=[],
            acceptance_pcap="",
            mode=RefinementMode.E0_ZERO_SHOT,
            max_iterations=0
        )

    assert res["status"] == "initial_syntax_failed"
    hist = tracker.get_history()
    # Exactly 3 candidates evaluated in iteration 0
    assert len(hist) == 3
    assert hist[0].evaluation_status == "not_run_lint_blocked"
    assert hist[1].evaluation_status == "syntax_failed"
    assert hist[2].evaluation_status == "syntax_failed"


def test_unscoped_content_warning_does_not_reject_generic_payload():
    """19. Unscoped content warning does not reject legitimate generic payload rule."""
    rule = 'alert tcp any any -> any 8080 (msg:"generic payload"; content:"GET "; sid:90020; rev:1;)'
    res = lint_rule(rule)
    # Generic rule without HTTP evidence is valid
    assert res["valid"] is True
    assert not any(e["code"] == "EMPTY_STICKY_BUFFER" for e in res["errors"])

    # If evidence shows the content matches HTTP body, it gives a WARNING, not an ERROR
    ev = {"body": "GET "}
    res_with_ev = lint_rule(rule, evidence=ev)
    assert res_with_ev["valid"] is True
    warn_codes = [w["code"] for w in res_with_ev["warnings"]]
    assert "HTTP_CONTENT_BUFFER_UNSCOPED" in warn_codes


# ==============================================================================
# Step 6.3.1 Taxonomy Audit Tests
# ==============================================================================

def test_taxonomy_valid_buffer_cases():
    """Part A: Valid buffer usage with various predicate matchers."""
    # 1. http.uri; content:"/login";
    r1 = 'alert http any any -> any 8080 (msg:"t1"; flow:to_server; http.uri; content:"/login"; sid:91001; rev:1;)'
    assert lint_rule(r1)["valid"] is True

    # 2. http.method; content:"POST";
    r2 = 'alert http any any -> any 8080 (msg:"t2"; flow:to_server; http.method; content:"POST"; sid:91002; rev:1;)'
    assert lint_rule(r2)["valid"] is True

    # 3. http.referer; absent;
    r3 = 'alert http any any -> any 8080 (msg:"t3"; flow:to_server; http.referer; absent; sid:91003; rev:1;)'
    assert lint_rule(r3)["valid"] is True

    # 4. http.uri; content:"/login"; startswith;
    r4 = 'alert http any any -> any 8080 (msg:"t4"; flow:to_server; http.uri; content:"/login"; startswith; sid:91004; rev:1;)'
    assert lint_rule(r4)["valid"] is True

    # 5. http.uri; content:".php"; endswith;
    r5 = 'alert http any any -> any 8080 (msg:"t5"; flow:to_server; http.uri; content:".php"; endswith; sid:91005; rev:1;)'
    assert lint_rule(r5)["valid"] is True

    # 6. Valid bsize and entropy
    r6_bsize = 'alert http any any -> any 8080 (msg:"t6"; flow:to_server; http.uri; bsize:<100; sid:91006; rev:1;)'
    assert lint_rule(r6_bsize)["valid"] is True

    r6_entropy = 'alert http any any -> any 8080 (msg:"t6_ent"; flow:to_server; http.uri; entropy:>5.0; sid:91007; rev:1;)'
    assert lint_rule(r6_entropy)["valid"] is True

    # 7. Valid extraction operation followed by an actual matching condition
    r7 = 'alert http any any -> any 8080 (msg:"t7"; flow:to_server; http.uri; byte_extract:1,0,my_var; byte_test:1,=,my_var,0; sid:91008; rev:1;)'
    assert lint_rule(r7)["valid"] is True

    # 8. Valid Base64 decoding followed by matching on base64_data
    r8 = 'alert http any any -> any 8080 (msg:"t8"; flow:to_server; http.uri; base64_decode:relative; base64_data; content:"admin"; sid:91009; rev:1;)'
    assert lint_rule(r8)["valid"] is True


def test_taxonomy_invalid_buffer_cases():
    """Part A: Invalid or incomplete buffer usage where no predicate matcher exists."""
    # 1. http.uri; startswith; alone
    r1 = 'alert http any any -> any 8080 (msg:"inv1"; flow:to_server; http.uri; startswith; sid:92001; rev:1;)'
    res1 = lint_rule(r1)
    assert res1["valid"] is False
    assert any(e["code"] == "EMPTY_STICKY_BUFFER" for e in res1["errors"])

    # 2. http.uri; endswith; alone
    r2 = 'alert http any any -> any 8080 (msg:"inv2"; flow:to_server; http.uri; endswith; sid:92002; rev:1;)'
    res2 = lint_rule(r2)
    assert res2["valid"] is False
    assert any(e["code"] == "EMPTY_STICKY_BUFFER" for e in res2["errors"])

    # 3. http.uri; byte_extract:...; without subsequent matching condition
    r3 = 'alert http any any -> any 8080 (msg:"inv3"; flow:to_server; http.uri; byte_extract:1,0,my_var; sid:92003; rev:1;)'
    res3 = lint_rule(r3)
    assert res3["valid"] is False
    assert any(e["code"] == "EMPTY_STICKY_BUFFER" for e in res3["errors"])

    # 4. http.uri; byte_math:...; without subsequent matching condition
    r4 = 'alert http any any -> any 8080 (msg:"inv4"; flow:to_server; http.uri; byte_math:bytes 1, offset 0, oper +, rvalue 1, result my_res; sid:92004; rev:1;)'
    res4 = lint_rule(r4)
    assert res4["valid"] is False
    assert any(e["code"] == "EMPTY_STICKY_BUFFER" for e in res4["errors"])

    # 5. http.uri; base64_decode:...; without subsequent decoded-data match
    r5 = 'alert http any any -> any 8080 (msg:"inv5"; flow:to_server; http.uri; base64_decode:relative; sid:92005; rev:1;)'
    res5 = lint_rule(r5)
    assert res5["valid"] is False
    assert any(e["code"] == "EMPTY_STICKY_BUFFER" for e in res5["errors"])

    # 6. Sticky buffer followed only by metadata and modifiers
    r6 = 'alert http any any -> any 8080 (msg:"inv6"; flow:to_server; http.uri; offset:0; depth:10; nocase; sid:92006; rev:1;)'
    res6 = lint_rule(r6)
    assert res6["valid"] is False
    assert any(e["code"] == "EMPTY_STICKY_BUFFER" for e in res6["errors"])

    # 7. Sticky buffer followed by another sticky buffer without an applicable matcher
    r7 = 'alert http any any -> any 8080 (msg:"inv7"; flow:to_server; http.method; http.uri; content:"/test"; sid:92007; rev:1;)'
    res7 = lint_rule(r7)
    assert res7["valid"] is False
    err_bufs = [e["buffer"] for e in res7["errors"] if e["code"] == "EMPTY_STICKY_BUFFER"]
    assert "http.method" in err_bufs







# ==============================================================================
# Step 6.5 Part B Regression Tests: HTTP_EVIDENCE_BUFFER_MISMATCH
# ==============================================================================

def test_linter_step6_4_e1_e3_evidence_buffer_mismatch_rejected():
    """Exact Step 6.4 E1/E3 failure: request body literal placed in http.uri."""
    rule = (
        'alert http  any ->  8080 ( '
        'msg:"Malicious POST request to /tienda1/publico/anadir.jsp"; '
        'http.method; content:"POST"; '
        'http.uri; content:"/tienda1/publico/anadir.jsp"; '
        'content:"id=2&nombre=Jam%F3n+Ib%E9rico&precio=85&cantidad=%27%3B+DROP+TABLE+usuarios%3B+SELECT+*+FROM+datos+WHERE+nombre+LIKE+%27%25&B1=A%F1adir+al+carrito"; '
        'sid:9900001; rev:1; )'
    )
    ev = {
        "method": "POST",
        "path": "http://localhost:8080/tienda1/publico/anadir.jsp",
        "query": "",
        "body": "id=2&nombre=Jam%F3n+Ib%E9rico&precio=85&cantidad=%27%3B+DROP+TABLE+usuarios%3B+SELECT+*+FROM+datos+WHERE+nombre+LIKE+%27%25&B1=A%F1adir+al+carrito",
    }
    res = lint_rule(rule, evidence=ev)
    assert res["valid"] is False
    assert any(e["code"] == "HTTP_EVIDENCE_BUFFER_MISMATCH" for e in res["errors"])
    mismatch_err = next(e for e in res["errors"] if e["code"] == "HTTP_EVIDENCE_BUFFER_MISMATCH")
    assert mismatch_err["buffer"] == "http.uri"


def test_linter_correctly_scoped_request_body_accepted():
    """Correctly scoped request-body version remains valid."""
    rule = (
        'alert http  any ->  8080 ( '
        'msg:"Malicious POST request to /tienda1/publico/anadir.jsp"; '
        'http.method; content:"POST"; '
        'http.uri; content:"/tienda1/publico/anadir.jsp"; '
        'http.request_body; content:"DROP+TABLE"; '
        'sid:9900001; rev:1; )'
    )
    ev = {
        "method": "POST",
        "path": "http://localhost:8080/tienda1/publico/anadir.jsp",
        "query": "",
        "body": "id=2&nombre=Jam%F3n+Ib%E9rico&precio=85&cantidad=%27%3B+DROP+TABLE+usuarios%3B+SELECT+*+FROM+datos+WHERE+nombre+LIKE+%27%25&B1=A%F1adir+al+carrito",
    }
    res = lint_rule(rule, evidence=ev)
    assert res["valid"] is True
    assert not any(e["code"] == "HTTP_EVIDENCE_BUFFER_MISMATCH" for e in res["errors"])


def test_linter_uri_evidence_placed_in_request_body_rejected():
    """URI query literal placed in http.request_body is rejected."""
    rule = (
        'alert http  any ->  8080 ( '
        'msg:"GET attack"; '
        'http.request_body; content:"/tienda1/publico/autenticar.jsp"; '
        'sid:9900002; rev:1; )'
    )
    ev = {
        "method": "GET",
        "path": "http://localhost:8080/tienda1/publico/autenticar.jsp",
        "query": "modo=entrar",
        "body": "",
    }
    res = lint_rule(rule, evidence=ev)
    assert res["valid"] is False
    assert any(e["code"] == "HTTP_EVIDENCE_BUFFER_MISMATCH" for e in res["errors"])
