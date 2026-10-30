"""
Unit tests for counterexample diagnosis (Section 16.3).
"""

from src.ids_agent.counterexamples.diagnosis import CounterexampleDiagnoser
from src.ids_agent.counterexamples.schemas import Counterexample, CounterexampleType, DiagnosticCategory


def test_diagnose_buffer_mismatch_body_payload():
    ce = Counterexample(
        counterexample_id="ce_1",
        candidate_rule_sid=9900001,
        candidate_version=1,
        counterexample_type=CounterexampleType.MISSED_ATTACK,
        request_id="req_post",
        method="POST",
        uri="/login.jsp",
        body="username=admin&pass=UNION SELECT",
        target_http_buffer="http.uri",
    )
    rule = 'alert http any any -> any any (msg:"Test"; http.uri; content:"UNION SELECT"; sid:9900001; rev:1;)'
    diagnoser = CounterexampleDiagnoser()
    report = diagnoser.diagnose(ce, rule)

    assert report.category == DiagnosticCategory.BUFFER_MISMATCH
    assert "POST request body" in report.evidence
    assert report.target_buffer == "http.request_body"


def test_diagnose_normalization_mismatch_uri():
    ce = Counterexample(
        counterexample_id="ce_2",
        candidate_rule_sid=9900001,
        candidate_version=1,
        counterexample_type=CounterexampleType.MISSED_ATTACK,
        request_id="req_norm",
        method="GET",
        uri="/search?q=UNION%20SELECT",
        target_http_buffer="http.uri",
    )
    rule = 'alert http any any -> any any (msg:"Test"; http.uri; content:"UNION%20SELECT"; sid:9900001; rev:1;)'
    diagnoser = CounterexampleDiagnoser()
    report = diagnoser.diagnose(ce, rule)

    assert report.category == DiagnosticCategory.NORMALIZATION_MISMATCH
    assert "%20" in report.evidence


def test_diagnose_case_sensitivity():
    ce = Counterexample(
        counterexample_id="ce_3",
        candidate_rule_sid=9900001,
        candidate_version=1,
        counterexample_type=CounterexampleType.MISSED_ATTACK,
        request_id="req_case",
        method="GET",
        uri="/search?q=union select",
        target_http_buffer="http.uri",
    )
    rule = 'alert http any any -> any any (msg:"Test"; http.uri; content:"UNION SELECT"; sid:9900001; rev:1;)'
    diagnoser = CounterexampleDiagnoser()
    report = diagnoser.diagnose(ce, rule)

    assert report.category == DiagnosticCategory.CASE_SENSITIVITY
    assert "nocase" in report.suggested_action


def test_diagnose_overly_broad_content_benign():
    ce = Counterexample(
        counterexample_id="ce_4",
        candidate_rule_sid=9900001,
        candidate_version=1,
        counterexample_type=CounterexampleType.BENIGN_FALSE_POSITIVE,
        request_id="req_benign",
        method="GET",
        uri="/index.jsp?user=alice",
        target_http_buffer="http.uri",
    )
    rule = 'alert http any any -> any any (msg:"Test"; http.uri; content:"user"; sid:9900001; rev:1;)'
    diagnoser = CounterexampleDiagnoser()
    report = diagnoser.diagnose(ce, rule)

    assert report.category == DiagnosticCategory.OVERLY_BROAD_CONTENT
    assert "user" in report.evidence
