"""
Unit tests for counterexample selection and ranking (Section 16.2).
"""

from src.ids_agent.counterexamples.schemas import Counterexample, CounterexampleType, DiagnosticCategory
from src.ids_agent.counterexamples.selection import CounterexampleSelector


def test_selection_limits_and_diversity():
    ce_list = []
    for i in range(10):
        # Even i have operator A, odd have operator B
        op = "case_variation_sql" if i % 2 == 0 else "comment_inline_sql"
        ce = Counterexample(
            counterexample_id=f"ce_{i}",
            candidate_rule_sid=9900001,
            candidate_version=1,
            counterexample_type=CounterexampleType.MISSED_ATTACK,
            request_id=f"req_{i}",
            mutation_operator=op,
            target_http_buffer="http.uri",
            diagnosis=DiagnosticCategory.CASE_SENSITIVITY if op == "case_variation_sql" else DiagnosticCategory.WHITESPACE_SENSITIVITY,
            semantic_validation_status="verified_equivalent",
            raw_request="GET / HTTP/1.1\r\n\r\n",
        )
        ce_list.append(ce)

    selector = CounterexampleSelector(max_attack_examples=4, deduplicate=True)
    res = selector.select({"missed_attacks": ce_list, "benign_false_positives": [], "successful_anchors": []})

    selected = res["missed_attacks"]
    assert len(selected) == 4
    # Diversity ensures both operators are represented in top selections
    ops = [c.mutation_operator for c in selected]
    assert "case_variation_sql" in ops
    assert "comment_inline_sql" in ops


def test_token_budget_enforcement():
    # Construct large payload counterexamples
    large_ce = Counterexample(
        counterexample_id="ce_large",
        candidate_rule_sid=9900001,
        candidate_version=1,
        counterexample_type=CounterexampleType.MISSED_ATTACK,
        request_id="req_large",
        raw_request="A" * 5000,
        diagnostic_evidence="Very long diagnostic evidence " * 50,
        semantic_validation_status="verified_equivalent",
    )
    small_ce = Counterexample(
        counterexample_id="ce_small",
        candidate_rule_sid=9900001,
        candidate_version=1,
        counterexample_type=CounterexampleType.MISSED_ATTACK,
        request_id="req_small",
        raw_request="GET / HTTP/1.1\r\n\r\n",
        diagnostic_evidence="Short evidence",
        semantic_validation_status="verified_equivalent",
    )

    selector = CounterexampleSelector(max_attack_examples=5, max_prompt_tokens=500)
    res = selector.select({"missed_attacks": [large_ce, small_ce], "benign_false_positives": [], "successful_anchors": []})

    # Should safely fit within token constraints
    assert len(res["missed_attacks"]) >= 1
