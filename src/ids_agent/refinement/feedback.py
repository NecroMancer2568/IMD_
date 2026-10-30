"""
Feedback formatting module for structured LLM refinement prompts.
"""

from typing import Any, Dict, List, Optional

from ..counterexamples.schemas import Counterexample
from .schemas import RefinementMode


class FeedbackFormatter:
    """
    Constructs versioned refinement prompts for Qwen 4B across E1-E5 experimental modes.
    """

    @staticmethod
    def format_prompt(
        mode: RefinementMode,
        request: Dict[str, Any],
        current_rule: str,
        retrieved_rules: List[Dict[str, Any]],
        sid: int,
        iteration: int = 1,
        eval_metrics: Optional[Dict[str, Any]] = None,
        counterexamples: Optional[Dict[str, List[Counterexample]]] = None,
    ) -> str:
        """
        Build the prompt according to the active experiment mode.
        """
        retrieved_examples = "\n".join(
            f"- {x['rule']['raw']}" for x in (retrieved_rules or [])
        )

        syntax_rules = """CANONICAL SURICATA 8.0.3 STRUCTURE:

alert http $HOME_NET any -> $HOME_NET any (
    msg:"description";
    http.uri;
    content:"/malicious-path";
    sid:{sid};
    rev:{iteration};
)

CRITICAL BUFFER RULES:
1. Use only ONE appropriate HTTP buffer selector:
   - http.uri; (normalized/decoded URI path & query parameters)
   - http.uri.raw; (raw wire URI bytes with percent encodings intact)
   - http.request_body; (POST body payload bytes, form-urlencoded)
   - http.method; (HTTP method: GET, POST, HEAD)
   - http.header; (HTTP request headers)
2. Suricata normalizes http.uri by decoding %20 to space and %2F to /. Do NOT search http.uri for %20 or %2F unless matching http.uri.raw;.
3. Always place the buffer selector BEFORE the content option it applies to.
4. Use nocase; modifier when matching case-insensitive attack patterns (such as SQL keywords).
5. Never invent invalid keywords (never use http.query, never use port:8080 as an option).
""".format(sid=sid, iteration=iteration)

        # ----------------------------------------------------
        # E1: Ordinary Aggregate Empirical Feedback
        # ----------------------------------------------------
        if mode == RefinementMode.E1_BASELINE_FEEDBACK:
            metrics_summary = "No metrics available."
            if eval_metrics:
                metrics_summary = (
                    f"TP={eval_metrics.get('tp', 0)}, FP={eval_metrics.get('fp', 0)}, "
                    f"TN={eval_metrics.get('tn', 0)}, FN={eval_metrics.get('fn', 0)}, "
                    f"Recall={eval_metrics.get('recall', 0.0):.2f}, "
                    f"FPR={eval_metrics.get('fpr', 0.0):.2f}, "
                    f"F1={eval_metrics.get('f1', 0.0):.2f}"
                )
            return f"""Refine this Suricata rule using aggregate empirical feedback (Iteration {iteration}).

ORIGINAL MALICIOUS SEED:
Method: {request.get('method')}
Path: {request.get('path')}
Query: {request.get('query')}
Body: {request.get('body', '')}

CURRENT RULE:
{current_rule}

AGGREGATE EMPIRICAL FEEDBACK:
{metrics_summary}

RELATED PUBLIC RULES:
{retrieved_examples}

{syntax_rules}

INSTRUCTIONS:
- Improve rule recall and precision based on empirical feedback.
- Return exactly one valid Suricata rule on a single line.
- No Markdown, no code fences, no explanation.
"""

        # ----------------------------------------------------
        # Extract counterexample sections for E2 - E5
        # ----------------------------------------------------
        ce_dict = counterexamples or {}
        missed = ce_dict.get("missed_attacks", [])
        benign_fps = ce_dict.get("benign_false_positives", [])
        anchors = ce_dict.get("successful_anchors", [])

        missed_section = FeedbackFormatter._format_missed_attacks(missed)
        benign_section = FeedbackFormatter._format_benign_fps(benign_fps)
        anchors_section = FeedbackFormatter._format_anchors(anchors)

        # ----------------------------------------------------
        # E2: Attack-Only Counterexample Feedback
        # ----------------------------------------------------
        if mode == RefinementMode.E2_ATTACK_COUNTEREXAMPLES:
            return f"""Refine this Suricata rule to detect missed attack variations (Iteration {iteration}).

ORIGINAL MALICIOUS SEED:
Method: {request.get('method')}
Path: {request.get('path')}
Query: {request.get('query')}
Body: {request.get('body', '')}

CURRENT RULE:
{current_rule}

{missed_section}

RELATED PUBLIC RULES:
{retrieved_examples}

{syntax_rules}

INSTRUCTIONS:
- Modify the rule conditions to successfully detect the missed attack variations above.
- Address the specific diagnoses (e.g. case sensitivity, normalization, buffer mismatches).
- Return exactly one valid Suricata rule on a single line.
- No Markdown, no code fences, no explanation.
"""

        # ----------------------------------------------------
        # E3: Benign-Only Counterexample Feedback
        # ----------------------------------------------------
        if mode == RefinementMode.E3_BENIGN_COUNTEREXAMPLES:
            return f"""Refine this Suricata rule to eliminate false positives on benign traffic (Iteration {iteration}).

ORIGINAL MALICIOUS SEED:
Method: {request.get('method')}
Path: {request.get('path')}
Query: {request.get('query')}
Body: {request.get('body', '')}

CURRENT RULE:
{current_rule}

{benign_section}

RELATED PUBLIC RULES:
{retrieved_examples}

{syntax_rules}

INSTRUCTIONS:
- Narrow the rule conditions so it NO LONGER triggers on the benign requests above.
- Avoid matching generic parameter names, short tokens, or harmless search queries.
- Return exactly one valid Suricata rule on a single line.
- No Markdown, no code fences, no explanation.
"""

        # ----------------------------------------------------
        # E4 & E5: Dual-Sided Counterexample Feedback
        # ----------------------------------------------------
        return f"""Refine this Suricata rule using dual-sided counterexample feedback (Iteration {iteration}).

ORIGINAL MALICIOUS SEED:
Method: {request.get('method')}
Path: {request.get('path')}
Query: {request.get('query')}
Body: {request.get('body', '')}

CURRENT RULE:
{current_rule}

{missed_section}

{benign_section}

{anchors_section}

RELATED PUBLIC RULES:
{retrieved_examples}

{syntax_rules}

REFINEMENT OBJECTIVES:
1. Generalization: Update conditions to detect the missed attack variations.
2. Specificity: Ensure the rule does NOT alert on the benign false positives.
3. Non-Regression: Preserve detection of the successful attack anchors.
4. Buffer Correctness: Use http.request_body; for POST payloads, http.uri; for URL query strings, and nocase; where appropriate.
5. Return exactly one valid Suricata rule on a single line.
6. No Markdown, no code fences, no explanation.
"""

    @staticmethod
    def _format_missed_attacks(missed: List[Counterexample]) -> str:
        if not missed:
            return "VERIFIED MISSED ATTACK VARIATIONS (FN):\nNone observed (All attack variations detected)."

        lines = ["VERIFIED MISSED ATTACK VARIATIONS (False Negatives - Rule failed to alert):"]
        for i, ce in enumerate(missed, 1):
            lines.append(f"\n[Missed Variant #{i}]")
            lines.append(f"  Method & URI: {ce.method} {ce.uri}")
            if ce.body:
                lines.append(f"  POST Body: {ce.body[:120]}")
            lines.append(f"  Mutation Applied: {ce.mutation_operator} (Split: {ce.operator_split})")
            lines.append(f"  Diagnosis: {ce.diagnosis.value if hasattr(ce.diagnosis, 'value') else ce.diagnosis}")
            lines.append(f"  Evidence: {ce.diagnostic_evidence}")
            lines.append(f"  Recommended Fix: {ce.suggested_action}")
        return "\n".join(lines)

    @staticmethod
    def _format_benign_fps(benign_fps: List[Counterexample]) -> str:
        if not benign_fps:
            return "VERIFIED BENIGN FALSE POSITIVES (FP):\nNone observed (Zero false alarms on benign traffic)."

        lines = ["VERIFIED BENIGN FALSE POSITIVES (False Positives - Rule triggered incorrectly):"]
        for i, ce in enumerate(benign_fps, 1):
            lines.append(f"\n[False Positive #{i}]")
            lines.append(f"  Method & URI: {ce.method} {ce.uri}")
            if ce.body:
                lines.append(f"  POST Body: {ce.body[:120]}")
            lines.append(f"  Diagnosis: {ce.diagnosis.value if hasattr(ce.diagnosis, 'value') else ce.diagnosis}")
            lines.append(f"  Evidence: {ce.diagnostic_evidence}")
            lines.append(f"  Recommended Fix: {ce.suggested_action}")
        return "\n".join(lines)

    @staticmethod
    def _format_anchors(anchors: List[Counterexample]) -> str:
        if not anchors:
            return "SUCCESSFUL DETECTION ANCHORS (TP):\nNo prior detections to preserve."

        lines = ["SUCCESSFUL DETECTION ANCHORS (Protect these detections - Do NOT regress):"]
        for i, ce in enumerate(anchors, 1):
            lines.append(f"  - [{ce.method}] {ce.uri[:70]} (Detected successfully with alert)")
        return "\n".join(lines)
