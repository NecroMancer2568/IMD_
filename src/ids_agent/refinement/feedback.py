"""
Feedback formatting module for structured LLM refinement prompts.
"""

from typing import Any, Dict, List, Optional

from ..counterexamples.schemas import Counterexample
from .schemas import RefinementMode


class FeedbackFormatter:
    """
    Constructs versioned refinement prompts for LLM across E1-E5 experimental modes.
    """

    SURICATA_CONTRACT = """CANONICAL SURICATA 8.0.7 STRUCTURE:

alert http $HOME_NET any -> $HOME_NET 8080 (
    msg:"description";
    http.method; content:"GET";
    http.uri; content:"/malicious-path";
    sid:{sid};
    rev:{iteration};
)

CRITICAL BUFFER & DETECTION RULES:
1. Method: `http.method; content:"POST";` (or GET). NEVER place offset or depth on http.method.
   - Suricata does NOT support regex alternation in content! NEVER write `content:"POST|GET";` or `content:"/path1|/path2";`. Each content option matches a literal byte sequence.
   - If a rule should match either GET or POST, omit the `http.method;` buffer entirely and match on URI or body.
2. URI / Query parameters: `http.uri;` (normalized) or `http.uri.raw;` (raw wire bytes).
   - If the attack payload is in the URL query parameters (e.g. ?id=2), match under `http.uri;` or `http.uri.raw;`, NOT `http.request_body;`.
3. Request Body: Select `http.request_body;` when the actual request evidence contains the relevant body content, regardless of HTTP method.
   - Never infer body presence solely from POST or body absence solely from GET.
   - NEVER place query string parameters inside http.request_body, and NEVER place body parameters inside http.uri.
4. Headers: `http.header;` for HTTP request headers.
5. SQL Injection & Cross-Parameter Generalization:
   - Decouple attack syntax from parameter names! Do NOT include specific parameter names (e.g. `pwd=`, `id=`, `login=`) unless strictly necessary.
   - To match SQL injection across different parameters or requests, match characteristic SQL injection syntax (e.g., quotes `'`, SQL comments `--`, `/*`, or SQL keywords `UNION`, `SELECT`, `DROP`, `OR '1'='1'`) rather than the parameter name prefix.
   - If an attack variation is in the query string or body, inspect the appropriate buffer (`http.uri;` or `http.request_body;`) for the SQL injection token directly.
6. Never invent invalid keywords (never use http.query, never use port:8080 as an option).
7. Preserved encodings: preserve exact percent-encodings from evidence (%F3, %E9).
"""

    @staticmethod
    def format_lint_feedback(lint_result: Optional[Dict[str, Any]]) -> str:
        """
        Formats semantic lint diagnostics as actionable feedback for the LLM.
        """
        if not lint_result:
            return ""
        errors = lint_result.get("errors", [])
        warnings = lint_result.get("warnings", [])
        if not errors and not warnings:
            return ""

        lines = ["SEMANTIC RULE LINT DIAGNOSTICS:"]
        for err in errors:
            code = err.get('code')
            lines.append(f"- [ERROR] {code}: {err.get('explanation')}")
            lines.append(f"  Fix: {err.get('recommendation')}")
            if code == "HTTP_EVIDENCE_BUFFER_MISMATCH":
                lines.append("  CANONICAL CORRECTION GUIDANCE:")
                lines.append("  - Offending option: literal placed under wrong sticky buffer.")
                lines.append("  - Rule: If evidence shows payload in URL query string, scope under `http.uri; content:\"<string>\";`.")
                lines.append("  - Rule: If evidence shows payload in POST body, scope under `http.request_body; content:\"<string>\";`.")
                lines.append("  - Example fix: Replace `http.uri; content:\"body_data\";` with `http.request_body; content:\"body_data\";` (or vice-versa).")
        for warn in warnings:
            lines.append(f"- [WARNING] {warn.get('code')}: {warn.get('explanation')}")
            lines.append(f"  Fix: {warn.get('recommendation')}")
        return "\n".join(lines)

    @classmethod
    def format_prompt(
        cls,
        mode: RefinementMode,
        request: Dict[str, Any],
        current_rule: str,
        retrieved_rules: List[Dict[str, Any]],
        sid: int,
        iteration: int = 1,
        eval_metrics: Optional[Dict[str, Any]] = None,
        counterexamples: Optional[Dict[str, List[Counterexample]]] = None,
        lint_result: Optional[Dict[str, Any]] = None,
        rejection_reason: Optional[str] = None,
        syntax_error: Optional[str] = None,
        no_op_mutation: bool = False,
        is_bootstrap: bool = False,
    ) -> str:
        """
        Build the prompt according to the active experiment mode.
        """
        retrieved_examples = "\n".join(
            f"- {x['rule']['raw']}" for x in (retrieved_rules or [])
        )

        syntax_rules = cls.SURICATA_CONTRACT.format(sid=sid, iteration=iteration)
        lint_section = cls.format_lint_feedback(lint_result)

        diagnostic_blocks = []
        if is_bootstrap:
            diagnostic_blocks.append(
                "BOOTSTRAP REFINEMENT (NO INCUMBENT ESTABLISHED):\n"
                f"Previous candidate was rejected: {rejection_reason or 'Failed acceptance policy'}\n"
                "You must modify the rule conditions to achieve true positive detections on attacks while keeping FPR <= 0.05."
            )
        elif rejection_reason:
            diagnostic_blocks.append(
                f"PREVIOUS CANDIDATE REJECTED:\n{rejection_reason}\nYou must modify predicates to improve performance or fix violations."
            )

        if syntax_error:
            diagnostic_blocks.append(
                f"SURICATA SYNTAX ERROR IN PREVIOUS CANDIDATE:\n{syntax_error}\n"
                "CRITICAL: Do NOT use pipe '|' for alternation inside content (e.g. content:\"POST|GET\"; is INVALID). "
                "In Suricata, pipe starts a hex block. Content matches exact byte strings only."
            )

        if no_op_mutation:
            diagnostic_blocks.append(
                "CRITICAL: NO-OP MUTATION DETECTED!\n"
                "Your previous candidate made NO meaningful semantic change to detection predicates (only metadata/rev/sid/msg changed).\n"
                "You MUST actually modify, generalize, or narrow the matching content, uri, method, or buffer predicates!\n"
                "GUIDANCE FOR SQL INJECTION GENERALIZATION:\n"
                "- Do NOT match the entire form body or full query string (e.g. do not require the whole 70+ character query).\n"
                "- Match the core SQL injection indicator (e.g. quote delimiters, SQL keywords like UNION, DROP, SELECT, or comment tokens).\n"
                "- If the attack payload is delivered via POST, inspect `http.request_body;` or omit the method restriction to match both GET and POST."
            )

        bootstrap_header = "\n\n".join(diagnostic_blocks)
        if bootstrap_header:
            bootstrap_header += "\n\n"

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
            feedback_block = f"{bootstrap_header}AGGREGATE EMPIRICAL FEEDBACK:\n{metrics_summary}"
            if lint_section:
                feedback_block += f"\n\n{lint_section}"

            return f"""Refine this Suricata rule using aggregate empirical feedback (Iteration {iteration}).

ORIGINAL MALICIOUS SEED:
Method: {request.get('method')}
Path: {request.get('path')}
Query: {request.get('query')}
Body: {request.get('body', '')}

CURRENT RULE:
{current_rule}

{feedback_block}

RELATED PUBLIC RULES:
{retrieved_examples}

{syntax_rules}

INSTRUCTIONS:
- Improve rule recall and precision based on empirical feedback.
- If lint errors are present, fix them immediately (e.g. remove offset from method, select proper buffer).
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

        missed_section = cls._format_missed_attacks(missed)
        benign_section = cls._format_benign_fps(benign_fps)
        anchors_section = cls._format_anchors(anchors)

        # ----------------------------------------------------
        # E2: Attack-Only Counterexample Feedback
        # ----------------------------------------------------
        if mode == RefinementMode.E2_ATTACK_COUNTEREXAMPLES:
            extra_lint = f"\n\n{lint_section}" if lint_section else ""
            return f"""Refine this Suricata rule to detect missed attack variations (Iteration {iteration}).

ORIGINAL MALICIOUS SEED:
Method: {request.get('method')}
Path: {request.get('path')}
Query: {request.get('query')}
Body: {request.get('body', '')}

CURRENT RULE:
{current_rule}

{bootstrap_header}{missed_section}{extra_lint}

RELATED PUBLIC RULES:
{retrieved_examples}

{syntax_rules}

INSTRUCTIONS:
- Modify the rule conditions to successfully detect the missed attack variations above.
- Address the specific diagnoses (e.g. case sensitivity, normalization, buffer mismatches).
- If lint diagnostics indicate impossible offsets or wrong buffers, correct them.
- Return exactly one valid Suricata rule on a single line.
- No Markdown, no code fences, no explanation.
"""

        # ----------------------------------------------------
        # E3: Benign-Only Counterexample Feedback
        # ----------------------------------------------------
        if mode == RefinementMode.E3_BENIGN_COUNTEREXAMPLES:
            extra_lint = f"\n\n{lint_section}" if lint_section else ""
            return f"""Refine this Suricata rule to eliminate false positives on benign traffic (Iteration {iteration}).

ORIGINAL MALICIOUS SEED:
Method: {request.get('method')}
Path: {request.get('path')}
Query: {request.get('query')}
Body: {request.get('body', '')}

CURRENT RULE:
{current_rule}

{bootstrap_header}{benign_section}{extra_lint}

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
        extra_lint = f"\n\n{lint_section}" if lint_section else ""
        return f"""Refine this Suricata rule using dual-sided counterexample feedback (Iteration {iteration}).

ORIGINAL MALICIOUS SEED:
Method: {request.get('method')}
Path: {request.get('path')}
Query: {request.get('query')}
Body: {request.get('body', '')}

CURRENT RULE:
{current_rule}

{bootstrap_header}{missed_section}

{benign_section}

{anchors_section}{extra_lint}

RELATED PUBLIC RULES:
{retrieved_examples}

{syntax_rules}

REFINEMENT OBJECTIVES:
1. Generalization: Update conditions to detect the missed attack variations.
2. Specificity: Ensure the rule does NOT alert on the benign false positives.
3. Non-Regression: Preserve detection of the successful attack anchors.
4. Buffer Correctness: Select http.request_body; when evidence shows body content regardless of method, and http.uri; for URL query strings.
5. If lint diagnostics report impossible offsets or mismatched buffers, resolve them.
6. Return exactly one valid Suricata rule on a single line.
7. No Markdown, no code fences, no explanation.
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
