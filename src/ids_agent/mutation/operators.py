"""
Modular mutation operator registry and implementations.

Supports:
- Case variations (SQL keywords, headers)
- URL encoding variations (unreserved characters, hex case, double encoding)
- Whitespace variations (inline padding, tabs/newlines, null bytes)
- Comment variations (inline SQL /**/, line comments -- and #)
- Parameter reordering (independent query and body parameters)
- Benign near-miss token overlaps
"""

import abc
import random
import re
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, quote, unquote, urlencode

from .provenance import compute_string_sha256, reconstruct_raw_http
from .schemas import HTTPBuffer, OperatorSplit, SemanticStatus


def apply_field_mutation(request: Dict[str, Any], target_field: str, mutated_val: str) -> Dict[str, Any]:
    """Helper to update request component and reconstruct valid raw HTTP."""
    comp = dict(request)
    comp[target_field] = mutated_val
    headers = dict(comp.get("headers", {}))

    # Update Content-Length header if body was mutated
    if target_field == "body":
        for k in list(headers.keys()):
            if k.lower() == "content-length":
                headers[k] = str(len(mutated_val.encode("utf-8")))

    comp["headers"] = headers
    comp["raw"] = reconstruct_raw_http(
        comp["method"], comp["path"], comp.get("query", ""), headers, comp.get("body", "")
    )
    return comp


class BaseMutationOperator(abc.ABC):
    operator_id: str
    name: str
    version: str = "1.0"
    target_buffer: HTTPBuffer
    operator_split: OperatorSplit
    description: str

    @abc.abstractmethod
    def can_apply(self, request: Dict[str, Any]) -> bool:
        """Check if this operator can be applied to the request."""
        pass

    @abc.abstractmethod
    def mutate(
        self, request: Dict[str, Any], rng: random.Random
    ) -> List[Tuple[Dict[str, Any], Dict[str, Any], SemanticStatus, str]]:
        """
        Apply mutation to request.
        
        Returns:
            list of (mutated_components_dict, parameters_dict, semantic_status, evidence)
        """
        pass


# ====================================================================
# 1. CHARACTER CASE VARIATION OPERATORS
# ====================================================================

class CaseVariationSQL(BaseMutationOperator):
    operator_id = "case_variation_sql"
    name = "SQL Keyword Case Variation"
    target_buffer = HTTPBuffer.HTTP_URI
    operator_split = OperatorSplit.DEVELOPMENT
    description = "Varies character casing of standard SQL keywords (UNION, SELECT, OR, etc.)."

    KEYWORDS = [
        "union", "select", "insert", "update", "delete", "drop", "from",
        "where", "order by", "group by", "having", "or 1=1", "table",
        "and", "null", "like", "schema", "database", "version"
    ]

    def can_apply(self, request: Dict[str, Any]) -> bool:
        text = (request.get("query", "") + " " + request.get("body", "")).lower()
        return any(kw in text for kw in self.KEYWORDS)

    def _alter_case(self, match: re.Match, rng: random.Random) -> str:
        s = match.group(0)
        return "".join(c.upper() if rng.random() > 0.5 else c.lower() for c in s)

    def mutate(self, request: Dict[str, Any], rng: random.Random):
        results = []
        kw_pattern = re.compile(
            r"\b(" + "|".join(re.escape(k) for k in self.KEYWORDS) + r")\b",
            re.IGNORECASE,
        )

        for target_field in ["query", "body"]:
            orig_val = request.get(target_field, "")
            if not orig_val or not kw_pattern.search(orig_val):
                continue

            mutated_val = kw_pattern.sub(lambda m: self._alter_case(m, rng), orig_val)
            if mutated_val != orig_val:
                comp = apply_field_mutation(request, target_field, mutated_val)
                results.append((
                    comp,
                    {"field": target_field, "transformation": "random_sql_case"},
                    SemanticStatus.VERIFIED_EQUIVALENT,
                    "SQL keywords are case-insensitive per ANSI SQL grammar and all RDBMS engines."
                ))
        return results


class CaseVariationHeader(BaseMutationOperator):
    operator_id = "case_variation_header"
    name = "HTTP Header Name Case Variation"
    target_buffer = HTTPBuffer.HTTP_HEADER
    operator_split = OperatorSplit.DEVELOPMENT
    description = "Varies casing of HTTP header field names."

    def can_apply(self, request: Dict[str, Any]) -> bool:
        return bool(request.get("headers"))

    def mutate(self, request: Dict[str, Any], rng: random.Random):
        headers = dict(request.get("headers", {}))
        if not headers:
            return []

        target_k = rng.choice(list(headers.keys()))
        new_k = "".join(c.lower() if rng.random() > 0.5 else c.upper() for c in target_k)
        if new_k == target_k:
            new_k = target_k.swapcase()

        val = headers.pop(target_k)
        headers[new_k] = val

        comp = dict(request)
        comp["headers"] = headers
        comp["raw"] = reconstruct_raw_http(
            request["method"], request["path"], request.get("query", ""), headers, request.get("body", "")
        )
        return [(
            comp,
            {"header_modified": target_k, "new_header_name": new_k},
            SemanticStatus.VERIFIED_EQUIVALENT,
            "HTTP header field names are case-insensitive per RFC 7230 / RFC 9110."
        )]


# ====================================================================
# 2. URL ENCODING VARIATION OPERATORS
# ====================================================================

class URLEncodingUnreserved(BaseMutationOperator):
    operator_id = "url_encoding_unreserved"
    name = "Unreserved Character Percent Encoding"
    target_buffer = HTTPBuffer.HTTP_URI
    operator_split = OperatorSplit.DEVELOPMENT
    description = "Percent-encodes unreserved alphanumeric characters in URI/query/body."

    def can_apply(self, request: Dict[str, Any]) -> bool:
        return bool(request.get("query") or request.get("body"))

    def mutate(self, request: Dict[str, Any], rng: random.Random):
        results = []
        for target_field in ["query", "body"]:
            val = request.get(target_field, "")
            if not val:
                continue

            chars = list(val)
            alnum_indices = [i for i, c in enumerate(chars) if c.isalnum()]
            if not alnum_indices:
                continue

            chosen = rng.sample(alnum_indices, min(3, len(alnum_indices)))
            for idx in chosen:
                chars[idx] = f"%{ord(chars[idx]):02X}"

            mutated_val = "".join(chars)
            comp = apply_field_mutation(request, target_field, mutated_val)
            results.append((
                comp,
                {"indices_encoded": chosen, "field": target_field},
                SemanticStatus.VERIFIED_EQUIVALENT,
                "Percent-encoded unreserved ASCII characters are normalized by RFC 3986 and Suricata http.uri."
            ))
        return results


class URLEncodingHexCase(BaseMutationOperator):
    operator_id = "url_encoding_hex_case"
    name = "Percent Encoding Hex Case Toggle"
    target_buffer = HTTPBuffer.HTTP_URI
    operator_split = OperatorSplit.FEEDBACK
    description = "Toggles hex digits in percent-encodings between lowercase and uppercase (%2f vs %2F)."

    def can_apply(self, request: Dict[str, Any]) -> bool:
        text = request.get("query", "") + request.get("path", "") + request.get("body", "")
        return bool(re.search(r"%[0-9a-fA-F]{2}", text))

    def _toggle_hex(self, match: re.Match) -> str:
        s = match.group(0)
        return "%" + s[1:].swapcase()

    def mutate(self, request: Dict[str, Any], rng: random.Random):
        results = []
        for target_field in ["query", "body"]:
            val = request.get(target_field, "")
            if not val or not re.search(r"%[0-9a-fA-F]{2}", val):
                continue

            mutated_val = re.sub(r"%[0-9a-fA-F]{2}", self._toggle_hex, val)
            comp = apply_field_mutation(request, target_field, mutated_val)
            results.append((
                comp,
                {"field": target_field, "action": "hex_case_swap"},
                SemanticStatus.VERIFIED_EQUIVALENT,
                "Hex digits in percent-encoding are explicitly case-insensitive per RFC 3986."
            ))
        return results


class URLDoubleEncoding(BaseMutationOperator):
    operator_id = "url_double_encoding"
    name = "URL Double Encoding (Holdout)"
    target_buffer = HTTPBuffer.HTTP_URI_RAW
    operator_split = OperatorSplit.LOCKED_HOLDOUT
    description = "Double percent-encodes characters (%2F -> %252F). Reserved for locked holdout evaluation."

    def can_apply(self, request: Dict[str, Any]) -> bool:
        text = request.get("query", "") + " " + request.get("body", "")
        return bool(re.search(r"%[0-9a-fA-F]{2}", text))

    def mutate(self, request: Dict[str, Any], rng: random.Random):
        results = []
        for target_field in ["query", "body"]:
            val = request.get(target_field, "")
            if not val or not re.search(r"%[0-9a-fA-F]{2}", val):
                continue

            mutated_val = re.sub(r"%(?=[0-9a-fA-F]{2})", "%25", val)
            comp = apply_field_mutation(request, target_field, mutated_val)
            results.append((
                comp,
                {"field": target_field, "action": "double_encode_percent"},
                SemanticStatus.CONDITIONALLY_VERIFIED,
                "Double encoding requires double-decoding server backends; Suricata http.uri decodes once, retaining single percent."
            ))
        return results


# ====================================================================
# 3. WHITESPACE VARIATION OPERATORS
# ====================================================================

class WhitespaceInlineSpace(BaseMutationOperator):
    operator_id = "whitespace_inline_space"
    name = "Inline Whitespace Padding"
    target_buffer = HTTPBuffer.HTTP_URI
    operator_split = OperatorSplit.DEVELOPMENT
    description = "Inserts additional spaces or padding between tokens in query/body."

    def can_apply(self, request: Dict[str, Any]) -> bool:
        text = request.get("query", "") + " " + request.get("body", "")
        return " " in text or "+" in text or "%20" in text

    def mutate(self, request: Dict[str, Any], rng: random.Random):
        results = []
        for target_field in ["query", "body"]:
            val = request.get(target_field, "")
            if not val or not (" " in val or "%20" in val or "+" in val):
                continue

            mutated_val = val.replace("%20", "%20%20").replace(" ", "  ").replace("+", "++")
            comp = apply_field_mutation(request, target_field, mutated_val)
            results.append((
                comp,
                {"field": target_field, "action": "double_whitespace"},
                SemanticStatus.VERIFIED_EQUIVALENT,
                "Consecutive whitespace characters are equivalent separators in SQL and command arguments."
            ))
        return results


class WhitespaceTabNewline(BaseMutationOperator):
    operator_id = "whitespace_tab_newline"
    name = "Tab and Encoded Whitespace Substitution"
    target_buffer = HTTPBuffer.HTTP_URI
    operator_split = OperatorSplit.FEEDBACK
    description = "Replaces standard spaces with horizontal tabs (%09) or linefeeds (%0A)."

    def can_apply(self, request: Dict[str, Any]) -> bool:
        text = request.get("query", "") + " " + request.get("body", "")
        return "%20" in text or "+" in text or " " in text

    def mutate(self, request: Dict[str, Any], rng: random.Random):
        results = []
        for target_field in ["query", "body"]:
            val = request.get(target_field, "")
            if not val or not ("%20" in val or "+" in val or " " in val):
                continue

            mutated_val = re.sub(r"(%20|\+|\s)", "%09", val, count=2)
            comp = apply_field_mutation(request, target_field, mutated_val)
            results.append((
                comp,
                {"field": target_field, "substitute": "%09_tab"},
                SemanticStatus.VERIFIED_EQUIVALENT,
                "Horizontal tab (%09) is a valid whitespace token separator in SQL grammar."
            ))
        return results


class WhitespaceNullByte(BaseMutationOperator):
    operator_id = "whitespace_null_byte"
    name = "Null Byte Separator Injection (Holdout)"
    target_buffer = HTTPBuffer.HTTP_URI
    operator_split = OperatorSplit.LOCKED_HOLDOUT
    description = "Injects null-byte separators (%00). Reserved for locked holdout evaluation."

    def can_apply(self, request: Dict[str, Any]) -> bool:
        return bool(request.get("query") or request.get("body"))

    def mutate(self, request: Dict[str, Any], rng: random.Random):
        target_field = "query" if request.get("query") else "body"
        val = request.get(target_field, "")
        mutated_val = val + "%00"
        comp = apply_field_mutation(request, target_field, mutated_val)
        return [(
            comp,
            {"field": target_field, "action": "null_byte_append"},
            SemanticStatus.REQUIRES_MANUAL_REVIEW,
            "Null-byte evasion semantics depend on C-runtime string termination in the target application."
        )]


# ====================================================================
# 4. COMMENT REPRESENTATION OPERATORS
# ====================================================================

class CommentInlineSQL(BaseMutationOperator):
    operator_id = "comment_inline_sql"
    name = "Inline SQL Comment Insertion"
    target_buffer = HTTPBuffer.HTTP_URI
    operator_split = OperatorSplit.FEEDBACK
    description = "Inserts inline C-style comments (/**/) between SQL keywords."

    KEYWORDS = ["union", "select", "from", "where", "or", "and", "insert", "update", "delete"]

    def can_apply(self, request: Dict[str, Any]) -> bool:
        text = (request.get("query", "") + " " + request.get("body", "")).lower()
        return any(k in text for k in self.KEYWORDS)

    def mutate(self, request: Dict[str, Any], rng: random.Random):
        results = []
        for target_field in ["query", "body"]:
            val = request.get(target_field, "")
            if not val or not any(k in val.lower() for k in self.KEYWORDS):
                continue

            mutated_val = re.sub(r"(%20|\+|\s)", "/**/", val, count=2)
            if mutated_val == val:
                continue

            comp = apply_field_mutation(request, target_field, mutated_val)
            results.append((
                comp,
                {"field": target_field, "action": "inline_sql_comment"},
                SemanticStatus.VERIFIED_EQUIVALENT,
                "Inline comments /**/ act as valid whitespace token delimiters in SQL."
            ))
        return results


class CommentLineSQL(BaseMutationOperator):
    operator_id = "comment_line_sql"
    name = "SQL Line Comment Variation (Holdout)"
    target_buffer = HTTPBuffer.HTTP_URI
    operator_split = OperatorSplit.LOCKED_HOLDOUT
    description = "Converts line comments between '--' and '#' or adds inline comment variations."

    def can_apply(self, request: Dict[str, Any]) -> bool:
        text = request.get("query", "") + " " + request.get("body", "")
        return "--" in text or "%2D%2D" in text or "%23" in text or "#" in text

    def mutate(self, request: Dict[str, Any], rng: random.Random):
        results = []
        for target_field in ["query", "body"]:
            val = request.get(target_field, "")
            if not val:
                continue

            if "--" in val:
                mutated_val = val.replace("--", "#")
            elif "#" in val:
                mutated_val = val.replace("#", "--")
            else:
                continue

            comp = apply_field_mutation(request, target_field, mutated_val)
            results.append((
                comp,
                {"field": target_field, "action": "line_comment_swap"},
                SemanticStatus.CONDITIONALLY_VERIFIED,
                "Hash (#) and double-dash (--) are comment delimiters in MySQL and SQLite respectively."
            ))
        return results


# ====================================================================
# 5. PARAMETER REORDERING OPERATOR
# ====================================================================

class ParamReorderIndependent(BaseMutationOperator):
    operator_id = "param_reorder_independent"
    name = "Independent Query/Body Parameter Reordering"
    target_buffer = HTTPBuffer.HTTP_URI
    operator_split = OperatorSplit.DEVELOPMENT
    description = "Reorders distinct query or body parameters without altering values."

    def can_apply(self, request: Dict[str, Any]) -> bool:
        for f in ["query", "body"]:
            text = request.get(f, "")
            if text and "&" in text:
                params = parse_qs(text, keep_blank_values=True)
                if len(params) >= 2 and all(len(v) == 1 for v in params.values()):
                    return True
        return False

    def mutate(self, request: Dict[str, Any], rng: random.Random):
        results = []
        for target_field in ["query", "body"]:
            val = request.get(target_field, "")
            if not val or "&" not in val:
                continue

            pairs = val.split("&")
            if len(pairs) < 2:
                continue

            shuffled = list(pairs)
            shuffled.reverse()
            if shuffled == pairs:
                continue

            mutated_val = "&".join(shuffled)
            comp = apply_field_mutation(request, target_field, mutated_val)
            results.append((
                comp,
                {"field": target_field, "original_order": pairs, "new_order": shuffled},
                SemanticStatus.VERIFIED_EQUIVALENT,
                "Query and body parameters with unique keys are order-independent in standard HTTP servers."
            ))
        return results


# ====================================================================
# 6. BENIGN NEAR-MISS GENERATOR
# ====================================================================

class BenignNearMissTokenOverlap(BaseMutationOperator):
    operator_id = "benign_nearmiss_token_overlap"
    name = "Benign Near-Miss Token Overlap"
    target_buffer = HTTPBuffer.HTTP_URI
    operator_split = OperatorSplit.FEEDBACK
    description = "Injects legitimate documentation/catalog search queries containing sensitive keywords into benign requests."

    BENIGN_TEMPLATES = [
        "tutorial+on+sql+drop+table+commands",
        "documentation+select+from+union+guide",
        "book+title+the+union+workers",
        "script+writing+tutorial+for+students",
        "how+to+configure+etc+passwd+security",
    ]

    def can_apply(self, request: Dict[str, Any]) -> bool:
        return request.get("label") == "benign" and bool(request.get("query") or request.get("body"))

    def mutate(self, request: Dict[str, Any], rng: random.Random):
        target_field = "query" if request.get("query") else "body"
        val = request.get(target_field, "")
        chosen_phrase = rng.choice(self.BENIGN_TEMPLATES)

        if val and "=" in val:
            params = parse_qs(val, keep_blank_values=True)
            k = rng.choice(list(params.keys()))
            params[k] = [chosen_phrase]
            mutated_val = "&".join(f"{key}={v[0]}" for key, v in params.items())
        else:
            mutated_val = f"q={chosen_phrase}"

        comp = apply_field_mutation(request, target_field, mutated_val)
        return [(
            comp,
            {"field": target_field, "injected_benign_phrase": chosen_phrase},
            SemanticStatus.VERIFIED_EQUIVALENT,
            "Legitimate educational query string; contains sensitive keywords without exploit semantics."
        )]


# ====================================================================
# OPERATOR REGISTRY
# ====================================================================

class OperatorRegistry:
    def __init__(self):
        self._operators: Dict[str, BaseMutationOperator] = {}
        self._register_default_operators()

    def register(self, op: BaseMutationOperator):
        self._operators[op.operator_id] = op

    def get(self, operator_id: str) -> Optional[BaseMutationOperator]:
        return self._operators.get(operator_id)

    def list_operators(
        self, split: Optional[OperatorSplit] = None, buffer: Optional[HTTPBuffer] = None
    ) -> List[BaseMutationOperator]:
        ops = list(self._operators.values())
        if split:
            ops = [o for o in ops if o.operator_split == split]
        if buffer:
            ops = [o for o in ops if o.target_buffer == buffer]
        return ops

    def _register_default_operators(self):
        # Development
        self.register(CaseVariationSQL())
        self.register(CaseVariationHeader())
        self.register(URLEncodingUnreserved())
        self.register(WhitespaceInlineSpace())
        self.register(ParamReorderIndependent())

        # Feedback
        self.register(URLEncodingHexCase())
        self.register(WhitespaceTabNewline())
        self.register(CommentInlineSQL())
        self.register(BenignNearMissTokenOverlap())

        # Locked Holdout
        self.register(URLDoubleEncoding())
        self.register(WhitespaceNullByte())
        self.register(CommentLineSQL())
