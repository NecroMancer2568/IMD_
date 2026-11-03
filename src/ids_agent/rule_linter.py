"""
Suricata rule semantic linter module for IMDAI.

Provides deterministic semantic inspection of Suricata rules prior to
syntax validation and evaluation, detecting impossible options, sticky-buffer
mismatches, offset/depth contradictions, and evidence-inconsistent patterns.
"""

import re
from dataclasses import asdict, dataclass
from typing import Any, Dict, List, Optional


@dataclass
class LintDiagnostic:
    code: str
    severity: str  # "ERROR" or "WARNING"
    buffer: Optional[str]
    option: str
    explanation: str
    recommendation: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class RuleLinter:
    """
    Semantic linter for Suricata 8.x HTTP detection rules.
    """

    # Recognized sticky buffer selectors in Suricata 8
    KNOWN_STICKY_BUFFERS = {
        "http.uri",
        "http.uri.raw",
        "http.request_body",
        "http.method",
        "http.header",
        "http.header.raw",
        "http.cookie",
        "http.user_agent",
        "http.host",
        "http.referer",
        "http.stat_code",
        "http.stat_msg",
        "file.name",
        "file.data",
        "dns.query",
        "tls.sni",
        "ja3_hash",
        "ja3s_hash",
        "ja4_hash",
        "base64_data",
    }

    # Category 1: Actual standalone matching predicates that evaluate a condition on the buffer
    PAYLOAD_MATCHING_PREDICATES = {
        "content",
        "pcre",
        "isdataat",
        "byte_test",
        "byte_jump",
        "bsize",
        "absent",
        "entropy",
    }

    # Category 2: Modifiers that require a preceding matching keyword (e.g. content)
    MODIFIER_KEYWORDS = {
        "offset",
        "depth",
        "distance",
        "within",
        "nocase",
        "rawbytes",
        "fast_pattern",
        "startswith",
        "endswith",
    }

    # Category 3: Extraction and transformation operations (do not match alone)
    EXTRACTION_TRANSFORMATION_KEYWORDS = {
        "byte_extract",
        "byte_math",
        "base64_decode",
    }

    # Category 5: Metadata and non-matching options
    METADATA_NON_MATCHING_KEYWORDS = {
        "msg",
        "sid",
        "rev",
        "classtype",
        "priority",
        "reference",
        "metadata",
        "target",
        "flow",
        "flowbits",
        "threshold",
    }

    VALID_HTTP_METHODS = {
        "GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS",
        "TRACE", "CONNECT", "PATCH", "PROPFIND", "PROPPATCH",
        "MKCOL", "COPY", "MOVE", "LOCK", "UNLOCK"
    }

    HEADER_PAYLOAD_INDICATORS = [
        "login=", "password=", "pwd=", "username=", "select ", "union ",
        "drop table", "insert into", "delete from", "<script", "alert(",
        "javascript:", "onload=", "onerror=", "../..", "%2e%2e",
    ]

    @classmethod
    def parse_options(cls, rule_text: str) -> List[tuple[str, Optional[str]]]:
        """
        Safely tokenize rule options into (key, value) pairs, handling escaped semicolons and quotes.
        """
        rule = rule_text.strip()
        open_paren = rule.find("(")
        close_paren = rule.rfind(")")
        if open_paren == -1 or close_paren == -1 or close_paren <= open_paren:
            return []

        options_body = rule[open_paren + 1:close_paren].strip()
        tokens: List[tuple[str, Optional[str]]] = []

        in_quotes = False
        escape = False
        current: List[str] = []

        for ch in options_body:
            if escape:
                current.append(ch)
                escape = False
            elif ch == "\\":
                current.append(ch)
                escape = True
            elif ch == '"':
                in_quotes = not in_quotes
                current.append(ch)
            elif ch == ';' and not in_quotes:
                raw_opt = "".join(current).strip()
                current = []
                if raw_opt:
                    if ":" in raw_opt:
                        colon_pos = raw_opt.find(":")
                        k = raw_opt[:colon_pos].strip()
                        v = raw_opt[colon_pos + 1:].strip()
                        tokens.append((k, v))
                    else:
                        tokens.append((raw_opt.strip(), None))
            else:
                current.append(ch)

        # Handle any trailing option without trailing semicolon
        trailing = "".join(current).strip()
        if trailing:
            if ":" in trailing:
                colon_pos = trailing.find(":")
                tokens.append((trailing[:colon_pos].strip(), trailing[colon_pos + 1:].strip()))
            else:
                tokens.append((trailing.strip(), None))

        return tokens

    @classmethod
    def lint(cls, rule_text: str, evidence: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """
        Lints a Suricata rule text against semantic correctness contracts and optional evidence.
        """
        diagnostics: List[LintDiagnostic] = []

        if not rule_text or not rule_text.strip():
            diagnostics.append(LintDiagnostic(
                code="EMPTY_RULE_TEXT",
                severity="ERROR",
                buffer=None,
                option="",
                explanation="Rule text is empty.",
                recommendation="Provide a complete Suricata rule string."
            ))
            return {
                "valid": False,
                "errors": [d.to_dict() for d in diagnostics if d.severity == "ERROR"],
                "warnings": [d.to_dict() for d in diagnostics if d.severity == "WARNING"],
                "diagnostics": [d.to_dict() for d in diagnostics],
            }

        rule = rule_text.strip()
        options = cls.parse_options(rule)

        current_buffer: Optional[str] = None
        last_content: Optional[str] = None
        last_content_idx: Optional[int] = None
        has_action = bool(re.match(r"^(alert|drop|reject|pass|log)\s+", rule, re.IGNORECASE))
        if not has_action:
            diagnostics.append(LintDiagnostic(
                code="INVALID_HEADER_ACTION",
                severity="ERROR",
                buffer=None,
                option="header",
                explanation="Rule does not start with a valid Suricata action (alert, drop, pass, reject, log).",
                recommendation="Ensure the rule starts with 'alert http ...'."
            ))

        for idx, (key, value) in enumerate(options):
            lower_k = key.lower()

            # Check if this option is a sticky buffer selector
            if lower_k in cls.KNOWN_STICKY_BUFFERS:
                current_buffer = lower_k
                last_content = None
                last_content_idx = None

                # Check if this sticky buffer is followed by a valid matching predicate before next sticky buffer or rule end
                has_matcher = False
                for future_idx in range(idx + 1, len(options)):
                    future_key, _ = options[future_idx]
                    future_lower = future_key.lower()
                    if future_lower in cls.KNOWN_STICKY_BUFFERS:
                        # Exception: base64_data immediately following base64_decode is a valid pipeline transition
                        if future_lower == "base64_data":
                            # Check whether base64_data itself receives a matching predicate
                            for sub_idx in range(future_idx + 1, len(options)):
                                sub_k, _ = options[sub_idx]
                                sub_lower = sub_k.lower()
                                if sub_lower in cls.KNOWN_STICKY_BUFFERS:
                                    break
                                if sub_lower in cls.PAYLOAD_MATCHING_PREDICATES:
                                    has_matcher = True
                                    break
                            break
                        # Otherwise, reached another sticky buffer without finding a matcher
                        break
                    if future_lower in cls.PAYLOAD_MATCHING_PREDICATES:
                        has_matcher = True
                        break

                if not has_matcher:
                    diagnostics.append(LintDiagnostic(
                        code="EMPTY_STICKY_BUFFER",
                        severity="ERROR",
                        buffer=current_buffer,
                        option=key,
                        explanation=(
                            f"Sticky buffer '{key}' is declared but not followed by an applicable "
                            "matching predicate (such as content, pcre, isdataat, byte_test, bsize, absent) "
                            "before another buffer is selected or the rule ends."
                        ),
                        recommendation=(
                            "Remove unused sticky buffer selectors. Every declared sticky buffer must be "
                            "followed by at least one applicable matching predicate before another buffer "
                            "is selected or the rule ends."
                        )
                    ))
                continue

            # Check for banned/invalid keywords
            if lower_k in ("http.query", "http_query"):
                diagnostics.append(LintDiagnostic(
                    code="UNSUPPORTED_HTTP_KEYWORD",
                    severity="ERROR",
                    buffer=current_buffer,
                    option=key,
                    explanation=f"Suricata 8 does not support '{key}' as a standalone buffer keyword.",
                    recommendation="Use 'http.uri;' for normalized URI/query inspection or 'http.uri.raw;' for raw wire bytes."
                ))

            if lower_k == "port":
                diagnostics.append(LintDiagnostic(
                    code="INVALID_PORT_OPTION",
                    severity="ERROR",
                    buffer=current_buffer,
                    option=f"port:{value}",
                    explanation="Destination port belongs in the rule header (e.g. -> $HOME_NET 8080), not as an option.",
                    recommendation="Remove 'port:' option and specify the port in the rule header."
                ))

            # Inspect content option
            if lower_k == "content" and value is not None:
                content_val = value.strip()
                if content_val.startswith('"') and content_val.endswith('"') and len(content_val) >= 2:
                    content_str = content_val[1:-1]
                else:
                    content_str = content_val
                last_content = content_str
                last_content_idx = idx

                # Task D: Check for unscoped content pattern when evidence indicates HTTP-specific fields
                if current_buffer is None and evidence is not None:
                    obs_body = str(evidence.get("body") or "")
                    obs_path = str(evidence.get("path") or "")
                    obs_query = str(evidence.get("query") or "")
                    in_body = obs_body and content_str in obs_body
                    in_uri = (obs_path and content_str in obs_path) or (obs_query and content_str in obs_query)

                    if in_body or in_uri:
                        target_buf = "http.request_body;" if in_body else "http.uri;"
                        diagnostics.append(LintDiagnostic(
                            code="HTTP_CONTENT_BUFFER_UNSCOPED",
                            severity="WARNING",
                            buffer=None,
                            option=f'content:"{content_str[:30]}"',
                            explanation=(
                                f"Pattern '{content_str[:30]}' matches an HTTP-specific field in the observed request evidence "
                                f"({'body' if in_body else 'URI'}), but no HTTP sticky buffer is active. "
                                "Unscoped content matches the generic packet/stream payload."
                            ),
                            recommendation=f"Explicitly select the corresponding sticky buffer (e.g. '{target_buf}') before matching HTTP field content."
                        ))

                # C2. Method buffer inspections
                if current_buffer == "http.method":
                    # Check if body or query or long string was put into method buffer
                    if (
                        len(content_str) > 15
                        or "=" in content_str
                        or "/" in content_str
                        or content_str.upper() not in cls.VALID_HTTP_METHODS
                    ):
                        diagnostics.append(LintDiagnostic(
                            code="METHOD_BUFFER_CONTENT_MISMATCH",
                            severity="ERROR",
                            buffer="http.method",
                            option=f'content:"{content_str}"',
                            explanation=(
                                f"Method buffer 'http.method' contains payload/URI-like content '{content_str[:30]}...'. "
                                "http.method only contains HTTP verbs such as GET, POST, HEAD."
                            ),
                            recommendation="Move URI/query patterns to 'http.uri;' and POST payloads to 'http.request_body;'."
                        ))

                # C3. Likely buffer mismatches (e.g. header buffer containing form bodies)
                if current_buffer in ("http.header", "http.header.raw"):
                    lower_content = content_str.lower()
                    has_indicator = any(indicator in lower_content for indicator in cls.HEADER_PAYLOAD_INDICATORS)
                    has_form_params = ("&" in content_str and "=" in content_str)
                    if has_indicator or has_form_params:
                        diagnostics.append(LintDiagnostic(
                            code="BUFFER_PAYLOAD_MISMATCH",
                            severity="ERROR",
                            buffer=current_buffer,
                            option=f'content:"{content_str[:30]}"',
                            explanation=(
                                f"Form payload or body-like data '{content_str[:30]}...' found under '{current_buffer}' buffer. "
                                "HTTP headers do not carry request bodies."
                            ),
                            recommendation="Inspect POST bodies using 'http.request_body;' or GET parameters using 'http.uri;'."
                        ))

                # Step 6.5 Part B: Evidence-to-HTTP-Buffer Semantic Validation (HTTP_EVIDENCE_BUFFER_MISMATCH)
                if evidence is not None and current_buffer is not None:
                    obs_body = str(evidence.get("body") or "")
                    obs_path = str(evidence.get("path") or "")
                    obs_query = str(evidence.get("query") or "")
                    obs_method = str(evidence.get("method") or "").upper()
                    headers_dict = evidence.get("headers") or {}
                    obs_headers_str = " ".join(f"{k}:{v}" for k, v in headers_dict.items()) if isinstance(headers_dict, dict) else str(headers_dict)

                    in_body = bool(obs_body and content_str in obs_body)
                    in_uri = bool((obs_path and content_str in obs_path) or (obs_query and content_str in obs_query))
                    in_headers = bool(obs_headers_str and content_str in obs_headers_str)

                    # Only evaluate specific field provenance if pattern is substantial (> 3 chars) to avoid false positives on common delimiters
                    if len(content_str) >= 4:
                        # Case 1: Exclusively body evidence placed in http.uri / http.uri.raw
                        if in_body and not in_uri and current_buffer in ("http.uri", "http.uri.raw"):
                            diagnostics.append(LintDiagnostic(
                                code="HTTP_EVIDENCE_BUFFER_MISMATCH",
                                severity="ERROR",
                                buffer=current_buffer,
                                option=f'content:"{content_str[:30]}"',
                                explanation=(
                                    f"Literal '{content_str[:30]}...' occurs in request body evidence but is placed under '{current_buffer}' buffer. "
                                    "Suricata will never match body payload bytes inside the URI buffer."
                                ),
                                recommendation="Move request body payload inspection to 'http.request_body;'."
                            ))
                        # Case 2: Exclusively URI evidence placed in http.request_body
                        elif in_uri and not in_body and current_buffer == "http.request_body":
                            diagnostics.append(LintDiagnostic(
                                code="HTTP_EVIDENCE_BUFFER_MISMATCH",
                                severity="ERROR",
                                buffer=current_buffer,
                                option=f'content:"{content_str[:30]}"',
                                explanation=(
                                    f"Literal '{content_str[:30]}...' occurs in URI/path/query evidence but is placed under 'http.request_body' buffer. "
                                    "Suricata will not find URI path or query string parameters inside the HTTP request body."
                                ),
                                recommendation="Move URI path and query inspection to 'http.uri;' or 'http.uri.raw;'."
                            ))
                        # Case 3: Exclusively header evidence placed in http.request_body
                        elif in_headers and not in_body and not in_uri and current_buffer == "http.request_body":
                            diagnostics.append(LintDiagnostic(
                                code="HTTP_EVIDENCE_BUFFER_MISMATCH",
                                severity="ERROR",
                                buffer=current_buffer,
                                option=f'content:"{content_str[:30]}"',
                                explanation=(
                                    f"Literal '{content_str[:30]}...' occurs in HTTP header evidence but is placed under 'http.request_body' buffer."
                                ),
                                recommendation="Inspect HTTP request headers under 'http.header;'."
                            ))

                # C5. Over-specific signatures warnings
                if len(content_str) > 100 and "&" in content_str:
                    diagnostics.append(LintDiagnostic(
                        code="OVERLY_SPECIFIC_BODY_LITERAL",
                        severity="WARNING",
                        buffer=current_buffer,
                        option=f'content:"{content_str[:30]}..."',
                        explanation=(
                            f"Rule matches an entire long payload string ({len(content_str)} chars) with multiple parameters. "
                            "This causes severe overfitting and fragile detection across attack variants."
                        ),
                        recommendation="Match only the minimal distinctive attack payload token or parameter."
                    ))

            # C2. Offset inspections
            if lower_k == "offset" and value is not None:
                try:
                    offset_val = int(value.strip())
                except ValueError:
                    offset_val = None

                if current_buffer == "http.method" and offset_val is not None and offset_val > 0:
                    if last_content and last_content.upper() in cls.VALID_HTTP_METHODS:
                        diagnostics.append(LintDiagnostic(
                            code="METHOD_FULL_TOKEN_OFFSET",
                            severity="ERROR",
                            buffer="http.method",
                            option=f"offset:{offset_val}",
                            explanation=(
                                f"Impossible match: Exact HTTP method '{last_content}' cannot match with offset:{offset_val} "
                                f"because Suricata starts searching at index {offset_val} of the method token."
                            ),
                            recommendation="Remove 'offset:' from exact full-method matches in 'http.method;'."
                        ))

            # Depth inspections & depth-window contradiction checks (CONTENT_DEPTH_TOO_SHALLOW)
            if lower_k == "depth" and value is not None:
                try:
                    depth_val = int(value.strip())
                except ValueError:
                    depth_val = None

                if depth_val is not None and last_content is not None:
                    # In Suricata, depth is the max number of bytes from the start of payload/offset to search.
                    # If depth is less than the length of the content pattern itself, it can never match!
                    content_len = len(last_content)
                    if depth_val < content_len:
                        diagnostics.append(LintDiagnostic(
                            code="CONTENT_DEPTH_TOO_SHALLOW",
                            severity="ERROR",
                            buffer=current_buffer,
                            option=f"depth:{depth_val}",
                            explanation=(
                                f"Impossible match: Depth window of {depth_val} byte(s) is smaller than the required "
                                f"content pattern length of {content_len} byte(s) ('{last_content[:20]}')."
                            ),
                            recommendation=f"Increase depth to at least {content_len} or remove the depth constraint."
                        ))

            # C4 & B5. Evidence-aware checks if evidence is supplied
            if evidence and lower_k == "content" and value is not None:
                cls._check_evidence(
                    content_str=last_content or "",
                    current_buffer=current_buffer,
                    evidence=evidence,
                    diagnostics=diagnostics
                )

        # Evidence-aware offset checks (CONTENT_OFFSET_EXCLUDES_EVIDENCE)
        if evidence:
            cls._check_evidence_offsets(options, evidence, diagnostics)
            cls._check_global_evidence(options, evidence, diagnostics)

        errors = [d.to_dict() for d in diagnostics if d.severity == "ERROR"]
        warnings = [d.to_dict() for d in diagnostics if d.severity == "WARNING"]
        valid = (len(errors) == 0)

        return {
            "valid": valid,
            "errors": errors,
            "warnings": warnings,
            "diagnostics": [d.to_dict() for d in diagnostics],
        }

    @classmethod
    def _check_evidence_offsets(
        cls,
        options: List[tuple[str, Optional[str]]],
        evidence: Dict[str, Any],
        diagnostics: List[LintDiagnostic],
    ) -> None:
        """
        Inspects modifier options (offset) against actual buffer content in evidence.
        If a pattern occurs at position 0 in evidence, but rule specifies offset > 0,
        it emits CONTENT_OFFSET_EXCLUDES_EVIDENCE.
        """
        curr_buffer = None
        last_pat = None

        obs_uri = str(evidence.get("uri") or evidence.get("path") or "")
        # Normalize URI: strip scheme and host if present e.g. http://localhost:8080/path -> /path
        if obs_uri.startswith("http://") or obs_uri.startswith("https://"):
            slash_pos = obs_uri.find("/", obs_uri.find("://") + 3)
            if slash_pos != -1:
                obs_uri = obs_uri[slash_pos:]
        obs_body = str(evidence.get("body") or "")

        for key, val in options:
            lk = key.lower()
            if lk in cls.KNOWN_STICKY_BUFFERS:
                curr_buffer = lk
                last_pat = None
                continue

            if lk == "content" and val is not None:
                cval = val.strip()
                if cval.startswith('"') and cval.endswith('"') and len(cval) >= 2:
                    last_pat = cval[1:-1]
                else:
                    last_pat = cval

            if lk == "offset" and val is not None and last_pat is not None:
                try:
                    off_val = int(val.strip())
                except ValueError:
                    continue

                if off_val > 0:
                    # Check URI
                    if curr_buffer in ("http.uri", "http.uri.raw") and obs_uri:
                        # Find where pattern starts in observed URI
                        idx = obs_uri.find(last_pat)
                        if idx != -1 and idx < off_val:
                            diagnostics.append(LintDiagnostic(
                                code="CONTENT_OFFSET_EXCLUDES_EVIDENCE",
                                severity="ERROR",
                                buffer=curr_buffer,
                                option=f"offset:{off_val}",
                                explanation=(
                                    f"Impossible match: Pattern '{last_pat[:30]}' occurs at index {idx} in observed URI, "
                                    f"but rule offset:{off_val} starts searching at byte {off_val}, excluding the evidence."
                                ),
                                recommendation=f"Set offset to {idx} or remove the offset constraint."
                            ))

                    # Check Request Body
                    if curr_buffer == "http.request_body" and obs_body:
                        idx = obs_body.find(last_pat)
                        if idx != -1 and idx < off_val:
                            diagnostics.append(LintDiagnostic(
                                code="CONTENT_OFFSET_EXCLUDES_EVIDENCE",
                                severity="ERROR",
                                buffer=curr_buffer,
                                option=f"offset:{off_val}",
                                explanation=(
                                    f"Impossible match: Pattern '{last_pat[:30]}' occurs at index {idx} in observed body, "
                                    f"but rule offset:{off_val} starts searching at byte {off_val}, excluding the evidence."
                                ),
                                recommendation=f"Set offset to {idx} or remove the offset constraint."
                            ))

    @classmethod
    def _check_evidence(
        cls,
        content_str: str,
        current_buffer: Optional[str],
        evidence: Dict[str, Any],
        diagnostics: List[LintDiagnostic],
    ) -> None:
        """Checks candidate content strings against original request evidence."""
        obs_method = str(evidence.get("method") or "").upper() if evidence.get("method") is not None else None
        body_val = evidence.get("body")
        obs_body = str(body_val) if body_val is not None else None

        # 1. Method verification if evidence provides method
        if current_buffer == "http.method" and obs_method:
            if content_str.upper() in cls.VALID_HTTP_METHODS:
                if content_str.upper() != obs_method:
                    diagnostics.append(LintDiagnostic(
                        code="METHOD_EVIDENCE_MISMATCH",
                        severity="ERROR",
                        buffer="http.method",
                        option=f'content:"{content_str}"',
                        explanation=f"Rule expects HTTP method '{content_str.upper()}' but observed request used '{obs_method}'.",
                        recommendation=f"Use 'content:\"{obs_method}\";' or omit method matching."
                    ))

        # 2. Check corrupted URL encodings like Jam%n instead of Jam%F3n
        if "%" in content_str:
            corrupted = re.findall(r"%[0-9a-zA-Z](?![0-9a-fA-F])|%[g-zG-Z]", content_str)
            if corrupted:
                diagnostics.append(LintDiagnostic(
                    code="CORRUPTED_HEX_ENCODING",
                    severity="ERROR",
                    buffer=current_buffer,
                    option=f'content:"{content_str[:30]}"',
                    explanation=f"Corrupted percent-encoding found in rule content: {corrupted}. Percent encodings must be valid 2-digit hex.",
                    recommendation="Preserve the exact percent-encoding from observed evidence (e.g. %F3, %E9)."
                ))

        # 3. Request-body content verification
        if current_buffer == "http.request_body":
            # Case 1: Method is GET with verified empty body
            if obs_method == "GET" and obs_body is not None and len(obs_body.strip()) == 0:
                diagnostics.append(LintDiagnostic(
                    code="BODY_BUFFER_ON_GET_REQUEST",
                    severity="ERROR",
                    buffer="http.request_body",
                    option=f'content:"{content_str[:30]}"',
                    explanation=(
                        f"Rule uses 'http.request_body' to match '{content_str[:30]}', but observed request is a GET "
                        "request with verified empty body. The observed attack payload occurs in the URI query string."
                    ),
                    recommendation="Match GET query parameters using 'http.uri;' or 'http.uri.raw;' instead of 'http.request_body;'."
                ))
            # Case 2: Method is GET with verified nonempty body
            elif obs_method == "GET" and obs_body is not None and len(obs_body.strip()) > 0:
                if content_str not in obs_body:
                    diagnostics.append(LintDiagnostic(
                        code="BODY_CONTENT_NOT_IN_EVIDENCE",
                        severity="WARNING",
                        buffer="http.request_body",
                        option=f'content:"{content_str[:30]}"',
                        explanation=f"Body literal '{content_str[:30]}' is not observed in the provided request body evidence.",
                        recommendation="Verify that the body payload matches the observed request body."
                    ))
            # Case 3: Method is GET but body information is unavailable (None or missing)
            elif obs_method == "GET" and obs_body is None:
                diagnostics.append(LintDiagnostic(
                    code="BODY_BUFFER_UNCERTAIN_ON_GET",
                    severity="WARNING",
                    buffer="http.request_body",
                    option=f'content:"{content_str[:30]}"',
                    explanation=(
                        f"Rule uses 'http.request_body' on a GET request, but request body evidence was not provided. "
                        "Standard GET requests rarely have bodies, but presence cannot be disproven."
                    ),
                    recommendation="Ensure query string parameters are inspected under 'http.uri;' unless a body is confirmed."
                ))
            # Case 4: Non-GET (e.g. POST) with verified nonempty body
            elif obs_body is not None and len(obs_body.strip()) > 0:
                if content_str not in obs_body:
                    diagnostics.append(LintDiagnostic(
                        code="BODY_CONTENT_NOT_IN_EVIDENCE",
                        severity="WARNING",
                        buffer="http.request_body",
                        option=f'content:"{content_str[:30]}"',
                        explanation=f"Body content literal '{content_str[:30]}' is not found in observed request body.",
                        recommendation="Match specific attack indicators present in the observed request body."
                    ))

    @classmethod
    def _check_global_evidence(
        cls,
        options: List[tuple[str, Optional[str]]],
        evidence: Dict[str, Any],
        diagnostics: List[LintDiagnostic],
    ) -> None:
        """Global evidence consistency checks across all options."""
        obs_method = str(evidence.get("method") or "").upper() if evidence.get("method") is not None else None
        body_val = evidence.get("body")
        obs_body = str(body_val) if body_val is not None else None

        buffers_used = [k.lower() for k, _ in options if k.lower() in cls.KNOWN_STICKY_BUFFERS]
        if "http.request_body" in buffers_used and obs_method == "GET":
            # If body is verified empty and error not already logged
            if obs_body is not None and len(obs_body.strip()) == 0:
                if not any(d.code == "BODY_BUFFER_ON_GET_REQUEST" for d in diagnostics):
                    diagnostics.append(LintDiagnostic(
                        code="BODY_BUFFER_ON_GET_REQUEST",
                        severity="ERROR",
                        buffer="http.request_body",
                        option="http.request_body",
                        explanation="Rule declares 'http.request_body;' buffer on a GET request with verified empty request body in source evidence.",
                        recommendation="Use 'http.uri;' for query parameters on GET requests."
                    ))
            # If body presence is unknown (None) and warning not already logged
            elif obs_body is None:
                if not any(d.code in ("BODY_BUFFER_ON_GET_REQUEST", "BODY_BUFFER_UNCERTAIN_ON_GET") for d in diagnostics):
                    diagnostics.append(LintDiagnostic(
                        code="BODY_BUFFER_UNCERTAIN_ON_GET",
                        severity="WARNING",
                        buffer="http.request_body",
                        option="http.request_body",
                        explanation="Rule declares 'http.request_body;' buffer on a GET request with unknown body evidence.",
                        recommendation="Verify whether the request contains a body or if parameters are in the URI."
                    ))


def lint_rule(rule_text: str, evidence: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """
    Public entry point for semantic rule linting.
    """
    return RuleLinter.lint(rule_text, evidence=evidence)
