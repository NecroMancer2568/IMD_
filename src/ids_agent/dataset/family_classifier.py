"""
Forensic attack family classification and annotation module for Step 6.10.
"""

import re
from typing import Any, Dict, List, Optional
from urllib.parse import unquote_plus


def classify_payload_evidence(query_or_body: str, raw_http: str = "") -> Dict[str, Any]:
    """
    Examine decoded and raw query/body to classify attack families and subtypes.
    Strictly adheres to forensic payload evidence without using endpoint or method heuristics.
    """
    raw_str = query_or_body or ""
    # Single and double URL-decode to catch double percent encodings (e.g., %2522)
    dec1 = unquote_plus(raw_str)
    dec2 = unquote_plus(dec1)
    combined = f"{raw_str} {dec1} {dec2}".lower()

    families: List[str] = []
    subtypes: List[str] = []
    evidences: List[str] = []
    confidence = "high"

    # 1. Server-Side Include (SSI) / Command Execution via SSI
    ssi_match = re.search(r"<!--#\s*(exec|include)\s+([a-z]+)=[\"']?([^\"'>]+)[\"']?\s*-->", combined, re.IGNORECASE)
    if ssi_match:
        directive = ssi_match.group(1).lower()
        param = ssi_match.group(2).lower()
        val = ssi_match.group(3)
        families.append("server_side_include")
        if directive == "exec" or "cmd" in param or "dir" in val or "rm" in val or "cat" in val or "ls" in val:
            families.append("command_injection")
            subtypes.append("ssi_command_execution")
            evidences.append(f"SSI exec directive executing command: {val}")
        else:
            subtypes.append("ssi_file_inclusion")
            evidences.append(f"SSI include directive referencing file: {val}")

    # 2. Cross-Site Scripting (XSS)
    xss_patterns = [
        (r"<script[^>]*>.*?</script>", "script_tag_injection", "Script tag injection"),
        (r"<script", "script_tag_injection", "Unterminated script tag injection"),
        (r"javascript:\s*alert\(", "javascript_url_execution", "JavaScript pseudo-protocol alert execution"),
        (r"style=[\"']?background:\s*url\(javascript:", "css_style_javascript_execution", "CSS style attribute JavaScript execution"),
        (r"document\.cookie", "dom_cookie_theft", "DOM cookie theft payload"),
        (r"document\.location\s*=", "dom_location_hijack", "DOM location redirection"),
    ]
    for pat, st, desc in xss_patterns:
        if re.search(pat, combined, re.IGNORECASE):
            if "cross_site_scripting" not in families:
                families.append("cross_site_scripting")
            subtypes.append(st)
            evidences.append(desc)

    # 3. SQL Injection (SQLi)
    # Contextual syntax detection: HTML/SSI comments (<!-- ... -->) must NOT be counted as SQL comment delimiters (--)
    # Check for SQL comments strictly on decoded text stripped of HTML/SSI comments
    clean_decoded_text = re.sub(r"<!--.*?-->", "", dec2.lower(), flags=re.DOTALL)

    sqli_patterns = [
        (r"waitfor\s+delay\s+['\"][0-9:\s]+['\"]", "time_based_delay", "Time-delay injection (WAITFOR DELAY)"),
        (r"drop\s+table\s+[a-z0-9_]+", "stacked_drop_table", "Stacked statement DROP TABLE"),
        (r"delete\s+from\s+[a-z0-9_]+", "stacked_delete_from", "Stacked statement DELETE FROM"),
        (r"union(\s+all)?\s+select", "union_select", "UNION SELECT statement"),
        (r"select\s+.*?\s+from\s+[a-z0-9_]+", "select_from", "SELECT ... FROM expression"),
        (r"['\"][a-z0-9_]*\s+and\s+['\"][0-9]+['\"]\s*=\s*['\"][0-9]+", "boolean_tautology_and", "Boolean AND tautology ('1'='1')"),
        (r"['\"][a-z0-9_]*\s*or\s*['\"][a-z0-9_]+['\"]\s*=\s*['\"][a-z0-9_]+", "boolean_tautology_or", "Boolean OR tautology ('a'='a')"),
        (r"or\s*['\"][a-z0-9_]+['\"]\s*=\s*['\"][a-z0-9_]+", "boolean_tautology_or", "Boolean OR tautology (OR 'a'='a')"),
        (r"['\"]or['\"][a-z0-9_]*\s*=\s*['\"][a-z0-9_]*", "boolean_tautology_or", "Boolean OR tautology ('OR'a='a')"),
        (r"or\s+1\s*=\s*1", "boolean_tautology_numeric", "Numeric OR tautology (OR 1=1)"),
    ]
    for pat, st, desc in sqli_patterns:
        if re.search(pat, combined, re.IGNORECASE):
            if "sql_injection" not in families:
                families.append("sql_injection")
            subtypes.append(st)
            evidences.append(desc)

    # SQL comment check strictly on payload outside HTML/SSI comments
    if re.search(r"--", clean_decoded_text):
        if "sql_injection" not in families:
            families.append("sql_injection")
        subtypes.append("sql_comment_dash")
        evidences.append("SQL line comment delimiter (--) outside HTML/SSI comments")

    # 4. Synthetic parameter injection marker
    if "'injected_param" in combined:
        if "other_malicious" not in families:
            families.append("other_malicious")
        subtypes.append("synthetic_parameter_injection_marker")
        evidences.append("Synthetic injection test token ('INJECTED_PARAM)")

    # 5. Ambiguous or Unclassified
    if not families:
        if "'" in dec1 or '"' in dec1:
            families.append("ambiguous_or_unclassified")
            subtypes.append("unstructured_quote_manipulation")
            evidences.append(f"Contains quotes inside parameter values without identifiable SQL keywords or grammar: {dec1[:80]}")
            confidence = "low"
        else:
            families.append("other_malicious")
            subtypes.append("unknown_anomalous_payload")
            evidences.append("Anomalous request payload without standard signature match")
            confidence = "low"

    primary_family = families[0]
    secondary_families = families[1:] if len(families) > 1 else []

    return {
        "attack_family": primary_family,
        "attack_subtype": "; ".join(subtypes) if subtypes else "unclassified",
        "attack_family_confidence": confidence,
        "annotation_evidence": "; ".join(evidences),
        "annotation_source": "forensic_payload_audit",
        "secondary_families": secondary_families,
    }

